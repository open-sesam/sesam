package commands

import (
	"context"
	"io"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/muesli/termenv"
	"opensesam.org/sesam/core"
	"opensesam.org/sesam/repo"
)

// revertState is how far the revert that the hints are about got.
type revertState int

const (
	// revertStaged: in progress, e.g. `git revert --no-commit`.
	revertStaged revertState = iota
	// revertCommitted: the revert is commit HEAD.
	revertCommitted
	// revertUnknown: either - the merge driver cannot tell which it will be.
	revertUnknown
)

// revertMsgPattern matches the line `git revert` puts into its commit message.
var revertMsgPattern = regexp.MustCompile(`This reverts commit ([0-9a-f]{7,64})`)

// revertedCommit reports the commit a `git revert` undid, when that revert is
// what dropped e's entries: Newer is the revert commit, or the revert staged
// in progress, and Older the commit it reverts. "" otherwise.
func revertedCommit(ctx context.Context, sesamDir string, e *core.AuditLogRewrittenError) string {
	switch e.Newer {
	case core.SnapshotWorktree:
		return ""
	case core.SnapshotStaged:
		if kind, rev := inspectMerge(ctx, sesamDir); kind == mergeKindRevert && rev == e.Older {
			return rev
		}

		return ""
	}

	root, err := repo.GitWorktreeRoot(ctx, sesamDir)
	if err != nil {
		return ""
	}

	msg, ok := gitProbe(ctx, root, "log", "-1", "--format=%B", e.Newer)
	if !ok {
		return ""
	}

	// Only compared against a hash from our own history walk, never handed to git.
	if m := revertMsgPattern.FindStringSubmatch(msg); m != nil && strings.HasPrefix(e.Older, m[1]) {
		return e.Older
	}

	return ""
}

// hintLine is one line of advice: prose, or a command to paste as it is.
type hintLine struct {
	text string
	cmd  bool
}

// prose and cmds build hint lines.
func prose(lines ...string) []hintLine {
	out := make([]hintLine, len(lines))
	for i, l := range lines {
		out[i] = hintLine{text: l}
	}

	return out
}

func cmds(lines ...string) []hintLine {
	out := make([]hintLine, len(lines))
	for i, l := range lines {
		out[i] = hintLine{text: l, cmd: true}
	}

	return out
}

// writeHints prints lines to w: prose through proseFn, commands bare and set
// off by blank lines, so a block can be copied into a shell as it is.
func writeHints(w io.Writer, lines []hintLine, proseFn func(string)) {
	for i, l := range lines {
		if !l.cmd {
			proseFn(l.text)
			continue
		}

		if i == 0 || !lines[i-1].cmd {
			_, _ = io.WriteString(w, "\n")
		}

		_, _ = io.WriteString(w, l.text+"\n")

		if i == len(lines)-1 || !lines[i+1].cmd {
			_, _ = io.WriteString(w, "\n")
		}
	}
}

// revertDriverWarning is what the audit log merge driver prints for a revert of
// an older vault commit, whose entries it has to keep. from is the log they
// come from, originPath the file git handed in as base.
func revertDriverWarning(ctx context.Context, sesamDir, originPath string, from *core.AuditLog, reverted []core.AuditEntrySigned) string {
	sesamPath := core.SesamDir()
	if _, prefix, err := worktreePrefix(ctx, sesamDir); err == nil {
		sesamPath = path.Join(filepath.ToSlash(prefix), core.SesamDir())
	}

	rev := revertedByBase(ctx, sesamDir, sesamPath, originPath)
	r := undoRecipe{
		sesamPath: sesamPath,
		rev:       rev,
		dropped:   reverted,
		before:    statesBefore(from, reverted),

		laterCommits: true,
	}

	if rev != "" {
		r.resealed = resealedSecrets(ctx, sesamDir, rev)
	}

	lines := prose(
		"`git revert` cannot undo a sesam change: the audit log may only grow, so it keeps what the reverted commit",
		"recorded and that stays in effect. git still reverts the vault's other files (e.g. signing keys), which leaves",
		"the vault inconsistent until you undo the change with sesam.",
	)

	// git writes REVERT_HEAD only after the drivers ran and exposes nothing
	// else, so whether --no-commit was given cannot be told here.
	lines = append(lines, r.hints(revertUnknown)...)

	var b strings.Builder
	writeHints(&b, lines, func(l string) {
		b.WriteString("sesam: " + l + "\n")
	})

	return b.String()
}

// revertedByBase finds the commit a revert undoes from the base log git
// handed the merge driver: the log only grows, so the one commit that
// introduced that blob. "" if git cannot tell.
func revertedByBase(ctx context.Context, sesamDir, sesamPath, originPath string) string {
	root, err := repo.GitWorktreeRoot(ctx, sesamDir)
	if err != nil {
		return ""
	}

	blob, ok := gitProbe(ctx, root, "hash-object", "--", originPath)
	if !ok || blob == "" {
		return ""
	}

	out, ok := gitProbe(ctx, root, "log", "--format=%H", "--find-object="+blob, "--", ":/"+sesamPath+"/audit/log.jsonl")
	if !ok || out == "" {
		return ""
	}

	// Newest first: the oldest commit touching the blob added it.
	commits := strings.Fields(out)
	return commits[len(commits)-1]
}

// statesBefore replays log to the state right before each of dropped, which
// tells the values their inverse has to restore. Nil, or nil entries, where
// the replay fails.
func statesBefore(log *core.AuditLog, dropped []core.AuditEntrySigned) []*core.VerifiedState {
	if log == nil || len(log.Entries) == 0 || len(dropped) == 0 {
		return nil
	}

	if log.InitHash == "" {
		// Logs git hands the merge driver come without the init file. Only
		// used to suggest commands, so the log's own init entry will do.
		log.InitHash = log.Entries[0].Hash()
	}

	kr := core.EmptyKeyring()
	state, err := core.VerifyChainUntil(log, kr, nil, 0)
	if err != nil {
		return nil
	}

	states := make([]*core.VerifiedState, len(dropped))
	for i := range dropped {
		if dropped[i].SeqID == 0 || state.AdvanceTo(dropped[i].SeqID-1) != nil {
			return states
		}

		states[i] = state.Clone(log, kr)
	}

	return states
}

// undoRecipe records the inverse of the entries a revert of rev dropped.
type undoRecipe struct {
	// sesamPath is the vault's .sesam directory, relative to the worktree root.
	sesamPath string

	// rev is the reverted commit, "" if unknown.
	rev string

	dropped []core.AuditEntrySigned

	// before holds the state right before each of dropped; nil if unknown.
	before []*core.VerifiedState

	// resealed are the secrets rev re-sealed (see resealedSecrets), nil if unknown.
	resealed []string

	// laterCommits is set when commits after rev may have changed the vault,
	// so restoring rev's parent could drop their changes too.
	laterCommits bool
}

// hints lists the entries a revert could not undo and how to record their
// inverse instead.
func (r *undoRecipe) hints(state revertState) []hintLine {
	name := "the reverted commit"
	if r.rev != "" {
		name = short(r.rev)
	}

	lines := prose(droppedLines(name, r.dropped)...)

	undo := append([]string{cdVaultCmd(r.sesamPath), restoreVaultCmd(r.sesamPath)}, r.undoCommands()...)
	undo = append(undo, "git add "+vaultPathspecs(r.sesamPath))

	committed := append(append([]string{"git reset --soft HEAD^"}, undo...), "git commit -C ORIG_HEAD")
	staged := append(slices.Clone(undo), "git revert --continue")

	switch state {
	case revertStaged:
		return append(append(lines, prose("To undo "+name+", take the vault back from HEAD and record the inverse with sesam:")...), cmds(staged...)...)
	case revertCommitted:
		lines = append(lines, prose("To undo "+name+", redo the revert commit on the vault from before it and record the inverse with sesam:")...)
		lines = append(lines, cmds(committed...)...)
	case revertUnknown:
		lines = append(lines, prose("To undo "+name+", once git is done take the vault back from before the revert and record the inverse with sesam.",
			"If git committed the revert:")...)
		lines = append(lines, cmds(committed...)...)
		lines = append(lines, prose("With --no-commit, finish the revert instead:")...)
		lines = append(lines, cmds(staged...)...)
	}

	return append(lines, prose("This rewrites history: if the revert was pushed already, you will have to force-push.")...)
}

// droppedLines lists the entries a revert removed, as `sesam log` shows them.
func droppedLines(name string, dropped []core.AuditEntrySigned) []string {
	if len(dropped) == 0 {
		return nil
	}

	out := termenv.NewOutput(io.Discard, termenv.WithProfile(termenv.Ascii))
	lines := []string{name + " recorded:"}
	for i := range dropped {
		l := describeLogEntry(out, &dropped[i], false)
		lines = append(lines, "  #"+strconv.FormatUint(dropped[i].SeqID, 10)+" "+l.glyph+" "+l.desc)
	}

	return lines
}

// undoCommands are the sesam commands that record the inverse of the dropped
// entries, newest first, with paths relative to the vault. What neither the
// entry nor the state before it tells is left as a comment to fill in.
func (r *undoRecipe) undoCommands() []string {
	var out []string
	sealed := false

	for i := len(r.dropped) - 1; i >= 0; i-- {
		var before *core.VerifiedState
		if i < len(r.before) {
			before = r.before[i]
		}

		switch d := r.dropped[i].RawDetail().(type) {
		case *core.DetailUserTell:
			out = append(out, "sesam kick "+shellQuote(d.User))
		case *core.DetailUserKill:
			out = append(out, retellCmd(before, d.User, true))
		case *core.DetailUserRename:
			out = append(out, "sesam user rename "+shellQuote(d.NewName)+" "+shellQuote(d.OldName))
		case *core.DetailUserChangeGroups:
			out = append(out, retellCmd(before, d.User, false))
		case *core.DetailUserAddRecipients:
			out = append(out, "sesam user remove-recipient "+shellQuote(d.User)+recipientArgs(d.PubKeys))
		case *core.DetailUserRmRecipients:
			out = append(out, "sesam tell "+shellQuote(d.User)+recipientArgs(d.PubKeys))
		case *core.DetailUserRegenerateSignKey:
			out = append(out, "# signing key of "+commentSafe(d.User)+": nothing to undo, it is never rolled back")
		case *core.DetailSecretAdd:
			out = append(out, "sesam rm "+shellQuote(d.RevealedPath))
		case *core.DetailSecretRemove:
			if r.rev == "" {
				out = append(out, "# restore "+commentSafe(d.RevealedPath)+" from the reverted commit's parent and `sesam add` it")
				continue
			}

			out = append(out, showOldCmd(r.sesamPath, r.rev, d.RevealedPath), readdCmd(before, d.RevealedPath))
		case *core.DetailSecretMove:
			out = append(out, "sesam mv "+shellQuote(d.NewRevealedPath)+" "+shellQuote(d.OldRevealedPath))
		case *core.DetailSecretChangeAccess:
			out = append(out, readdCmd(before, d.RevealedPath))
		case *core.DetailSeal:
			sealed = true
		case *core.DetailMerge:
			out = append(out, "# a merge cannot be undone as a whole: undo the changes it brought in one by one")
		}
	}

	return append(out, r.resealCommands(sealed)...)
}

// resealCommands restore the content of the secrets a seal entry may have
// changed. Re-encrypting alone changes an object too, so this may list more.
func (r *undoRecipe) resealCommands(sealed bool) []string {
	switch {
	case !sealed:
		return nil
	case r.rev == "" || r.resealed == nil:
		// A seal entry does not name its secrets, and most only re-encrypt.
		return []string{"# if the reverted commit changed the content of a secret, restore it from its parent and `sesam seal` it"}
	case len(r.resealed) == 0:
		return nil
	}

	if r.laterCommits {
		out := []string{"# " + short(r.rev) + " re-sealed these secrets; restore those whose content it changed, unless a later commit changed it again:"}
		for _, p := range r.resealed {
			out = append(out, "# "+commentSafe(showOldCmd(r.sesamPath, r.rev, p)+" && sesam seal "+shellQuote(p)))
		}

		return out
	}

	// Restoring a secret rev only re-encrypted seals the same content again.
	out := []string{"# " + short(r.rev) + " re-sealed these secrets; this restores their content from before it:"}
	for _, p := range r.resealed {
		out = append(out, showOldCmd(r.sesamPath, r.rev, p)+" && sesam seal "+shellQuote(p))
	}

	return out
}

// retellCmd tells user again with what it had in before: its recipients too
// when it was killed.
func retellCmd(before *core.VerifiedState, user string, withRecipients bool) string {
	var u *core.VerifiedUser
	ok := false
	if before != nil {
		u, ok = before.UserExists(user)
	}

	if !ok || len(u.Groups) == 0 || withRecipients && len(u.Recps) == 0 {
		hint := " --group GROUP"
		if withRecipients {
			hint = " --recipient KEY" + hint
		}

		return "# sesam tell " + commentSafe(user) + hint + "   (fill in as before, see sesam log)"
	}

	cmd := "sesam tell " + shellQuote(user)
	if withRecipients {
		for _, k := range u.Recps.Strings() {
			cmd += " --recipient " + shellQuote(k)
		}
	}

	return cmd + groupArgs(u.Groups)
}

// readdCmd gives path the access groups it had in before.
func readdCmd(before *core.VerifiedState, revealed string) string {
	var sec *core.SecretAccess
	ok := false
	if before != nil {
		sec, ok = before.SecretExists(revealed)
	}

	if !ok || len(sec.AccessGroups) == 0 {
		return "# sesam add " + commentSafe(revealed) + " --group GROUP   (fill in as before, see sesam log)"
	}

	// admin is implicit for secrets: name it only when it is the only group.
	groups := slices.DeleteFunc(slices.Clone(sec.AccessGroups), func(g string) bool { return g == "admin" })
	if len(groups) == 0 {
		groups = []string{"admin"}
	}

	return "sesam add " + shellQuote(revealed) + groupArgs(groups)
}

func groupArgs(groups []string) string {
	var b strings.Builder
	for _, g := range groups {
		b.WriteString(" --group ")
		b.WriteString(shellQuote(g))
	}

	return b.String()
}

// resealedSecrets lists the secrets whose object rev changed but neither added
// nor removed, i.e. what its seal entries covered. Nil when git cannot tell,
// e.g. for a root commit.
func resealedSecrets(ctx context.Context, sesamDir, rev string) []string {
	root, prefix, err := worktreePrefix(ctx, sesamDir)
	if err != nil {
		return nil
	}

	if _, ok := gitProbe(ctx, root, "rev-parse", "--verify", "-q", rev+"^^{commit}"); !ok {
		return nil
	}

	objects := filepath.ToSlash(filepath.Join(prefix, core.SesamObjectsDir()))
	out, err := gitOutputRaw(ctx, root,
		"diff", "--name-only", "-z", "--no-renames", "--diff-filter=M", rev+"^", rev, "--", objects)
	if err != nil {
		return nil
	}

	resealed := []string{}
	for p := range strings.SplitSeq(out, "\x00") {
		rel, err := filepath.Rel(filepath.FromSlash(prefix), filepath.FromSlash(p))
		if p == "" || err != nil {
			continue
		}

		if revealed, ok := core.RevealedPath(rel); ok {
			resealed = append(resealed, revealed)
		}
	}

	return resealed
}

// restoreVaultCmd puts the vault and every sesam.yml back to HEAD.
func restoreVaultCmd(sesamPath string) string {
	return "git checkout HEAD -- " + vaultPathspecs(sesamPath)
}

// vaultPathspecs names the vault and every sesam.yml below it, from the
// worktree root wherever git runs.
func vaultPathspecs(sesamPath string) string {
	prefix := path.Dir(sesamPath)
	if prefix == "." {
		prefix = ""
	} else {
		prefix += "/"
	}

	return shellQuote(":/"+sesamPath) + " " + shellQuote(":(top,glob)"+prefix+"**/sesam.yml")
}

// showOldCmd writes the plaintext a secret had before rev to its path, run
// from the vault (see cdVaultCmd).
func showOldCmd(sesamPath, rev, revealed string) string {
	obj := path.Join(path.Dir(sesamPath), core.ObjectPath(revealed))
	return "git show --textconv " + shellQuote(short(rev)+"^:"+obj) + " > " + shellQuote(revealed)
}

// cdVaultCmd changes into the vault, so the commands after it work wherever
// they are pasted: sesam finds the vault upwards and takes paths from there.
func cdVaultCmd(sesamPath string) string {
	cmd := `cd "$(git rev-parse --show-toplevel)"`
	if dir := path.Dir(sesamPath); dir != "." {
		cmd += "/" + shellQuote(dir)
	}

	return cmd
}

// commentSafe keeps s from ending the shell comment it is put in.
func commentSafe(s string) string {
	return strings.NewReplacer("\n", " ", "\r", " ").Replace(s)
}

func recipientArgs(keys []core.UserPubKey) string {
	var b strings.Builder
	for _, k := range keys {
		b.WriteString(" --recipient ")
		b.WriteString(shellQuote(k.Key))
	}

	return b.String()
}

// isHead reports whether rev is the commit HEAD points at.
func isHead(ctx context.Context, sesamDir, rev string) bool {
	root, _, err := worktreePrefix(ctx, sesamDir)
	if err != nil {
		return false
	}

	head, ok := gitProbe(ctx, root, "rev-parse", "HEAD")
	return ok && head == rev
}

// shellQuote quotes s for a POSIX shell unless it is plain enough as it is.
func shellQuote(s string) string {
	if s != "" && !strings.ContainsFunc(s, shellUnsafe) {
		return s
	}

	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// shellUnsafe reports whether r means anything to a shell, or might.
func shellUnsafe(r rune) bool {
	plain := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("-_./:=@+,", r)
	return !plain
}

// short abbreviates a commit hash the way git does by default.
func short(rev string) string {
	if len(rev) > 12 {
		return rev[:12]
	}

	return rev
}
