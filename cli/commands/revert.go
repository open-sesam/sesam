package commands

import (
	"context"
	"io"
	"path"
	"path/filepath"
	"regexp"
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

// revertDriverWarning is what the audit log merge driver prints for a revert of
// an older vault commit, whose entries it has to keep.
func revertDriverWarning(ctx context.Context, sesamDir string, reverted []core.AuditEntrySigned) string {
	sesamPath := core.SesamDir()
	if _, prefix, err := worktreePrefix(ctx, sesamDir); err == nil {
		sesamPath = path.Join(filepath.ToSlash(prefix), core.SesamDir())
	}

	lines := []string{
		"`git revert` cannot undo a sesam change: the audit log may only grow, so it keeps what the reverted commit",
		"recorded and that stays in effect. git still reverts the vault's other files (e.g. signing keys), which leaves",
		"the vault inconsistent until you undo the change with sesam.",
	}

	// git writes REVERT_HEAD only after the drivers ran and exposes nothing
	// else, so neither the reverted commit nor --no-commit can be told here.
	lines = append(lines, revertHints(sesamDir, sesamPath, "<commit>", revertUnknown, reverted, nil)...)

	var b strings.Builder
	for _, l := range lines {
		b.WriteString("sesam: ")
		b.WriteString(l)
		b.WriteByte('\n')
	}

	return b.String()
}

// revertHints lists the entries a revert of rev could not undo and how to
// record their inverse instead. resealed is passed on to undoCommands.
func revertHints(sesamDir, sesamPath, rev string, state revertState, dropped []core.AuditEntrySigned, resealed []string) []string {
	rev = short(rev)
	lines := droppedLines(rev, dropped)

	switch state {
	case revertStaged:
		lines = append(lines, "To undo "+rev+", take the vault back from HEAD and record the inverse with sesam:", "")
	case revertCommitted:
		lines = append(lines, "To undo "+rev+", redo the revert commit on the vault from before it and record the inverse with sesam:", "",
			"  git reset --soft HEAD^")
	case revertUnknown:
		lines = append(lines, "To undo "+rev+", once git is done take the vault back from before the revert and record the inverse with sesam:", "",
			"  git reset --soft HEAD^   # only if git committed the revert, i.e. without --no-commit")
	}

	lines = append(lines, "  "+restoreVaultCmd(sesamPath))
	lines = append(lines, indent(undoCommands(sesamDir, sesamPath, rev, dropped, resealed))...)
	lines = append(lines, "  git add "+vaultPathspecs(sesamPath))

	switch state {
	case revertStaged:
		return append(lines, "  git revert --continue")
	case revertUnknown:
		lines = append(lines, "  git commit -C ORIG_HEAD   # or `git revert --continue` after --no-commit")
	default:
		lines = append(lines, "  git commit -C ORIG_HEAD")
	}

	return append(lines, "", "This rewrites history: if the revert was pushed already, you will have to force-push.")
}

// droppedLines lists the entries a revert removed, as `sesam log` shows them.
func droppedLines(rev string, dropped []core.AuditEntrySigned) []string {
	if len(dropped) == 0 {
		return nil
	}

	out := termenv.NewOutput(io.Discard, termenv.WithProfile(termenv.Ascii))
	lines := []string{rev + " recorded:"}
	for i := range dropped {
		l := describeLogEntry(out, &dropped[i], false)
		lines = append(lines, "  #"+strconv.FormatUint(dropped[i].SeqID, 10)+" "+l.glyph+" "+l.desc)
	}

	return lines
}

// undoCommands are the sesam commands that record the inverse of dropped, in
// reverse order. Placeholders in <> are what the entry does not say.
// resealed are the secrets rev re-sealed (see resealedSecrets), nil if unknown.
func undoCommands(sesamDir, sesamPath, rev string, dropped []core.AuditEntrySigned, resealed []string) []string {
	var cmds []string
	sealed := false

	for i := len(dropped) - 1; i >= 0; i-- {
		switch d := dropped[i].RawDetail().(type) {
		case *core.DetailUserTell:
			cmds = append(cmds, "sesam kill --user "+shellQuote(d.User))
		case *core.DetailUserKill:
			cmds = append(cmds, "sesam tell --user "+shellQuote(d.User)+" --recipient <key> --group <groups>   # as before, see `sesam log`")
		case *core.DetailUserRename:
			cmds = append(cmds, "sesam user rename "+shellQuote(d.NewName)+" "+shellQuote(d.OldName))
		case *core.DetailUserChangeGroups:
			cmds = append(cmds, "sesam user change-groups --user "+shellQuote(d.User)+" --group <groups>   # as before, see `sesam log`")
		case *core.DetailUserAddRecipients:
			cmds = append(cmds, "sesam user remove-recipient --user "+shellQuote(d.User)+recipientArgs(d.PubKeys))
		case *core.DetailUserRmRecipients:
			cmds = append(cmds, "sesam user add-recipient --user "+shellQuote(d.User)+recipientArgs(d.PubKeys))
		case *core.DetailUserRegenerateSignKey:
			cmds = append(cmds, "# signing key of "+d.User+": nothing to undo, it is never rolled back")
		case *core.DetailSecretAdd:
			cmds = append(cmds, "sesam rm "+shellQuote(DisplayPath(sesamDir, d.RevealedPath)))
		case *core.DetailSecretRemove:
			p := DisplayPath(sesamDir, d.RevealedPath)
			cmds = append(cmds,
				showOldCmd(sesamPath, rev, d.RevealedPath, p),
				"sesam add "+shellQuote(p)+" --group <groups>   # as before, see `sesam log`",
			)
		case *core.DetailSecretMove:
			cmds = append(cmds, "sesam mv "+shellQuote(DisplayPath(sesamDir, d.NewRevealedPath))+" "+shellQuote(DisplayPath(sesamDir, d.OldRevealedPath)))
		case *core.DetailSecretChangeAccess:
			cmds = append(cmds, "sesam add "+shellQuote(DisplayPath(sesamDir, d.RevealedPath))+" --group <groups>   # as before, see `sesam log`")
		case *core.DetailSeal:
			sealed = true
		case *core.DetailMerge:
			cmds = append(cmds, "# a merge cannot be undone as a whole: undo the changes it brought in one by one")
		}
	}

	switch {
	case !sealed:
	case resealed == nil:
		// A seal entry does not name its secrets, and most only re-encrypt.
		cmds = append(cmds,
			"# only if "+rev+" changed the content of a secret, restore and seal it:",
			showOldCmd(sesamPath, rev, "<path>", "<path>")+" && sesam seal <path>",
		)
	case len(resealed) > 0:
		// Re-encrypting alone changes an object too, so this may list more.
		cmds = append(cmds, "# "+rev+" re-sealed these secrets; restore and seal those whose content it changed:")
		for _, p := range resealed {
			dst := DisplayPath(sesamDir, p)
			cmds = append(cmds, showOldCmd(sesamPath, rev, p, dst)+" && sesam seal "+shellQuote(dst))
		}
	}

	return cmds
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

// showOldCmd writes the plaintext a secret had before rev to dst.
func showOldCmd(sesamPath, rev, revealed, dst string) string {
	obj := path.Join(path.Dir(sesamPath), core.ObjectPath(revealed))
	return "git show --textconv " + shellQuote(rev+"^:"+obj) + " > " + shellQuote(dst)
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

func indent(lines []string) []string {
	for i, l := range lines {
		lines[i] = "  " + l
	}

	return lines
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
