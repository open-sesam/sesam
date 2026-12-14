package commands

import (
	"context"
	"io"
	"path"
	"path/filepath"
	"regexp"
	"strings"

	"opensesam.org/sesam/core"
	"opensesam.org/sesam/repo"
)

// revertState is how far the revert that the note is about got.
type revertState int

const (
	// revertStaged: in progress, e.g. `git revert --no-commit`.
	revertStaged revertState = iota
	// revertCommitted: the revert is commit HEAD.
	revertCommitted
	// revertUnknown: either - the merge driver cannot tell which it will be.
	revertUnknown
)

// hintLine is one line of advice: prose, or a command to paste as it is.
type hintLine struct {
	text string
	cmd  bool
}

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

// revertNote explains why a `git revert` of rev breaks the audit log and how
// to undo rev with sesam instead: restore the vault, then let `sesam apply`
// record what the already reverted sesam.yml says. rev is "" if unknown;
// restore are the secrets whose content rev removed or changed (see
// repo.RevertedSecrets), nil if unknown.
func revertNote(sesamPath, rev string, state revertState, restore []string) []hintLine {
	commit := "<commit>"
	if rev != "" {
		commit = short(rev)
	}

	lines := prose(
		"This `git revert` drops entries from sesam's audit log, which may only grow.",
		"Verification fails until you undo the commit with sesam instead:",
	)

	steps := []string{cdVaultCmd(sesamPath)}
	switch state {
	case revertCommitted:
		steps = append(steps, "git reset --soft HEAD^")
	case revertUnknown:
		steps = append(steps, "# git reset --soft HEAD^   (only if git committed the revert)")
	case revertStaged:
	}

	steps = append(steps, "git checkout --no-overlay HEAD -- "+shellQuote(":/"+sesamPath))
	lines = append(lines, cmds(steps...)...)

	if state == revertUnknown {
		// sesam.yml merges as "ours": a revert of an older commit keeps it
		// whenever a later commit changed it too.
		lines = append(lines, prose(
			"git keeps sesam.yml as it is if a later commit changed it too: then undo "+commit+"'s changes in it by hand,",
			"see `git show "+commit+" -- sesam.yml`. `sesam config diff` shows what `sesam apply` will record.",
		)...)
	} else {
		lines = append(lines, prose("sesam.yml is reverted already: `sesam config diff` shows what `sesam apply` will record.")...)
	}

	switch {
	case restore == nil:
		lines = append(lines, prose(
			"Removed secrets come back empty and changed content is not reverted. Restore those first:",
			"`"+showOldCmd(sesamPath, commit, "<path>")+"`.",
		)...)
	case len(restore) > 0:
		lines = append(lines, prose(commit+" removed or changed these secrets, which sesam apply cannot bring back. Restore them first:")...)
		for _, p := range restore {
			lines = append(lines, cmds(showOldCmd(sesamPath, commit, p))...)
		}
	}

	lines = append(lines, prose("Then record the inverse:")...)
	lines = append(lines, cmds("sesam apply", "sesam seal", "git add "+vaultPathspecs(sesamPath))...)

	switch state {
	case revertStaged:
		lines = append(lines, prose("and finish with `git revert --continue`.")...)
	case revertCommitted:
		lines = append(lines, prose("and commit again with `git commit -C ORIG_HEAD`.")...)
	case revertUnknown:
		lines = append(lines, prose("and finish with `git revert --continue`, or `git commit -C ORIG_HEAD` after the reset.")...)
	}

	return lines
}

// revertDriverWarning is what the audit log merge driver prints for a revert of
// an older vault commit, whose entries it has to keep. originPath is the file
// git handed in as base.
func revertDriverWarning(ctx context.Context, sesamDir, originPath string, ids core.Identities) string {
	sesamPath := core.SesamDir()
	if _, prefix, err := worktreePrefix(ctx, sesamDir); err == nil {
		sesamPath = path.Join(filepath.ToSlash(prefix), core.SesamDir())
	}

	// git writes REVERT_HEAD only after the drivers ran and exposes nothing
	// else, so whether --no-commit was given cannot be told here.
	rev := revertedByBase(ctx, sesamDir, sesamPath, originPath)

	var b strings.Builder
	writeHints(&b, revertNote(sesamPath, rev, revertUnknown, toRestore(ctx, rev, func(ctx context.Context, rev string) ([]string, []string, error) {
		return repo.RevertedSecrets(ctx, sesamDir, ids, rev)
	})), func(l string) {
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

// toRestore joins what reverted reports for rev into the secrets whose content
// has to be restored. Nil when rev is unknown or the lookup fails.
func toRestore(ctx context.Context, rev string, reverted func(context.Context, string) ([]string, []string, error)) []string {
	if rev == "" {
		return nil
	}

	removed, changed, err := reverted(ctx, rev)
	if err != nil || removed == nil {
		return nil
	}

	return append(removed, changed...)
}

// showOldCmd writes the plaintext a secret had before commit to its path, run
// from the vault (see cdVaultCmd). "<path>" is kept as a placeholder.
func showOldCmd(sesamPath, commit, revealed string) string {
	obj := path.Join(path.Dir(sesamPath), filepath.ToSlash(core.ObjectPath(revealed)))
	if revealed == "<path>" {
		return "git show --textconv '" + commit + "^:" + obj + "' > <path>"
	}

	return "git show --textconv " + shellQuote(commit+"^:"+obj) + " > " + shellQuote(revealed)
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

// cdVaultCmd changes into the vault, so the commands after it work wherever
// they are pasted: sesam finds the vault upwards and takes paths from there.
func cdVaultCmd(sesamPath string) string {
	cmd := `cd "$(git rev-parse --show-toplevel)"`
	if dir := path.Dir(sesamPath); dir != "." {
		cmd += "/" + shellQuote(dir)
	}

	return cmd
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
