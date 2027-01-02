package commands

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"

	"opensesam.org/sesam/core"
	"opensesam.org/sesam/repo"
)

// mergeKind names the in-progress git operation. All of them drive our merge
// drivers, but each is continued and aborted differently.
type mergeKind int

const (
	mergeKindNone mergeKind = iota
	mergeKindMerge
	mergeKindRebase
	mergeKindCherryPick
	mergeKindRevert
	mergeKindSquash
	// mergeKindOther: unmerged index with no state ref to explain it, e.g. a
	// conflicted `git stash pop`.
	mergeKindOther
)

var mergeKinds = map[mergeKind]struct {
	name  string
	cont  string
	abort string
}{
	mergeKindNone:  {name: "none"},
	mergeKindMerge: {name: "merge", cont: "git commit", abort: "git merge --abort"},
	mergeKindRebase: {
		name: "rebase", cont: "git rebase --continue", abort: "git rebase --abort",
	},
	mergeKindCherryPick: {
		name: "cherry-pick", cont: "git cherry-pick --continue", abort: "git cherry-pick --abort",
	},
	mergeKindRevert: {
		name: "revert", cont: "git revert --continue", abort: "git revert --abort",
	},
	// A squash has no merge commit to abort; `git merge --abort` refuses.
	mergeKindSquash: {name: "squash merge", cont: "git commit"},
	// Nothing to continue or abort: resolving the files is the whole job.
	mergeKindOther: {name: "conflicted operation"},
}

func (k mergeKind) String() string      { return mergeKinds[k].name }
func (k mergeKind) InProgress() bool    { return k != mergeKindNone }
func (k mergeKind) ContinueCmd() string { return mergeKinds[k].cont }
func (k mergeKind) AbortCmd() string    { return mergeKinds[k].abort }

// RunsPreCommit reports whether this operation ends in a `git commit`, the only
// thing that fires the pre-commit hook - and with it everything the drivers
// defer to the finalize. `git rebase|cherry-pick|revert --continue` commit
// without running any hook, so there the user has to seal by hand.
func (k mergeKind) RunsPreCommit() bool {
	return mergeKinds[k].cont == "git commit"
}

// mergeState reports which merge-like operation is in progress. Refs are checked
// before the index, since a rebase or cherry-pick also leaves unmerged entries.
func mergeState(ctx context.Context, sesamDir string) mergeKind {
	kind, _ := inspectMerge(ctx, sesamDir)
	return kind
}

// mergeSource resolves the commit being merged in. Falls back to `theirPath`,
// the blob git handed the driver, when git names the operation but not its
// source (a cherry-pick sets no ref until it stops).
func mergeSource(ctx context.Context, sesamDir, theirPath string) (string, error) {
	_, rev := inspectMerge(ctx, sesamDir)
	if rev != "" {
		return rev, nil
	}

	worktreeRoot, err := repo.GitWorktreeRoot(ctx, sesamDir)
	if err != nil {
		return "", err
	}

	if sha := commitContaining(ctx, worktreeRoot, theirPath); sha != "" {
		return sha, nil
	}

	// A stash pop merges against the stash entry, which git keeps out of --all
	// so commitContaining never finds it. Verifying against the wrong revision
	// only ever refuses the merge, so this is safe as a last guess.
	if sha, err := gitOutput(ctx, worktreeRoot, "rev-parse", "-q", "--verify", "refs/stash"); err == nil && sha != "" {
		return sha, nil
	}

	return "", errors.New("cannot tell which branch is being merged in")
}

// inspectMerge asks git once what is going on and, where git says so, which
// commit is coming in. The two questions read the same markers, so they are
// answered together rather than by two probes that can disagree.
func inspectMerge(ctx context.Context, sesamDir string) (mergeKind, string) {
	worktreeRoot, err := repo.GitWorktreeRoot(ctx, sesamDir)
	if err != nil {
		return mergeKindNone, ""
	}

	gitDir, err := repo.GitDir(ctx, sesamDir)
	if err != nil {
		return mergeKindNone, ""
	}

	// A rebase has no ref until it stops, but its state dir lives for the whole
	// run (rebase-apply is the older `git am` backend).
	for _, dir := range []string{"rebase-merge", "rebase-apply"} {
		if _, err := os.Stat(filepath.Join(gitDir, dir)); err == nil {
			return mergeKindRebase, rebasePickedCommit(gitDir)
		}
	}

	refs := []string{"CHERRY_PICK_HEAD", "REVERT_HEAD", "MERGE_HEAD"}
	kinds := []mergeKind{mergeKindCherryPick, mergeKindRevert, mergeKindMerge}
	if shas, err := resolveRefs(ctx, worktreeRoot, refs...); err == nil {
		for i, sha := range shas {
			if sha != "" {
				return kinds[i], sha
			}
		}
	}

	// A squash merge leaves no ref and no merge commit - only this file, until the
	// user commits. Without it the finalize would skip a squash entirely.
	if _, err := os.Stat(filepath.Join(gitDir, "SQUASH_MSG")); err == nil {
		return mergeKindSquash, ""
	}

	// A plain merge exports one GITHEAD_<sha> per merge head while a strategy
	// runs. git sets it in no documented place, so it is a hint: worth taking for
	// the revision, never trusted to mean "still busy" (hooks see it too).
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "GITHEAD_") {
			continue
		}

		sha, _, _ := strings.Cut(strings.TrimPrefix(kv, "GITHEAD_"), "=")
		return mergeKindMerge, sha
	}

	// Nothing named it, but the index is still unmerged - a conflicted stash pop
	// looks like this, and the stash entry is what it merged against.
	if out, err := gitOutput(ctx, worktreeRoot, "ls-files", "--unmerged"); err == nil && out != "" {
		stash, _ := gitOutput(ctx, worktreeRoot, "rev-parse", "-q", "--verify", "refs/stash")
		return mergeKindOther, stash
	}

	return mergeKindNone, ""
}

// isCommitHash reports whether rev is a full object id git could have handed
// us: 40 (sha1) or 64 (sha256) hex digits, and not the all-zero id git uses for
// "no such commit", e.g. as the previous HEAD on a clone.
func isCommitHash(rev string) bool {
	if len(rev) != 40 && len(rev) != 64 {
		return false
	}

	if _, err := hex.DecodeString(rev); err != nil {
		return false
	}

	return strings.Trim(rev, "0") != ""
}

// syncOpts tells the repo which object versions a plaintext may still be the
// decryption of. Inside a git operation, Before is the commit the worktree held
// when it started - HEAD for a stopped merge, ORIG_HEAD for a rebase (there HEAD
// has moved) - so objects the operation replaced can be told from plaintext the
// user edited. ORIG_HEAD and the last reflog positions are always offered as
// candidates: after a hookless pull or a cherry-pick they are the only trace of
// what the plaintext was revealed from.
func syncOpts(ctx context.Context, sesamDir string) repo.SyncOpts {
	worktreeRoot, err := repo.GitWorktreeRoot(ctx, sesamDir)
	if err != nil {
		return repo.SyncOpts{}
	}

	var opts repo.SyncOpts
	if out, ok := gitProbe(ctx, worktreeRoot, "rev-list", "-g", "-n", "4", "HEAD"); ok {
		opts.Candidates = strings.Fields(out)
	}
	if sha, ok := gitProbe(ctx, worktreeRoot, "rev-parse", "--verify", "ORIG_HEAD^{commit}"); ok {
		opts.Candidates = append(opts.Candidates, sha)
	}

	if kind := mergeState(ctx, sesamDir); kind.InProgress() {
		ref := "HEAD"
		if kind == mergeKindRebase {
			ref = "ORIG_HEAD"
		}

		opts.Before = resolveRev(ctx, sesamDir, ref)
	}

	return opts
}

// resolveRev returns the commit ref names, or "" when it names none.
func resolveRev(ctx context.Context, sesamDir, ref string) string {
	worktreeRoot, err := repo.GitWorktreeRoot(ctx, sesamDir)
	if err != nil {
		return ""
	}

	sha, _ := gitProbe(ctx, worktreeRoot, "rev-parse", "--verify", ref+"^{commit}")
	return sha
}

// trustAnchorChanged reports whether .sesam/audit/init in the index differs
// from the one at rev: the checkout or merge brought in another vault, which
// the no-disk verify of the hooks cannot tell. No anchor at rev (clone, first
// commit) counts as unchanged.
func trustAnchorChanged(ctx context.Context, sesamDir, rev string) bool {
	root, prefix, err := worktreePrefix(ctx, sesamDir)
	if err != nil || rev == "" {
		return false
	}

	initPath := filepath.ToSlash(filepath.Join(prefix, ".sesam", "audit", "init"))
	before, ok := gitProbe(ctx, root, "rev-parse", "--verify", "--quiet", rev+":"+initPath)
	if !ok {
		return false
	}

	after, ok := gitProbe(ctx, root, "rev-parse", "--verify", "--quiet", ":"+initPath)
	return !ok || before != after
}

// gitProbe is gitOutput for questions git may well answer with an error - a ref
// that does not exist, an unborn HEAD. Its stderr is dropped, and an empty
// answer counts as none.
func gitProbe(ctx context.Context, dir string, args ...string) (string, bool) {
	//nolint:gosec // fixed git subcommands; args are constants from this file.
	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Dir = dir

	out, err := cmd.Output()
	if err != nil {
		return "", false
	}

	sha := strings.TrimSpace(string(out))
	return sha, sha != ""
}

// stagedChanges reports whether the index differs from HEAD under the given
// sesam-relative paths, or anywhere when none are given. An unborn HEAD counts
// as the empty tree.
func stagedChanges(ctx context.Context, sesamDir string, paths ...string) (bool, error) {
	worktreeRoot, prefix, err := worktreePrefix(ctx, sesamDir)
	if err != nil {
		return false, err
	}

	// `git diff --cached --quiet` exits 0 for no change, 1 for a change.
	args := []string{"--literal-pathspecs", "diff", "--cached", "--quiet", "--"}
	for _, p := range paths {
		args = append(args, filepath.Join(prefix, p))
	}

	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Dir = worktreeRoot
	cmd.Stderr = os.Stderr

	err = cmd.Run()
	if err == nil {
		return false, nil
	}

	exitErr := new(exec.ExitError)
	if errors.As(err, &exitErr) && exitErr.ExitCode() == 1 {
		return true, nil
	}

	return false, fmt.Errorf("git diff --cached: %w", err)
}

// stagedSecretPaths returns the revealed paths whose object is about to be
// committed. Those objects are authoritative - git may have taken one side
// without calling our driver. Conflicted secrets never show up here: their
// object is untouched.
func stagedSecretPaths(ctx context.Context, sesamDir string) ([]string, error) {
	return changedSecretPaths(ctx, sesamDir, "diff", "--cached", "--name-only", "HEAD")
}

// mergedSecretPaths returns the revealed paths whose object the merge that just
// finished changed. HEAD has already moved by then, so ORIG_HEAD is the handle.
func mergedSecretPaths(ctx context.Context, sesamDir string) ([]string, error) {
	return changedSecretPaths(ctx, sesamDir, "diff", "--name-only", "ORIG_HEAD", "HEAD")
}

func changedSecretPaths(ctx context.Context, sesamDir string, gitArgs ...string) ([]string, error) {
	worktreeRoot, prefix, err := worktreePrefix(ctx, sesamDir)
	if err != nil {
		return nil, err
	}

	objectsDir := filepath.ToSlash(filepath.Join(prefix, core.SesamObjectsDir()))

	// -z gives raw NUL-separated bytes. Without it git C-quotes any path holding
	// non-ASCII, a control char, a quote or a backslash ("h\303\251llo") - which
	// then matches no real path, gets skipped here, and the seal afterwards
	// writes our stale plaintext back over the incoming object. Setting
	// core.quotePath=false is not enough: a newline or quote in the name stays
	// escaped either way.
	args := slices.Concat(gitArgs, []string{"-z", "--", objectsDir})
	out, err := gitOutputRaw(ctx, worktreeRoot, args...)
	if err != nil {
		return nil, fmt.Errorf("git diff for changed objects: %w", err)
	}

	var paths []string
	for line := range strings.SplitSeq(out, "\x00") {
		if line == "" {
			continue
		}

		rel, err := filepath.Rel(prefix, line)
		if err != nil {
			continue
		}

		revealed, ok := core.RevealedPath(rel)
		if !ok {
			continue
		}

		paths = append(paths, revealed)
	}

	return paths, nil
}

// worktreePrefix returns the git worktree root and the sesam dir relative to it.
func worktreePrefix(ctx context.Context, sesamDir string) (root, prefix string, err error) {
	root, err = repo.GitWorktreeRoot(ctx, sesamDir)
	if err != nil {
		return "", "", fmt.Errorf("locate worktree root: %w", err)
	}

	absSesam, err := filepath.Abs(sesamDir)
	if err != nil {
		return "", "", err
	}

	prefix, err = filepath.Rel(root, absSesam)
	if err != nil {
		return "", "", err
	}

	return root, prefix, nil
}

// gitOutput runs git in dir and returns its trimmed stdout.
func gitOutput(ctx context.Context, dir string, args ...string) (string, error) {
	out, err := gitOutputRaw(ctx, dir, args...)
	if err != nil {
		return "", err
	}

	return strings.TrimSpace(out), nil
}

// gitOutputRaw is gitOutput without the trim - for output where whitespace is
// data, i.e. path lists (a file name may start or end with a space).
func gitOutputRaw(ctx context.Context, dir string, args ...string) (string, error) {
	//nolint:gosec // fixed git subcommands; args are constants from this file.
	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Dir = dir

	var buf bytes.Buffer
	cmd.Stdout = &buf
	// Without this git's diagnostics go to /dev/null and callers can only report
	// "exit status N". Our probes pass -q, so a healthy repo stays quiet.
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		return "", err
	}

	return buf.String(), nil
}

// resolveRefs resolves several refs with one git call; a ref that names no
// object resolves to "". For a multi-line MERGE_HEAD (octopus) it is the first.
func resolveRefs(ctx context.Context, dir string, refs ...string) ([]string, error) {
	cmd := exec.CommandContext(ctx, "git", "cat-file", "--batch-check=%(objectname)")
	cmd.Dir = dir
	cmd.Stdin = strings.NewReader(strings.Join(refs, "\n") + "\n")
	cmd.Stderr = os.Stderr

	out, err := cmd.Output()
	if err != nil {
		return nil, err
	}

	lines := strings.Split(strings.TrimSuffix(string(out), "\n"), "\n")
	if len(lines) != len(refs) {
		return nil, fmt.Errorf("git cat-file: want %d lines, got %q", len(refs), out)
	}

	// Anything but an object id is git's "<ref> missing" or "<ref> ambiguous".
	for i, line := range lines {
		if !isCommitHash(line) {
			lines[i] = ""
		}
	}

	return lines, nil
}

// rebasePickedCommit reads the commit a rebase is currently replaying.
func rebasePickedCommit(gitDir string) string {
	for _, name := range []string{"rebase-merge/stopped-sha", "rebase-merge/done", "rebase-apply/original-commit"} {
		//nolint:gosec // path is built from the git dir and a fixed name.
		data, err := os.ReadFile(filepath.Join(gitDir, filepath.FromSlash(name)))
		if err != nil {
			continue
		}

		lines := strings.Split(strings.TrimSpace(string(data)), "\n")
		fields := strings.Fields(lines[len(lines)-1])

		switch len(fields) {
		case 0:
			continue
		case 1:
			return fields[0] // a bare sha, as in stopped-sha
		default:
			// "<command> <sha> # subject", but `fixup -C <sha>` and (with
			// --rebase-merges) `merge -C <sha> <label>` put a flag in the middle.
			if strings.HasPrefix(fields[1], "-") && len(fields) > 2 {
				return fields[2]
			}

			return fields[1]
		}
	}

	return ""
}

// extractSesamDir unpacks the .sesam directory of `rev` into destDir. A worktree
// would be the obvious way, but `git worktree add` fires post-checkout, which
// would have sesam clean and reveal into the temporary tree.
func extractSesamDir(ctx context.Context, sesamDir, rev, destDir string) error {
	worktreeRoot, prefix, err := worktreePrefix(ctx, sesamDir)
	if err != nil {
		return err
	}

	if err := os.RemoveAll(destDir); err != nil {
		return err
	}

	//nolint:gosec // fixed git subcommand; rev is a sha we resolved ourselves.
	cmd := exec.CommandContext(ctx, "git", "archive", "--format=tar", rev, "--",
		filepath.ToSlash(filepath.Join(prefix, ".sesam")))
	cmd.Dir = worktreeRoot

	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}

	if err := cmd.Start(); err != nil {
		return err
	}

	if err := untar(out, destDir, filepath.ToSlash(prefix)); err != nil {
		_ = cmd.Wait()
		return err
	}

	return cmd.Wait()
}

// commitContaining finds a commit that carries the blob in `file`. Picking the
// wrong one is safe: its audit log would not vouch for the object either, and
// the verification refuses.
func commitContaining(ctx context.Context, worktreeRoot, file string) string {
	blob, err := gitOutput(ctx, worktreeRoot, "hash-object", "--", file)
	if err != nil {
		return ""
	}

	sha, err := gitOutput(ctx, worktreeRoot, "log", "--all", "--format=%H", "-n", "1", "--find-object="+blob)
	if err != nil {
		return ""
	}

	return sha
}
