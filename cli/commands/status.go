package commands

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"sort"
	"strings"

	"github.com/jedib0t/go-pretty/v6/list"
	"github.com/muesli/termenv"
	"github.com/urfave/cli/v3"
	"opensesam.org/sesam/repo"
)

func printDirectoryDiff(ctx context.Context, status *repo.Status, extraGitArgs []string) error {
	return runGitDiff(ctx, status.DiffDir, []string{"sealed/", "revealed/"}, extraGitArgs)
}

// gitDiffOptions returns the extra arguments for `git diff --no-index`. Only
// options pass: git cannot limit a diff of two directories to a path.
func gitDiffOptions(cmd *cli.Command) ([]string, error) {
	args := cmd.Args().Slice()
	for _, arg := range args {
		if !strings.HasPrefix(arg, "-") {
			return nil, fmt.Errorf("unexpected argument »%s«: only git diff options can be passed on", arg)
		}
	}
	return args, nil
}

// runGitDiff shows two trees inside diffDir with `git diff --no-index`,
// removing diffDir afterwards. targets are the paths to compare, relative to
// diffDir.
func runGitDiff(ctx context.Context, diffDir string, targets, extraGitArgs []string) error {
	defer func() {
		if err := os.RemoveAll(diffDir); err != nil {
			slog.Error("failed to remove diff dir", slog.Any("err", err))
		}
	}()

	if _, err := exec.LookPath("git"); err != nil {
		return fmt.Errorf("failed to find git in PATH - required for this command")
	}

	args := []string{
		"diff",
		"--no-index",
		"--color=auto",
	}

	args = append(args, extraGitArgs...)
	args = append(args, "--")
	args = append(args, targets...)

	cmd := exec.CommandContext(
		ctx,
		"git",
		args...,
	)
	cmd.Dir = diffDir
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Stdin = os.Stdin

	if err := cmd.Run(); err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			if exitErr.ExitCode() == 1 {
				// git diff's own convention: 1 means a difference was found,
				// not a failure.
				return &ExitCodeError{code: 1, print: false}
			}

			// Any other code (128, typically) is git reporting a real
			// failure
			return &ExitCodeError{code: exitErr.ExitCode(), print: true, err: fmt.Errorf("git diff: %w", err)}
		}

		return err
	}

	return nil
}

const colorDim = colorGrey

// glyphFor maps a secret state to a git-style single-character marker and its
// color. The character carries the meaning so it stays useful without color.
// Glyphs are single-width on purpose so the tree's leading column stays aligned.
func glyphFor(state repo.SecretState) (glyph, color string) {
	switch state {
	case repo.SecretStateConflicted:
		return "U", colorRed // unmerged - conflict markers present
	case repo.SecretStateDiverged:
		return "!", colorRed // edited here and replaced by git - pick a side
	case repo.SecretStateNotInSync:
		return "M", colorYellow // modified - needs seal
	case repo.SecretStateStale:
		return "S", colorBlue // stale - the object moved on, reveal takes it
	case repo.SecretStateRecipientsChanged:
		return "R", colorYellow // recipients changed - needs reseal
	case repo.SecretStateFileModeChanged:
		return "P", colorYellow // permissions differ from the mode - needs reveal
	case repo.SecretStateNoSealedPath:
		return "A", colorGreen // added - never sealed
	case repo.SecretStateNoRevealedPath:
		return "∅", colorBlue // sealed, not revealed here
	case repo.SecretStateUserHasNoAccess:
		return "x", colorRed // not a recipient
	case repo.SecretStateInSync:
		return "✓", colorDim // in sync
	case repo.SecretStateUnmanaged:
		return "?", colorDim // unmanaged
	default:
		return "?", colorDim
	}
}

// footerOrder fixes the order states appear in the summary line.
var footerOrder = []repo.SecretState{
	repo.SecretStateConflicted,
	repo.SecretStateDiverged,
	repo.SecretStateNotInSync,
	repo.SecretStateRecipientsChanged,
	repo.SecretStateFileModeChanged,
	repo.SecretStateStale,
	repo.SecretStateNoSealedPath,
	repo.SecretStateNoRevealedPath,
	repo.SecretStateUserHasNoAccess,
	repo.SecretStateInSync,
	repo.SecretStateUnmanaged,
}

// statusNode is a single node in the path tree built from revealed paths.
type statusNode struct {
	children map[string]*statusNode
	leaf     *repo.StatusForFile
}

func newStatusNode() *statusNode {
	return &statusNode{children: map[string]*statusNode{}}
}

func (n *statusNode) insert(file repo.StatusForFile) {
	cur := n

	parts := strings.Split(file.RevealedPath, "/")
	for i, part := range parts {
		child, ok := cur.children[part]
		if !ok {
			child = newStatusNode()
			cur.children[part] = child
		}
		cur = child
		if i == len(parts)-1 {
			f := file
			cur.leaf = &f
		}
	}
}

// emit walks the tree depth-first, appending directory and leaf lines to the
// list writer. Empty branches never exist because only visible files were
// inserted.
func (n *statusNode) emit(out *termenv.Output, l list.Writer, showUsers bool) {
	names := make([]string, 0, len(n.children))
	for name := range n.children {
		names = append(names, name)
	}
	sort.Strings(names)

	for _, name := range names {
		child := n.children[name]
		if child.leaf != nil && len(child.children) == 0 {
			l.AppendItem(renderLeaf(out, name, *child.leaf, showUsers))
			continue
		}

		l.AppendItem(out.String(name + "/").Foreground(out.Color(colorGrey)).String())
		l.Indent()
		child.emit(out, l, showUsers)
		l.UnIndent()
	}
}

// renderLeaf renders "<glyph> <name> (groups)" for a single secret.
func renderLeaf(out *termenv.Output, name string, file repo.StatusForFile, showUsers bool) string {
	glyph, color := glyphFor(file.State)
	line := out.String(glyph).Foreground(out.Color(color)).String() + " " + name

	elems := file.AccessGroups
	if showUsers {
		elems = file.AccessUsers
	}

	if len(elems) > 0 {
		line += " " + out.String(
			"("+strings.Join(elems, ", ")+")",
		).Foreground(out.Color(colorDim)).String()
	}

	return line
}

// printStatusTree renders the status as a tree rooted at ".". In-sync secrets
// and unmanaged files are hidden unless `all` is set, inaccessible ones unless
// `all` or `noAccess`; the footer counts every state regardless of what is shown.
func printStatusTree(w *strings.Builder, sesamDir string, status *repo.Status, all, noAccess, showUsers bool) {
	// Colors follow the terminal even though the text goes to w first.
	out := termenv.NewOutput(os.Stdout)

	counts := make(map[repo.SecretState]int, len(footerOrder))
	root := newStatusNode()
	visible := 0
	for _, file := range status.Files {
		counts[file.State]++
		if !all && (file.State == repo.SecretStateInSync ||
			file.State == repo.SecretStateUnmanaged ||
			(file.State == repo.SecretStateUserHasNoAccess && !noAccess)) {
			continue
		}
		// Render paths relative to the cwd, like git from a subdirectory.
		file.RevealedPath = DisplayPath(sesamDir, file.RevealedPath)
		root.insert(file)
		visible++
	}

	if visible > 0 {
		l := list.NewWriter()
		// Tweak the connected style so the manually printed "." root reads like
		// unix `tree`: the first top-level item is a branch (not a tree-start
		// corner) and a lone item is the last branch.
		style := list.StyleConnectedRounded
		style.CharItemTop = style.CharItemFirst
		style.CharItemSingle = style.CharItemBottom
		l.SetStyle(style)
		root.emit(out, l, showUsers)

		fmt.Fprintln(w, out.String(".").Foreground(out.Color(colorGrey)).String())
		fmt.Fprintln(w, l.Render())
	}

	// Summary: count every state, using the state's own name as the label.
	parts := make([]string, 0, len(footerOrder))
	for _, state := range footerOrder {
		n := counts[state]
		if n == 0 {
			continue
		}
		glyph, color := glyphFor(state)
		label := strings.ReplaceAll(state.String(), "_", " ")
		parts = append(parts, out.String(fmt.Sprintf("%s %d %s", glyph, n, label)).
			Foreground(out.Color(color)).String())
	}
	if len(parts) > 0 {
		fmt.Fprintln(w, "  "+strings.Join(parts, " · "))
	}
}

func HandleStatus(ctx context.Context, cmd *cli.Command, r *repo.Repo) error {
	diff := cmd.Bool("diff")
	json := cmd.Bool("json")

	if !diff && cmd.Args().Present() {
		return fmt.Errorf("unexpected argument »%s« (extra args are only for --diff)", cmd.Args().First())
	}
	diffArgs, err := gitDiffOptions(cmd)
	if err != nil {
		return err
	}

	status, err := r.Status(ctx, repo.StatusOpts{
		// JSON output has no diff and nobody would remove the decrypted copies.
		WriteDiffDirs: diff && !json,
		// The diff dir is for managed secrets only; the tree needs unmanaged
		// files so the footer can count them (they are hidden unless --all).
		IgnoreUnmanaged: diff,
		Sync:            syncOpts(ctx, r.SesamDir()),
	})
	if err != nil {
		return err
	}

	if json {
		return printJSON(status)
	}

	if diff {
		return printDirectoryDiff(ctx, status, diffArgs)
	}

	vstate, err := r.VerifiedState()
	if err != nil {
		return err
	}

	var text strings.Builder
	printStatusTree(&text, r.SesamDir(), status, cmd.Bool("all"), cmd.Bool("no-access"), cmd.Bool("users"))
	text.WriteString(rotationHint(vstate))
	// Objects git still lists as conflicted block finishing the operation, and
	// git checks that before any hook could stage them for the user.
	var unmergedDir string
	if out, _ := gitOutput(ctx, r.SesamDir(), "ls-files", "--unmerged", "--", ".sesam"); out != "" {
		unmergedDir = DisplayPath(r.SesamDir(), ".sesam")
	}
	printMergeHint(&text, mergeState(ctx, cmd.String("sesam-dir")), status, unmergedDir)
	return page(ctx, os.Stdout, text.String(), usePager(cmd))
}

func countState(status *repo.Status, state repo.SecretState) int {
	n := 0
	for _, f := range status.Files {
		if f.State == state {
			n++
		}
	}

	return n
}

// printMergeHint names the half-finished git operation and how to finish it.
// git status shows none of sesam's share of the work: revealed files are
// gitignored.
func printMergeHint(w *strings.Builder, kind mergeKind, status *repo.Status, unmergedDir string) {
	if !kind.InProgress() {
		return
	}

	conflicted := countState(status, repo.SecretStateConflicted)
	fmt.Fprintf(w, "\na %s is in progress.\n", kind)
	switch {
	case conflicted > 0 && kind.RunsPreCommit():
		fmt.Fprintf(w, "resolve the conflicted (U) secrets above\n")
	case conflicted > 0:
		// Nothing runs a hook when this ends, so the resolution has to be sealed by hand.
		fmt.Fprintf(w, "resolve the conflicted (U) secrets above, then run »sesam seal«\n")
	default:
		fmt.Fprintf(w, "nothing left to resolve - review the merged secrets\n")
	}

	if countState(status, repo.SecretStateStale) > 0 {
		if kind.RunsPreCommit() {
			fmt.Fprintf(w, "the stale (S) secrets take the incoming version when you finish\n")
		} else {
			fmt.Fprintf(w, "run »sesam reveal« to give the stale (S) secrets the incoming version\n")
		}
	}

	if countState(status, repo.SecretStateDiverged) > 0 {
		fmt.Fprintf(w, "the diverged (!) secrets were edited here and replaced by the %s:\n", kind)
		fmt.Fprintf(w, "  %s\n", waysOut)
	}

	if cont := kind.ContinueCmd(); cont != "" {
		if unmergedDir != "" {
			fmt.Fprintf(w, "then »git add %s« (git still lists objects in it as conflicted)\n", unmergedDir)
		}
		fmt.Fprintf(w, "and finish with »%s«\n", cont)
	} else {
		fmt.Fprintf(w, "and »git add« them (a conflicted »git stash pop« ends up here)\n")
	}

	if abort := kind.AbortCmd(); abort != "" {
		fmt.Fprintf(w, "or start over with »%s« followed by »sesam reveal --all«\n", abort)
	}
}
