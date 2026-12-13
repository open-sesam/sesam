package repo

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"opensesam.org/sesam/core"
)

// GitConfigCheck reports whether one git-config entry sesam manages matches the
// value `sesam init` would install.
type GitConfigCheck struct {
	Path     string // dotted path, e.g. "merge.sesam-merge-secret.driver"
	Expected string
	Actual   string // empty when unset
	OK       bool
}

// ManagedFileCheck reports which expected lines are missing from a file sesam
// maintains (.gitignore / .gitattributes).
type ManagedFileCheck struct {
	Path    string // absolute path that was inspected
	Exists  bool
	Missing []string
}

// GitWorktreeRoot opens the git repository containing dir (searching upward for
// a .git) and returns the absolute path of its worktree root. It errors when
// dir is not inside a git repository.
func GitWorktreeRoot(ctx context.Context, dir string) (string, error) {
	g, err := core.OpenGit(ctx, dir)
	if err != nil {
		return "", err
	}

	return g.Root(), nil
}

// GitDir is GitWorktreeRoot's counterpart for the absolute git dir, which for a
// linked worktree is its own and not the main one.
func GitDir(ctx context.Context, dir string) (string, error) {
	g, err := core.OpenGit(ctx, dir)
	if err != nil {
		return "", err
	}

	return g.GitDir(), nil
}

// CheckGitConfig compares the git-config entries sesam surfaces in `sesam
// doctor` (those flagged report in expectedGitConfig - merge/diff/alias and, on
// git >= 2.54, the hook commands) against what `sesam init` would install for
// the repo at sesamDir.
func CheckGitConfig(ctx context.Context, sesamDir string) ([]GitConfigCheck, error) {
	resolvedDir, gitRepo, err := resolveSesamDirAndGit(ctx, sesamDir, false)
	if err != nil {
		return nil, err
	}

	entries, err := expectedGitConfig(ctx, gitRepo, resolvedDir)
	if err != nil {
		return nil, err
	}

	local, err := gitConfigList(ctx, resolvedDir, "--local")
	if err != nil {
		return nil, fmt.Errorf("read local git config: %w", err)
	}

	var checks []GitConfigCheck
	for _, e := range entries {
		if !e.report {
			continue
		}

		actual := local[e.listKey()]

		checks = append(checks, GitConfigCheck{
			Path:     e.display,
			Expected: e.value,
			Actual:   actual,
			OK:       actual == e.value,
		})
	}

	return checks, nil
}

// CheckGitIgnore reports whether the repo's .gitignore still contains the lines
// `sesam init` writes.
func CheckGitIgnore(ctx context.Context, sesamDir string) (ManagedFileCheck, error) {
	return checkManagedFile(ctx, sesamDir, ".gitignore", gitignoreTemplate)
}

// CheckGitAttributes reports whether the repo's .gitattributes still contains
// the lines `sesam init` writes. The template carries a per-repo {{.Suffix}} in
// its driver names, so it must be rendered with the repo's suffix first -
// comparing the raw template would hunt for the literal placeholder and always
// report a mismatch.
func CheckGitAttributes(ctx context.Context, sesamDir string) (ManagedFileCheck, error) {
	resolvedDir, gitRepo, err := resolveSesamDirAndGit(ctx, sesamDir, false)
	if err != nil {
		return ManagedFileCheck{}, err
	}

	suffix, err := sesamSubsectionSuffix(gitRepo, resolvedDir)
	if err != nil {
		return ManagedFileCheck{}, err
	}

	rendered, err := renderGitAttributes(suffix)
	if err != nil {
		return ManagedFileCheck{}, err
	}

	return checkManagedFile(ctx, sesamDir, ".gitattributes", rendered)
}

func checkManagedFile(ctx context.Context, sesamDir, name, template string) (ManagedFileCheck, error) {
	resolvedDir, err := resolveSesamDir(ctx, sesamDir)
	if err != nil {
		return ManagedFileCheck{}, err
	}

	path := filepath.Join(resolvedDir, name)
	res := ManagedFileCheck{Path: path}

	data, err := os.ReadFile(path) //nolint:gosec // path derived from the repo root
	if err != nil {
		if os.IsNotExist(err) {
			res.Missing = templateLines(template)
			return res, nil
		}
		return res, fmt.Errorf("read %s: %w", path, err)
	}

	res.Exists = true
	existing := string(data)
	for _, line := range templateLines(template) {
		// Mirror appendMissingLines' membership test so the check agrees
		// with what init would (not) re-append.
		if hasLine(existing, line) {
			continue
		}
		res.Missing = append(res.Missing, line)
	}

	return res, nil
}

// templateLines returns the significant (non-blank, non-comment) lines of a
// managed-file template - the ones whose presence actually matters.
func templateLines(template string) []string {
	var lines []string
	for _, raw := range strings.Split(template, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		lines = append(lines, line)
	}
	return lines
}
