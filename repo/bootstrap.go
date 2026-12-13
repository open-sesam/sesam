package repo

import (
	"bytes"
	"context"
	_ "embed"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"text/template"

	"github.com/sahib/renameio/v2"
	"opensesam.org/sesam/core"
)

//go:embed assets/gitignore.default
var gitignoreTemplate string

//go:embed assets/gitattributes.default
var gitattributesTemplate string

//go:embed assets/README.default
var sesamReadmeTemplate string

//go:embed assets/config.default
var configTemplate string

// ErrNoGit is returned when an operation needs git but there is no repository.
var ErrNoGit = errors.New("no git repository")

// ErrNoSesamDir is returned when a repo is loaded from a directory without .sesam.
var ErrNoSesamDir = errors.New("no sesam repository")

// ErrLocked is returned when another process holds the repository lock for
// longer than the lock timeout.
var ErrLocked = errors.New("repository is locked by another sesam process")

// resolveSesamDirAndGit resolves the sesam repository root and opens the git
// repository close to it.
//
// It starts at sesamPath and walks upward until the git worktree root,
// returning the first directory that contains .sesam. If none is found, it
// returns sesamPath (used by init before .sesam exists). With noGit a missing
// git repository is no error: the walk goes up to the filesystem root and the
// returned handle is nil.
func resolveSesamDirAndGit(ctx context.Context, sesamPath string, noGit bool) (string, *core.Git, error) {
	if strings.TrimSpace(sesamPath) == "" {
		sesamPath = "."
	}

	absPath, err := filepath.Abs(filepath.Clean(sesamPath))
	if err != nil {
		return "", nil, fmt.Errorf("failed to resolve repo path %s: %w", sesamPath, err)
	}

	repoInfo, err := os.Stat(absPath)
	if err != nil {
		return "", nil, fmt.Errorf("failed to access repo path %s: %w", absPath, err)
	}

	if !repoInfo.IsDir() {
		return "", nil, fmt.Errorf("repo path %s is not a directory", absPath)
	}

	var worktreeRoot string // empty: no git, search up to the filesystem root
	gitRepo, err := core.OpenGit(ctx, absPath)
	switch {
	case err == nil:
		worktreeRoot = filepath.Clean(gitRepo.Root())
	case !noGit:
		return "", nil, fmt.Errorf("%w found at %s: %w", ErrNoGit, absPath, err)
	default:
		gitRepo = nil
	}

	current := absPath
	for {
		if _, err := os.Stat(filepath.Join(current, sesamSuffix)); err == nil {
			return current, gitRepo, nil
		}

		if current == worktreeRoot {
			break
		}

		parent := filepath.Dir(current)
		if parent == current {
			break
		}
		current = parent
	}

	return absPath, gitRepo, nil
}

// resolveSesamDir is a convenience wrapper that drops the git handle.
func resolveSesamDir(ctx context.Context, sesamPath string) (string, error) {
	sesamDir, _, err := resolveSesamDirAndGit(ctx, sesamPath, false)
	return sesamDir, err
}

func isInitialized(sesamRoot string) error {
	configPath := filepath.Join(sesamRoot, "sesam.yml")
	sesamDir := filepath.Join(sesamRoot, sesamSuffix)

	if _, err := os.Stat(configPath); err == nil {
		return fmt.Errorf("repository already has sesam config at %s", configPath)
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("failed to access %s: %w", configPath, err)
	}

	if _, err := os.Stat(sesamDir); err == nil {
		return fmt.Errorf("repository already has sesam directory at %s", sesamDir)
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("failed to access %s: %w", sesamDir, err)
	}

	return nil
}

func ensureSesamDirs(sesamDir string) error {
	dirs := []string{
		filepath.Join(sesamDir, sesamSuffix),
		filepath.Join(sesamDir, sesamSuffix, "signkeys"),
		filepath.Join(sesamDir, sesamSuffix, "tmp"),
	}

	for _, dir := range dirs {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("failed to create directory %s: %w", dir, err)
		}
	}

	slog.Debug("initialized sesam directory", slog.String("path", filepath.Join(sesamDir, sesamSuffix)))
	return nil
}

func createInitialConfig(configPath, initialUser string, initialRecipients []string, withReadme bool) error {
	if _, err := os.Stat(configPath); err == nil {
		return fmt.Errorf("config already exists at %s", configPath)
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("failed to access config path %s: %w", configPath, err)
	}

	if err := os.MkdirAll(filepath.Dir(configPath), 0o700); err != nil {
		return fmt.Errorf("failed to create config directory for %s: %w", configPath, err)
	}

	tmpl, err := template.
		New("config.default").
		Delims("[[", "]]").
		Funcs(template.FuncMap{"yaml": quoteYAMLString}).
		Parse(configTemplate)
	if err != nil {
		return fmt.Errorf("failed to parse config template: %w", err)
	}

	var out bytes.Buffer
	err = tmpl.Execute(&out, struct {
		InitialUser       string
		InitialRecipients []string
		Readme            bool
	}{
		InitialUser:       initialUser,
		InitialRecipients: initialRecipients,
		Readme:            withReadme,
	})
	if err != nil {
		return fmt.Errorf("failed to render config template: %w", err)
	}

	if err := renameio.WriteFile(configPath, out.Bytes(), 0o600); err != nil {
		return fmt.Errorf("failed to create sample config %s: %w", configPath, err)
	}

	slog.Debug("created sample config", slog.String("path", configPath))
	return nil
}

func quoteYAMLString(value string) string {
	escaped := strings.ReplaceAll(value, "'", "''")
	return "'" + escaped + "'"
}

func configureGitIntegration(ctx context.Context, gitRepo *core.Git, sesamDir string, opts RepoInitOpts) error {
	opts.PrintStep("Adjusting .gitignore to ignore all revealed files…")
	if err := ensureDefaultGitIgnore(sesamDir); err != nil {
		return err
	}

	opts.PrintStep("Telling git when to call sesam…")
	suffix, err := sesamSubsectionSuffix(gitRepo, sesamDir)
	if err != nil {
		return err
	}
	if err := ensureDefaultGitAttributes(sesamDir, suffix); err != nil {
		return err
	}

	opts.PrintStep("Adjusting git config…")
	if err := ensureGitConfig(ctx, gitRepo, sesamDir, opts); err != nil {
		return err
	}

	return nil
}

func ensureDefaultGitIgnore(sesamDir string) error {
	gitignorePath := filepath.Join(sesamDir, ".gitignore")
	return appendMissingLines(gitignorePath, gitignoreTemplate, 0o600)
}

func ensureDefaultGitAttributes(sesamDir, suffix string) error {
	content, err := renderGitAttributes(suffix)
	if err != nil {
		return err
	}
	return appendMissingLines(filepath.Join(sesamDir, ".gitattributes"), content, 0o600)
}

func clearGitAttributes(sesamDir, suffix string) error {
	content, err := renderGitAttributes(suffix)
	if err != nil {
		return err
	}
	return removeManagedLines(filepath.Join(sesamDir, ".gitattributes"), content, 0o600)
}

func clearGitIgnore(sesamDir string) error {
	gitignorePath := filepath.Join(sesamDir, ".gitignore")
	return removeManagedLines(gitignorePath, gitignoreTemplate, 0o600)
}

// gitConfigEntry is one git-config key sesam manages, together with the value
// `sesam init` installs for it.
type gitConfigEntry struct {
	display    string // dotted path, e.g. "merge.sesam-merge-secret.driver"
	section    string
	subsection string // empty for plain sections such as "alias"
	option     string
	value      string
	report     bool
}

// listKey is key as `git config --list` prints it: section and option
// lowercased, the subsection kept as is.
func (e gitConfigEntry) listKey() string {
	if e.subsection == "" {
		return strings.ToLower(e.section + "." + e.option)
	}
	return strings.ToLower(e.section) + "." + e.subsection + "." + strings.ToLower(e.option)
}

// key is the real git-config key; display may leave out the per-repo suffix.
func (e gitConfigEntry) key() string {
	if e.subsection == "" {
		return e.section + "." + e.option
	}
	return e.section + "." + e.subsection + "." + e.option
}

// gitAliasCmd is what `git sesam` runs. git executes `!` aliases from the
// worktree root, so with a nested sesam dir a bare `!sesam` would look for
// `.sesam/` at the root and resolve relative arguments against it. git exports
// the caller's subdirectory as GIT_PREFIX (empty at the root), so go back there
// first: `git sesam` then behaves exactly like `sesam` run where the user is.
const gitAliasCmd = `!cd -- "${GIT_PREFIX:-.}" && exec sesam`

// expectedGitConfig returns the git-config entries `sesam init` installs for the
// repository at sesamDir. It is the single source of truth for both writing the
// config (ensureGitConfig) and checking it (CheckGitConfig); the driver command
// strings come from sesamCmd, so writer and checker can never drift.
func expectedGitConfig(ctx context.Context, r *core.Git, sesamDir string) ([]gitConfigEntry, error) {
	// Every git driver below is `sesam <subcommand>` run through the
	// shell with cwd = worktree root; for nested layouts each one
	// needs the same --sesam-dir treatment to find `.sesam/`.
	mergeSecretCmd, err := sesamCmd(r, sesamDir, "merge", "secret", "%O", "%A", "%B", "%L", "%P")
	if err != nil {
		return nil, err
	}

	mergeLogCmd, err := sesamCmd(r, sesamDir, "merge", "log", "%O", "%A", "%B", "%L", "%P")
	if err != nil {
		return nil, err
	}

	textconvCmd, err := sesamCmd(r, sesamDir, "show", "--textconv")
	if err != nil {
		return nil, err
	}

	preCommitCmd, err := sesamCmd(r, sesamDir, "hook", "pre-commit")
	if err != nil {
		return nil, err
	}

	postCheckoutCmd, err := sesamCmd(r, sesamDir, "hook", "post-checkout")
	if err != nil {
		return nil, err
	}

	preMergeCommitCmd, err := sesamCmd(r, sesamDir, "hook", "pre-merge-commit")
	if err != nil {
		return nil, err
	}

	postMergeCmd, err := sesamCmd(r, sesamDir, "hook", "post-merge")
	if err != nil {
		return nil, err
	}

	// suffix uniquifies the subsection names per sesam repo so several sesam
	// repos can coexist in one git repo without clobbering each other's config
	// (and, for hooks, so all of them fire). It also lands in .gitattributes as
	// the driver name; keep the two in sync via this one function. The display
	// path stays unsuffixed so `sesam doctor` shows stable labels.
	suffix, err := sesamSubsectionSuffix(r, sesamDir)
	if err != nil {
		return nil, err
	}

	baseEntries := []gitConfigEntry{
		{"merge.sesam-merge-secret.name", "merge", "sesam-merge-secret" + suffix, "name", "sesam-secret merge driver", false},
		{"merge.sesam-merge-secret.driver", "merge", "sesam-merge-secret" + suffix, "driver", mergeSecretCmd, true},
		{"merge.sesam-merge-log.name", "merge", "sesam-merge-log" + suffix, "name", "sesam-audit-log merge driver", false},
		{"merge.sesam-merge-log.driver", "merge", "sesam-merge-log" + suffix, "driver", mergeLogCmd, true},
		{"merge.sesam-ours.driver", "merge", "sesam-ours" + suffix, "driver", "true", true},
		{"diff.sesam-diff.textconv", "diff", "sesam-diff" + suffix, "textconv", textconvCmd, true},
		{"alias.sesam", "alias", "", "sesam", gitAliasCmd, true},
	}

	// An unreadable version (no git in $PATH, say) means no config-based hooks:
	// this also runs on the read-only doctor/nudge path, where it must never
	// fail - let alone panic on the nil version.
	var gitSupportsConfigHooks bool
	switch ver, err := ReadGitVersion(ctx); {
	case err != nil || ver == nil:
		slog.Warn("failed to figure out git --version", slog.Any("err", err))
	case ver.LessThan(MinGitVersion):
		slog.Warn("hooks require git >= " + MinGitVersion.String())
	default:
		gitSupportsConfigHooks = true
	}

	if gitSupportsConfigHooks {
		baseEntries = append(baseEntries, []gitConfigEntry{
			{"hook.sesam-precommit.event", "hook", "sesam-precommit" + suffix, "event", "pre-commit", false},
			{"hook.sesam-precommit.command", "hook", "sesam-precommit" + suffix, "command", wrapHookCmd(preCommitCmd), true},
			{"hook.sesam-postcheckout.event", "hook", "sesam-postcheckout" + suffix, "event", "post-checkout", false},
			{"hook.sesam-postcheckout.command", "hook", "sesam-postcheckout" + suffix, "command", wrapHookCmd(postCheckoutCmd), true},
			{"hook.sesam-premergecommit.event", "hook", "sesam-premergecommit" + suffix, "event", "pre-merge-commit", false},
			{"hook.sesam-premergecommit.command", "hook", "sesam-premergecommit" + suffix, "command", wrapHookCmd(preMergeCommitCmd), true},
			{"hook.sesam-postmerge.event", "hook", "sesam-postmerge" + suffix, "event", "post-merge", false},
			{"hook.sesam-postmerge.command", "hook", "sesam-postmerge" + suffix, "command", wrapHookCmd(postMergeCmd), true},
		}...)
	}

	return baseEntries, nil
}

func ensureGitConfig(ctx context.Context, r *core.Git, sesamDir string, opts RepoInitOpts) error {
	entries, err := expectedGitConfig(ctx, r, sesamDir)
	if err != nil {
		return err
	}

	set := func(prefix string) error {
		for _, entry := range entries {
			if strings.HasPrefix(entry.display, prefix) {
				if err := gitConfigLocal(ctx, sesamDir, "--replace-all", entry.key(), entry.value); err != nil {
					return err
				}
			}
		}
		return nil
	}

	steps := []struct {
		enabled bool
		msg     string
		prefix  string
	}{
		{opts.GitConfigOpts.InstallMerge, "  • Installing merge driver…", "merge."},
		{opts.GitConfigOpts.InstallDiff, "  • Installing diff driver…", "diff."},
		{opts.GitConfigOpts.InstallAlias, "  • Making sure sesam can be called as »git sesam«…", "alias.sesam"},
		{opts.GitConfigOpts.InstallHooks, "  • Installing git hooks…", "hook."},
	}
	for _, step := range steps {
		if !step.enabled {
			continue
		}
		opts.PrintStep(step.msg)
		if err := set(step.prefix); err != nil {
			return err
		}
	}

	return nil
}

func clearGitConfig(ctx context.Context, r *core.Git, sesamDir, sectionPrefix string) error {
	entries, err := expectedGitConfig(ctx, r, sesamDir)
	if err != nil {
		return fmt.Errorf("expected config: %w", err)
	}

	for _, entry := range entries {
		if !strings.HasPrefix(entry.section, sectionPrefix) {
			continue
		}

		if entry.subsection == "" {
			err = gitConfigLocal(ctx, sesamDir, "--unset-all", entry.key())
		} else {
			section := entry.section + "." + entry.subsection
			var exists bool
			if exists, err = gitConfigHasSection(ctx, sesamDir, section); err == nil && exists {
				err = gitConfigLocal(ctx, sesamDir, "--remove-section", section)
			}
		}
		if err != nil && !errors.Is(err, errGitConfigMissing) {
			return err
		}
	}

	return nil
}

// errGitConfigMissing is returned by gitConfigLocal when the key to unset does
// not exist.
var errGitConfigMissing = errors.New("not set")

// gitConfigLocal runs `git config --local` in sesamDir. go-git's SetConfig
// would rewrite the whole file through its own model, dropping comments,
// repeated keys such as insteadOf and turning pushurl into a second url.
func gitConfigLocal(ctx context.Context, sesamDir string, args ...string) error {
	//nolint:gosec // fixed git subcommand; keys and values are sesam's own.
	cmd := exec.CommandContext(ctx, "git", append([]string{"-C", sesamDir, "config", "--local"}, args...)...)
	out, err := cmd.CombinedOutput()
	if err == nil {
		return nil
	}

	// --unset-all exits 5 for a missing key.
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) && exitErr.ExitCode() == 5 {
		return errGitConfigMissing
	}

	return fmt.Errorf("git config %s: %w: %s", strings.Join(args, " "), err, bytes.TrimSpace(out))
}

// gitConfigHasSection reports whether the local git config has any key in
// section ("<name>.<subsection>"). --remove-section on a missing section only
// says so in a translated message, so we ask first.
func gitConfigHasSection(ctx context.Context, sesamDir, section string) (bool, error) {
	err := gitConfigLocal(ctx, sesamDir, "--get-regexp", "^"+regexp.QuoteMeta(section)+`\.`)

	// --get-regexp exits 1 when nothing matches.
	var exitErr *exec.ExitError
	switch {
	case err == nil:
		return true, nil
	case errors.As(err, &exitErr) && exitErr.ExitCode() == 1:
		return false, nil
	default:
		return false, err
	}
}

// gitConfigGet runs `git config --get` in dir, e.g. with "--local", key. It
// returns the last value when the key is set several times, "" when it is unset.
func gitConfigGet(ctx context.Context, dir string, args ...string) (string, error) {
	//nolint:gosec // fixed git subcommand; keys are sesam's own.
	cmd := exec.CommandContext(ctx, "git", append([]string{"-C", dir, "config", "--get"}, args...)...)
	out, err := cmd.Output()
	if err != nil {
		// --get exits 1 for a missing key.
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) && exitErr.ExitCode() == 1 {
			return "", nil
		}

		return "", fmt.Errorf("git config --get %s: %w", strings.Join(args, " "), err)
	}

	return strings.TrimSuffix(string(out), "\n"), nil
}

// gitConfigList reads the git config of dir in one go, args selecting the
// scope (e.g. "--local"; none for the effective config). A key set several
// times maps to its last value, like `git config --get`.
func gitConfigList(ctx context.Context, dir string, args ...string) (map[string]string, error) {
	//nolint:gosec // fixed git subcommand; args are sesam's own.
	cmd := exec.CommandContext(ctx, "git", slices.Concat([]string{"-C", dir, "config", "--list", "-z"}, args)...)
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("git config --list %s: %w", strings.Join(args, " "), err)
	}

	// Each entry is "<key>\n<value>\0"; a key without value has no newline.
	config := make(map[string]string)
	for entry := range strings.SplitSeq(string(out), "\x00") {
		if entry == "" {
			continue
		}

		key, value, _ := strings.Cut(entry, "\n")
		config[key] = value
	}

	return config, nil
}

// sesamSubsectionSuffix returns the suffix appended to sesam's git-config
// subsection names (and the driver names in .gitattributes) so several sesam
// repos can coexist in one git repo without clobbering each other. It is empty
// for a repo at the worktree root; otherwise it is "-" + the worktree-relative
// sesam dir, percent-encoded (url.PathEscape) so it is a valid, whitespace-free
// git-config subsection name and .gitattributes driver token.
//
// Note: the suffix pins the sesam dir at install time. Moving the sesam dir
// (e.g. `git mv`) leaves stale names and a wrong --sesam-dir in the command;
// re-run `sesam init` to refresh the git integration after such a move.
func sesamSubsectionSuffix(r *core.Git, sesamDir string) (string, error) {
	rel, err := core.SesamGitPrefix(r, sesamDir)
	if err != nil {
		return "", err
	}
	if rel == "." || rel == "" {
		return "", nil
	}
	return "-" + url.PathEscape(rel), nil
}

// renderGitAttributes fills the .gitattributes template with the per-repo driver
// suffix so its merge=/diff= references match the installed git-config
// subsections (see sesamSubsectionSuffix).
func renderGitAttributes(suffix string) (string, error) {
	tmpl, err := template.New("gitattributes").Parse(gitattributesTemplate)
	if err != nil {
		return "", fmt.Errorf("parse gitattributes template: %w", err)
	}

	var out bytes.Buffer
	if err := tmpl.Execute(&out, struct{ Suffix string }{Suffix: suffix}); err != nil {
		return "", fmt.Errorf("render gitattributes template: %w", err)
	}
	return out.String(), nil
}

// wrapHookCmd makes a config-based hook a no-op when sesam is not on PATH,
// instead of aborting the commit/checkout with "command not found". git runs the
// value as `sh -c '<value> "$@"' … <hook-args>`, so the sesam invocation must
// stay last for the appended "$@" to reach it. When sesam is present its exit
// status is honored, so pre-commit can still block a bad commit.
func wrapHookCmd(sesamHookCmd string) string {
	return "command -v sesam >/dev/null 2>&1 || exit 0; exec " + sesamHookCmd
}

// sesamCmd builds a shell-safe `sesam ...` invocation suitable for git
// config strings. The --sesam-dir flag is included only when
// sesamDir is not the worktree root, and its value is shell-quoted.
// Subcommand args are emitted as-is - callers must pass already-safe
// tokens, e.g. git's %X placeholders or fixed verbs.
//
// The flag is positioned at the top level (`sesam --sesam-dir=... sub`)
// so it's uniformly attached to the binary regardless of how deep the
// subcommand path is.
func sesamCmd(r *core.Git, sesamDir string, args ...string) (string, error) {
	rel, err := core.SesamGitPrefix(r, sesamDir)
	if err != nil {
		return "", err
	}
	parts := []string{"sesam"}
	if rel != "." && rel != "" {
		parts = append(parts, "--sesam-dir="+shellQuote(rel))
	}
	parts = append(parts, args...)
	return strings.Join(parts, " "), nil
}

// shellQuote returns s wrapped in POSIX single-quotes if it contains
// any character that the shell would interpret. Inner single quotes
// are escaped via the standard '\” dance ("close, escaped quote, open").
// For ordinary paths (alphanumerics, /, -, _, .) this returns s
// unchanged.
func shellQuote(s string) string {
	const safeMeta = "/-_.+:@~"
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z',
			r >= 'A' && r <= 'Z',
			r >= '0' && r <= '9',
			strings.ContainsRune(safeMeta, r):
			continue
		default:
			return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
		}
	}
	return s
}

// hasLine reports whether content holds line as a whole line. A substring test
// would see "*" in "build/*" and skip the catch-all ignore rule.
func hasLine(content, line string) bool {
	for l := range strings.Lines(content) {
		if strings.TrimSpace(l) == line {
			return true
		}
	}
	return false
}

func appendMissingLines(path, content string, mode os.FileMode) error {
	var existing string
	fileMissing := false
	if data, err := os.ReadFile(path); err == nil { //nolint:gosec
		existing = string(data)
	} else if os.IsNotExist(err) {
		fileMissing = true
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("failed to access %s: %w", path, err)
	}

	b := strings.Builder{}
	b.WriteString(existing)

	for line := range strings.SplitSeq(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}

		if hasLine(existing, line) {
			continue
		}

		if b.Len() > 0 && !strings.HasSuffix(b.String(), "\n") {
			b.WriteString("\n")
		}

		b.WriteString(line)
		b.WriteString("\n")
	}

	if b.String() == existing {
		if fileMissing {
			if err := renameio.WriteFile(path, []byte(existing), mode); err != nil {
				return fmt.Errorf("failed to create %s: %w", path, err)
			}
		}

		return nil
	}

	if err := renameio.WriteFile(path, []byte(b.String()), mode); err != nil {
		return fmt.Errorf("failed to update %s: %w", path, err)
	}

	return nil
}

// removeManagedLines strips every line sesam appended (the non-blank lines of
// content, matched after trimming, as appendMissingLines writes them) from the
// file at path, keeping any lines the user added. If nothing sesam-managed is
// left the file is removed, since sesam created it. A missing file is a no-op.
func removeManagedLines(path, content string, mode os.FileMode) error {
	data, err := os.ReadFile(path) //nolint:gosec
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("failed to access %s: %w", path, err)
	}

	managed := make(map[string]bool)
	for line := range strings.SplitSeq(content, "\n") {
		if line = strings.TrimSpace(line); line != "" {
			managed[line] = true
		}
	}

	kept := make([]string, 0)
	for _, line := range strings.Split(string(data), "\n") {
		if managed[strings.TrimSpace(line)] {
			continue
		}
		kept = append(kept, line)
	}

	remaining := strings.Join(kept, "\n")
	if strings.TrimSpace(remaining) == "" {
		// Only sesam's lines were in the file: drop the file sesam created.
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("failed to remove %s: %w", path, err)
		}
		return nil
	}

	if err := renameio.WriteFile(path, []byte(remaining), mode); err != nil {
		return fmt.Errorf("failed to update %s: %w", path, err)
	}
	return nil
}

func ensureSesamReadme(sesamDir string) error {
	readmePath := filepath.Join(sesamDir, "README.md")
	if _, err := os.Stat(readmePath); err == nil {
		return nil
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("failed to access %s: %w", readmePath, err)
	}

	if err := renameio.WriteFile(readmePath, []byte(sesamReadmeTemplate), 0o600); err != nil {
		return fmt.Errorf("failed to create sesam readme %s: %w", readmePath, err)
	}

	slog.Debug("created sesam readme", slog.String("path", readmePath))
	return nil
}

func stageInitFiles(ctx context.Context, sesamDir string) {
	if err := gitAdd(ctx, sesamDir, "sesam.yml", ".gitignore", ".gitattributes", sesamSuffix); err != nil {
		slog.Warn("failed to stage init files", slog.Any("error", err))
	}
}
