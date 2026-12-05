package repo

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/sahib/renameio/v2"
	"opensesam.org/sesam/core"
	sesamConf "opensesam.org/sesam/repo/config"
	"opensesam.org/sesam/repo/diff"
)

// View is a consistent, read-only window onto a sesam state. It is embedded in
// both Repo (the live, committed state) and Stage (a fork-bound, staged state),
// so the read API is shared and a Stage's reads transparently reflect its own
// uncommitted writes.
//
// A View never creates its own resources directly: Repo.Load/Init build the
// live one and Stage forks one. The mutex is shared by pointer with the owning
// Repo so live reads and a stage's reads/commit serialize against each other.
type View struct {
	// mu is shared (by pointer) with the owning Repo and any open Stage so all
	// operations serialize on one lock (the managers are not goroutine-safe).
	mu *sync.Mutex

	// sesamDir is the absolute path the root is anchored at; kept for git
	// interop, the directory swap and worktree-side paths.
	sesamDir string

	// root confines all sesam file I/O to the repository.
	root *os.Root

	opts     RepoOpts
	pluginUI *core.PluginUI
	gitRepo  *core.Git

	whoami string

	identityPaths []string
	identities    core.Identities

	auditLog *core.AuditLog
	keyring  core.Keyring
	vstate   *core.VerifiedState
	secret   *core.SecretManager
	user     *core.UserManager

	config *sesamConf.Config
}

func (v *View) isClosed() bool {
	return v.auditLog == nil
}

// cfg returns the repo config, loading sesam.yml on first use and caching it.
// Caller must hold v.mu (matching expandSecretFiles/secretsUnder). This is the
// canonical config access point for staged writes today and read paths (apply,
// the config commands) later.
// configFileName is the declared state's entry file, relative to the sesam dir.
const configFileName = "sesam.yml"

func (v *View) cfg() (*sesamConf.Config, error) {
	if v.config == nil {
		c, err := v.loadConfig()
		if err != nil {
			return nil, fmt.Errorf("load config: %w", err)
		}
		v.config = c
	}
	return v.config, nil
}

// loadConfig reads sesam.yml and every sub-config, fresh from disk.
func (v *View) loadConfig() (*sesamConf.Config, error) {
	return sesamConf.Load(v.root, configFileName)
}

// closeState closes the audit log and drops the verified state. The root and
// lock are shared/owned by the Repo and are not touched here.
func (v *View) closeState() error {
	return v.closeStateQuiet(true)
}

func (v *View) closeStateQuiet(warnPendingSeal bool) error {
	var errs []error
	if v.auditLog != nil {
		if err := v.auditLog.Close(); err != nil {
			errs = append(errs, fmt.Errorf("close audit log: %w", err))
		}
		v.auditLog = nil
	}

	if v.vstate != nil {
		// A pending seal means unsealed changes sit on disk; nudge the user to
		// seal before committing. Suppressed mid-merge, where the seal is
		// intentionally deferred to the finalize pre-commit.
		if srs := v.vstate.SealRequiredSeqID; warnPendingSeal && srs > 0 && !v.opts.InMerge {
			slog.Warn(
				"a seal is pending - please run `sesam seal` before committing!",
				slog.Uint64("seq_id", srs),
			)
		}
		v.vstate = nil
	}

	return errors.Join(errs...)
}

type UserInfo struct {
	core.VerifiedUser
	Config sesamConf.User `json:"config"`
}

// ListUsers returns the users currently in the audit log.
func (v *View) ListUsers() ([]UserInfo, error) {
	v.mu.Lock()
	defer v.mu.Unlock()

	if v.isClosed() {
		return nil, ErrClosed
	}

	cfg, err := v.cfg()
	if err != nil {
		return nil, err
	}

	cfgUsers, err := cfg.Users()
	if err != nil {
		return nil, err
	}

	combinedInfo := func(vu core.VerifiedUser) UserInfo {
		idx := slices.IndexFunc(cfgUsers, func(s sesamConf.User) bool {
			return s.Name == vu.Name
		})

		info := UserInfo{
			VerifiedUser: vu,
		}

		if idx >= 0 {
			info.Config = cfgUsers[idx]
		}

		return info
	}

	out := make([]UserInfo, 0, len(v.vstate.Users))
	for idx := range v.vstate.Users {
		out = append(out, combinedInfo(v.vstate.Users[idx]))
	}

	return out, nil
}

// ListSecrets returns the secrets currently managed by sesam.
func (v *View) ListSecrets(paths []string) ([]SecretInfo, error) {
	v.mu.Lock()
	defer v.mu.Unlock()

	if v.isClosed() {
		return nil, ErrClosed
	}

	cfg, err := v.cfg()
	if err != nil {
		return nil, err
	}

	// Merged paths are repo-relative; Secrets() keeps them relative to the
	// sub-config that declares them.
	doc, err := cfg.Merged()
	if err != nil {
		return nil, err
	}

	cfgSecrets := make(map[string]sesamConf.Secret, len(doc.Secrets))
	for _, s := range doc.Secrets {
		cfgSecrets[filepath.FromSlash(s.Path)] = s
	}

	revealModes, err := v.revealModes()
	if err != nil {
		return nil, err
	}

	combinedInfo := func(vs core.SecretAccess) SecretInfo {
		return SecretInfo{
			SecretAccess: vs,
			Config:       cfgSecrets[filepath.Clean(vs.RevealedPath)],
			RevealMode:   revealModes[vs.RevealedPath],
		}
	}

	out := make([]SecretInfo, 0, len(v.vstate.Secrets))
	if len(paths) == 0 {
		for _, secret := range v.vstate.Secrets {
			out = append(out, combinedInfo(secret))
		}
		return out, nil
	}

	for _, path := range paths {
		for _, secret := range v.secretsUnder(path) {
			out = append(out, combinedInfo(secret))
		}
	}

	return out, nil
}

// RevealAll writes out every secret the user can read, whatever the plaintext
// holds, except those with reveal mode never. Explicit ones are included with
// withExplicit, else only when already revealed. Plaintext of never secrets is
// removed afterwards; see HideNever for what is kept. The selective variant is
// RevealPaths fed by SyncStates.
func (v *View) RevealAll(ctx context.Context, withExplicit bool) ([]string, error) {
	if err := v.revealAll(ctx, withExplicit); err != nil {
		return nil, err
	}

	return v.HideNever(ctx)
}

func (v *View) revealAll(ctx context.Context, withExplicit bool) error {
	v.mu.Lock()
	defer v.mu.Unlock()

	if v.isClosed() {
		return ErrClosed
	}

	modes, err := v.revealModes()
	if err != nil {
		return err
	}

	var paths []string
	for p, mode := range modes {
		switch mode {
		case sesamConf.RevealModeNever:
			continue
		case sesamConf.RevealModeExplicit:
			if !withExplicit && !v.isRevealed(p) {
				continue
			}
		}
		paths = append(paths, p)
	}

	if err := v.secret.RevealPaths(ctx, paths); err != nil {
		return fmt.Errorf("failed to reveal secrets: %w", err)
	}

	return v.syncFileModes()
}

// RefreshRevealed is the implicit reveal of hooks and a bare `sesam reveal`:
// it reveals the stale plaintext (with missing, also the plaintext that is not
// there) as far as each reveal mode allows, then removes never plaintext. It
// updates states to match, so a Seal handed them only checks recipients, and
// returns the never plaintext kept for holding unsealed content.
func (v *View) RefreshRevealed(ctx context.Context, states SyncStates, missing bool) ([]string, error) {
	modes, err := v.RevealModes()
	if err != nil {
		return nil, err
	}

	want := []SecretState{SecretStateStale}
	if missing {
		want = append(want, SecretStateNoRevealedPath)
	}

	var paths []string
	for _, p := range states.Paths(want...) {
		switch modes[p] {
		case sesamConf.RevealModeNever:
			continue
		case sesamConf.RevealModeExplicit:
			// Kept fresh once revealed, but only created on request.
			if states[p] == SecretStateNoRevealedPath {
				continue
			}
		}
		paths = append(paths, p)
	}

	if err := v.RevealPaths(ctx, paths); err != nil {
		return nil, err
	}

	for _, p := range paths {
		states[p] = SecretStateInSync
	}

	kept, err := v.HideNever(ctx)
	if err != nil {
		return nil, err
	}

	for p, mode := range modes {
		state, ok := states[p]
		if mode != sesamConf.RevealModeNever || !ok || state == SecretStateUserHasNoAccess || slices.Contains(kept, p) {
			continue
		}
		states[p] = SecretStateNoRevealedPath
	}

	return kept, nil
}

// CheckRevealable refuses named paths a reveal could not or must not write,
// instead of leaving them alone without a word.
func (v *View) CheckRevealable(states SyncStates, paths []string) error {
	modes, err := v.RevealModes()
	if err != nil {
		return err
	}

	for _, p := range paths {
		state, ok := states[p]
		switch {
		case !ok:
			return fmt.Errorf("%s: not a tracked secret", p)
		case modes[p] == sesamConf.RevealModeNever:
			return fmt.Errorf("%s: reveal mode is never; read it with `sesam show`, `run` or `edit`", p)
		case state == SecretStateUserHasNoAccess:
			return fmt.Errorf("%s: you have no access to this secret", p)
		case state == SecretStateNoSealedPath:
			return fmt.Errorf("%s: never sealed, there is nothing to reveal", p)
		}
	}

	return nil
}

// RevealModes returns the effective reveal mode of every known secret.
func (v *View) RevealModes() (map[string]sesamConf.RevealMode, error) {
	v.mu.Lock()
	defer v.mu.Unlock()

	if v.isClosed() {
		return nil, ErrClosed
	}

	return v.revealModes()
}

func (v *View) revealModes() (map[string]sesamConf.RevealMode, error) {
	paths := make([]string, 0, len(v.vstate.Secrets))
	for _, s := range v.vstate.Secrets {
		paths = append(paths, s.RevealedPath)
	}

	if v.opts.RevealOverride != "" {
		return allRevealModes(paths, v.opts.RevealOverride), nil
	}

	cfg, err := v.cfg()
	var modes map[string]sesamConf.RevealMode
	if err == nil {
		modes, err = cfg.SecretRevealModes(paths)
	}
	if err == nil {
		return modes, nil
	}

	// A missing or broken config (see `sesam config reset`, or conflict
	// markers after a merge): explicit creates and removes nothing, so
	// status still works and other checks get to report the damage.
	if !errors.Is(err, fs.ErrNotExist) {
		slog.Warn("cannot read reveal modes, treating every secret as explicit", slog.Any("err", err))
	}

	return allRevealModes(paths, sesamConf.RevealModeExplicit), nil
}

func allRevealModes(paths []string, mode sesamConf.RevealMode) map[string]sesamConf.RevealMode {
	modes := make(map[string]sesamConf.RevealMode, len(paths))
	for _, p := range paths {
		modes[p] = mode
	}

	return modes
}

// isRevealed reports whether a regular file sits at the revealed path.
func (v *View) isRevealed(revealedPath string) bool {
	info, err := v.root.Lstat(revealedPath)
	return err == nil && info.Mode().IsRegular()
}

// HideNever removes the plaintext of secrets with reveal mode never. Like
// Clean it keeps plaintext that is the only copy of its content, and returns
// those paths.
func (v *View) HideNever(ctx context.Context) ([]string, error) {
	modes, err := v.RevealModes()
	if err != nil {
		return nil, err
	}

	never := make(map[string]bool)
	for p, mode := range modes {
		if mode == sesamConf.RevealModeNever {
			never[p] = true
		}
	}
	if len(never) == 0 {
		return nil, nil
	}

	res, err := v.Clean(ctx, CleanOpts{
		CheckFunc: func(path string) (bool, error) { return never[path], nil },
	})
	if err != nil {
		return nil, err
	}

	var kept []string
	for _, p := range res.Kept {
		if never[p] {
			kept = append(kept, p)
		}
	}

	return kept, nil
}

// RevealPaths writes out the named secrets from their objects, whatever their
// plaintext holds. Callers decide; SyncStates tells them what is safe.
func (v *View) RevealPaths(ctx context.Context, paths []string) error {
	v.mu.Lock()
	defer v.mu.Unlock()

	if v.isClosed() {
		return ErrClosed
	}

	if err := v.secret.RevealPaths(ctx, paths); err != nil {
		return fmt.Errorf("failed to reveal secrets: %w", err)
	}

	// The plaintext left alone may still carry a mode changed since its reveal.
	return v.syncFileModes()
}

// SyncFileModes chmods the plaintext on disk to the mode each secret declares. The
// reveals do this already; it is for callers that change modes without one.
func (v *View) SyncFileModes() error {
	v.mu.Lock()
	defer v.mu.Unlock()

	if v.isClosed() {
		return ErrClosed
	}

	return v.syncFileModes()
}

// syncFileModes is SyncFileModes without the lock.
func (v *View) syncFileModes() error {
	if err := v.secret.SyncFileModes(); err != nil {
		return fmt.Errorf("failed to apply secret modes: %w", err)
	}

	return nil
}

// VerifiedState is the state the audit log replayed to. Callers must treat it as
// read-only; it is the same value the view keeps working with.
func (v *View) VerifiedState() (*core.VerifiedState, error) {
	v.mu.Lock()
	defer v.mu.Unlock()

	if v.isClosed() {
		return nil, ErrClosed
	}

	return v.vstate, nil
}

// ClearTmp empties the repo's scratch space.
func (v *View) ClearTmp() error {
	v.mu.Lock()
	defer v.mu.Unlock()

	if v.isClosed() {
		return ErrClosed
	}

	return ClearTmp(v.root)
}

// Clean removes revealed plaintext. Unless told to, it keeps what was edited
// since it was last sealed or never sealed - the only copy of that content -
// and names it in the result. The aggressive mode walks the whole worktree
// without that check; opts.CheckFunc is the caller's only say there.
func (v *View) Clean(ctx context.Context, opts CleanOpts) (*CleanResult, error) {
	v.mu.Lock()
	defer v.mu.Unlock()

	if v.isClosed() {
		return nil, ErrClosed
	}

	if opts.Aggressive {
		return &CleanResult{}, CleanAggressive(ctx, v.sesamDir, v.identityPaths, opts)
	}

	res := &CleanResult{}
	check := opts.CheckFunc
	if !opts.CleanEditedOrUnsealed {
		states, err := v.syncStates(ctx, opts.Sync)
		if err != nil {
			return nil, err
		}

		res.Kept = states.Paths(SecretStateNotInSync, SecretStateDiverged, SecretStateNoSealedPath)
		keep := make(map[string]bool, len(res.Kept))
		for _, p := range res.Kept {
			keep[p] = true
		}

		check = func(path string) (bool, error) {
			if keep[path] {
				return false, nil
			}
			if opts.CheckFunc != nil {
				return opts.CheckFunc(path)
			}

			return true, nil
		}
	}

	if err := deleteRevealedSecrets(v.root, v.secret.State.Secrets, check); err != nil {
		return nil, fmt.Errorf("failed to delete revealed secrets: %w", err)
	}

	_, err := core.PruneEmptyDirs(v.root, ".", map[string]bool{
		sesamSuffix: true,
		gitSuffix:   true,
	}, check)

	return res, err
}

// ShowUser writes a JSON description of the named user to out. The bool is true
// iff a user with that name exists.
func (v *View) ShowUser(name string, out io.Writer) (bool, error) {
	v.mu.Lock()
	defer v.mu.Unlock()

	if v.isClosed() {
		return false, ErrClosed
	}

	return v.user.ShowUser(name, out)
}

// Verify checks the repository's state per the strategies set in opts. Hard
// errors (undecryptable/inconsistent log) come back as err; all other check
// results are placed in the report.
func (v *View) Verify(ctx context.Context, opts VerifyOptions) (*VerifyReport, error) {
	v.mu.Lock()
	defer v.mu.Unlock()

	if v.isClosed() {
		return nil, ErrClosed
	}

	report := &VerifyReport{}

	if opts.Integrity {
		report.Integrity = core.VerifyIntegrity(v.root, v.vstate, v.keyring)
		if report.Integrity.OK() {
			report.Integrity = nil
		}
	}

	if opts.SignKey && v.secret != nil {
		if err := core.CheckSignKey(v.secret.Signer); err != nil {
			report.SignKeyError = core.JSONError{Err: err}
		}
	}

	if opts.KeySources {
		report.KeySources = core.VerifyKeySources(ctx, v.root, v.vstate, v.keyring, v.opts.pluginUI())
		if report.KeySources.IsZero() {
			report.KeySources = nil
		}
	}

	if opts.History && v.gitRepo == nil {
		report.HistoryError = core.JSONError{Err: ErrNoGit}
	} else if opts.History {
		var worktree *os.Root
		if opts.HistoryWorktree {
			worktree = v.root
		}

		// The anchor comes from the load-time Verify, which already walked the
		// history for it - VerifyHistory would otherwise walk it a second time.
		stoppedAt, err := core.VerifyHistory(
			ctx,
			v.sesamDir,
			v.gitRepo,
			v.identities,
			v.opts.pluginUI(),
			v.vstate.InitCommit(),
			worktree,
			v.vstate.Extensions(),
		)
		if err != nil {
			report.HistoryError = core.JSONError{Err: err}
		}

		report.HistoryStoppedAt = stoppedAt
	}

	if opts.KeyReuse {
		report.SharedPublicKeys = core.VerifyKeyReuse(v.keyring)
	}

	if opts.Config {
		conflicts, err := v.configConflicts(ctx)
		if err != nil {
			return nil, fmt.Errorf("check config: %w", err)
		}
		report.CommittedConfigChanges = conflicts
	}

	report.Success = report.OK()
	return report, nil
}

// configConflicts reports which of sesam.yml's currently declared changes are
// already reflected in the config committed at HEAD - the same signal `sesam
// config apply` uses to refuse them. Verify cannot refuse anything, being read-only,
// but it must not stay silent about a pushed config sitting there ready to be applied by
// someone who never thought to check.
func (v *View) configConflicts(ctx context.Context) ([]diff.Change, error) {
	declared, err := v.declaredState()
	if err != nil {
		return nil, err
	}

	return v.committedConflicts(ctx, diff.Delta(v.vstate, declared).Changes)
}

// declaredState reads sesam.yml fresh rather than through the cached config:
// the user may well have edited it since this repo was opened.
func (v *View) declaredState() (*sesamConf.State, error) {
	cfg, err := v.loadConfig()
	if err != nil {
		return nil, fmt.Errorf("load config: %w", err)
	}

	declared, err := cfg.State()
	if err != nil {
		return nil, fmt.Errorf("declared state: %w", err)
	}

	return declared, nil
}

// MergedConfig returns sesam.yml with every sub-config flattened into it.
func (v *View) MergedConfig() (*sesamConf.Document, error) {
	v.mu.Lock()
	defer v.mu.Unlock()

	if v.isClosed() {
		return nil, ErrClosed
	}

	// Fresh, like declaredState: what the file says now.
	cfg, err := v.loadConfig()
	if err != nil {
		return nil, fmt.Errorf("load config: %w", err)
	}

	return cfg.Merged()
}

// committedConflicts returns those of changes that the config committed at
// HEAD already declares on its own.
func (v *View) committedConflicts(ctx context.Context, changes []diff.Change) ([]diff.Change, error) {
	committed, err := v.committedConfigChanges(ctx)
	if err != nil {
		return nil, err
	}

	var conflicts []diff.Change
	for _, change := range changes {
		if slices.ContainsFunc(committed, change.Conflicts) {
			conflicts = append(conflicts, change)
		}
	}

	return conflicts, nil
}

// committedConfigChanges returns the steps the configuration committed at HEAD
// would apply on its own, which is how a step is recognised as not coming from
// the working tree.
func (v *View) committedConfigChanges(ctx context.Context) ([]diff.Change, error) {
	if v.gitRepo == nil {
		return nil, fmt.Errorf("%w: needs the committed config", ErrNoGit)
	}

	head, err := v.gitRepo.Head(ctx)
	if err != nil {
		return nil, fmt.Errorf("resolve HEAD: %w", err)
	}
	if head == "" {
		// No commits yet: everything on disk is uncommitted by definition.
		return nil, nil
	}

	prefix, err := core.SesamGitPrefix(v.gitRepo, v.sesamDir)
	if err != nil {
		return nil, err
	}

	objs, err := v.gitRepo.Objects(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = objs.Close() }()

	_, ok, err := objs.Blob(head + ":" + path.Join(prefix, filepath.ToSlash(configFileName)))
	if err != nil {
		return nil, fmt.Errorf("look up committed sesam.yml: %w", err)
	}
	if !ok {
		// sesam.yml itself was never committed (e.g. the very first apply):
		// there is nothing to compare the declaration against.
		return nil, nil
	}

	paths, err := committedConfigPaths(ctx, v.gitRepo, head, prefix)
	if err != nil {
		return nil, err
	}

	dir, cleanup, err := writeCommittedConfigs(v.sesamDir, objs, head, prefix, paths)
	if err != nil {
		return nil, err
	}
	defer cleanup()

	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", dir, err)
	}
	defer func() { _ = root.Close() }()

	cfg, err := sesamConf.Load(root, configFileName)
	if err != nil {
		return nil, fmt.Errorf("load committed sesam.yml at HEAD: %w", err)
	}

	declared, err := cfg.State()
	if err != nil {
		return nil, fmt.Errorf("committed sesam.yml at HEAD does not describe a state: %w", err)
	}

	return diff.Delta(v.vstate, declared).Changes, nil
}

// committedConfigPaths lists the config files committed in commit below prefix,
// as sesam-relative paths. Like config.Discover it leaves out anything beneath a
// directory holding its own .sesam; gitignore does not apply to committed
// files.
func committedConfigPaths(ctx context.Context, g *core.Git, commit, prefix string) ([]string, error) {
	treeish := commit + ":"
	if prefix != "." {
		treeish += prefix
	}

	out, err := g.Output(ctx, "ls-tree", "-r", "-z", "--name-only", treeish)
	if err != nil {
		return nil, fmt.Errorf("list committed files: %w", err)
	}

	var (
		candidates []string
		boundaries = map[string]bool{}
	)

	for name := range strings.SplitSeq(strings.TrimSuffix(string(out), "\x00"), "\x00") {
		segments := strings.Split(name, "/")
		for i, seg := range segments[:len(segments)-1] {
			if seg == sesamSuffix && i > 0 {
				boundaries[path.Join(segments[:i]...)] = true
			}
		}

		if segments[len(segments)-1] == configFileName {
			candidates = append(candidates, name)
		}
	}

	var paths []string
	for _, c := range candidates {
		if !underBoundary(c, boundaries) {
			paths = append(paths, filepath.FromSlash(c))
		}
	}

	slices.Sort(paths)
	return paths, nil
}

// underBoundary reports whether the slash path p lies inside one of the
// directories in boundaries.
func underBoundary(p string, boundaries map[string]bool) bool {
	for dir := path.Dir(p); dir != "."; dir = path.Dir(dir) {
		if boundaries[dir] {
			return true
		}
	}
	return false
}

// writeCommittedConfigs materializes the given config paths as they are in
// commit into a scratch directory, so the committed configuration can be read
// with the ordinary config loader. Paths missing from the commit are skipped.
func writeCommittedConfigs(
	sesamDir string,
	objs *core.GitObjects,
	commit string,
	prefix string,
	paths []string,
) (dir string, cleanup func(), err error) {
	tmpDir, removeTmp, err := scratchDir(sesamDir, "committed-config-")
	if err != nil {
		return "", nil, err
	}

	defer func() {
		if err != nil {
			removeTmp()
		}
	}()

	err = writeFileCopies(tmpDir, paths, func(rel string) ([]byte, bool, error) {
		contents, ok, err := objs.ReadBlob(commit + ":" + path.Join(prefix, filepath.ToSlash(rel)))
		if err != nil {
			return nil, false, fmt.Errorf("read committed %s: %w", rel, err)
		}
		if !ok {
			// Not committed (yet): nothing to compare against.
			return nil, true, nil
		}

		return contents, false, nil
	})
	if err != nil {
		return "", nil, err
	}

	return tmpDir, removeTmp, nil
}

// Whoami returns the current user, determined by matching an identity against
// the audit-log keyring.
func (v *View) Whoami() (string, error) {
	v.mu.Lock()
	defer v.mu.Unlock()

	if v.isClosed() {
		return "", ErrClosed
	}

	return v.whoami, nil
}

// Log iterates the audit entries newest-first, invoking fn for each.
func (v *View) Log(fn func(e *core.AuditEntrySigned) error) error {
	v.mu.Lock()
	defer v.mu.Unlock()

	if v.isClosed() {
		return ErrClosed
	}

	ents := v.auditLog.Entries
	for idx := len(ents) - 1; idx >= 0; idx-- {
		if err := fn(&ents[idx]); err != nil {
			return err
		}
	}

	return nil
}

// ConflictedSecrets returns the secrets a merge left unresolved - text (in-file
// conflict markers) and binary (.ours/.theirs side files) alike, each tagged via
// ConflictedSecret.Binary. git cannot catch either (revealed files are gitignored,
// the object is ciphertext), so the finalize must stop until they are resolved.
func (v *View) ConflictedSecrets() ([]core.ConflictedSecret, error) {
	v.mu.Lock()
	defer v.mu.Unlock()

	if v.isClosed() {
		return nil, ErrClosed
	}

	return core.ConflictedSecrets(v.root, v.vstate.Secrets)
}

// noGitIntegrationWarningFile is the opt-out sentinel: if present under the
// sesam dir, the "git integration not installed" nudge is suppressed.
const noGitIntegrationWarningFile = ".sesam/no-git-integration-warning"

// GitIntegrationInstalled reports whether `sesam init` has wired this checkout's
// git integration at least once - i.e. any sesam-managed git-config entry is
// present. A fresh clone that never ran init has none; that is the case the
// load-time nudge targets (the integration lives in .git/config, which is not
// cloned).
func (v *View) GitIntegrationInstalled(ctx context.Context) (bool, error) {
	checks, err := CheckGitConfig(ctx, v.sesamDir)
	if err != nil {
		return false, err
	}

	for _, c := range checks {
		if c.Actual != "" {
			return true, nil
		}
	}

	return false, nil
}

// GitIntegrationNudgeSuppressed reports whether the user opted out of the
// missing-integration nudge via the noGitIntegrationWarningFile sentinel.
func (v *View) GitIntegrationNudgeSuppressed() bool {
	_, err := v.root.Stat(noGitIntegrationWarningFile)
	return err == nil
}

// GitAddDotSesam is equivalent to `git add .sesam`
func (v *View) GitAddDotSesam(ctx context.Context) error {
	v.mu.Lock()
	defer v.mu.Unlock()

	if v.isClosed() {
		return ErrClosed
	}

	return gitAdd(ctx, v.sesamDir, sesamSuffix)
}

// GitAddConfig stages sesam.yml, every sub-config, and
// deleted - paths a reset removed from disk - so a regenerated config tree
// lands in git's index exactly as it sits in the worktree. Needed because the
// sesam-ours merge driver leaves sesam.yml's own index entry untouched: only
// an explicit add after a config reset keeps it in sync.
func (v *View) GitAddConfig(ctx context.Context, deleted []string) error {
	v.mu.Lock()
	defer v.mu.Unlock()

	if v.isClosed() {
		return ErrClosed
	}

	// Only this repo's tree: a walk would also stage a nested repo's sesam.yml.
	cfg, err := v.cfg()
	if err != nil {
		return err
	}
	paths := slices.Sorted(maps.Keys(cfg.SourceFiles))

	return gitAdd(ctx, v.sesamDir, slices.Concat(paths, deleted)...)
}

// Status computes a comparison between the revealed and sealed state.
func (v *View) Status(ctx context.Context, opts StatusOpts) (*Status, error) {
	v.mu.Lock()
	defer v.mu.Unlock()

	if v.isClosed() {
		return nil, ErrClosed
	}

	var status Status

	secretMap := make(map[string]*core.SecretAccess)
	for idx := range v.vstate.Secrets {
		secretMap[v.vstate.Secrets[idx].RevealedPath] = &v.vstate.Secrets[idx]
	}

	// Unresolved merge conflicts (text markers or binary .ours/.theirs) - git can't
	// see them, so flag the parent secret here (shown even without --all). The
	// binary set also hides the side files from the unmanaged listing below.
	conflictedSecrets, err := core.ConflictedSecrets(v.root, v.vstate.Secrets)
	if err != nil {
		return nil, fmt.Errorf("failed to scan for merge conflicts: %w", err)
	}
	conflicted := make(map[string]bool, len(conflictedSecrets))
	binaryConflicts := make(map[string]bool)
	for _, c := range conflictedSecrets {
		conflicted[c.Path] = true
		if c.Binary {
			binaryConflicts[c.Path] = true
		}
	}

	states, err := v.syncStates(ctx, opts.Sync)
	if err != nil {
		return nil, err
	}

	revealModes, err := v.revealModes()
	if err != nil {
		return nil, err
	}

	if !opts.IgnoreUnmanaged {
		allPaths, err := v.cleanablePaths(ctx)
		if err != nil {
			return nil, fmt.Errorf("failed to list all paths: %w", err)
		}

		for _, path := range allPaths {
			if _, ok := secretMap[path]; ok {
				continue
			}
			// Hide the .ours/.theirs of a binary conflict; they belong to their
			// parent secret, which is reported as conflicted below.
			base, ok := strings.CutSuffix(path, ".ours")
			if !ok {
				base, ok = strings.CutSuffix(path, ".theirs")
			}
			if ok && binaryConflicts[base] {
				continue
			}
			secretMap[path] = nil
		}
	}

	for revealedPath, secret := range secretMap {
		if secret == nil {
			status.Files = append(status.Files, StatusForFile{
				RevealedPath: revealedPath,
				State:        SecretStateUnmanaged,
			})
			continue
		}

		state := states[revealedPath]
		if conflicted[revealedPath] && state != SecretStateUserHasNoAccess {
			state = SecretStateConflicted
		}

		// Only reported when nothing else is pending: a reveal fixes the mode anyway.
		if state == SecretStateInSync {
			info, err := v.root.Lstat(revealedPath)
			if err == nil && info.Mode().Perm() != secret.FileMode.Perm() {
				state = SecretStateFileModeChanged
			}
		}

		sff := StatusForFile{
			RevealedPath: revealedPath,
			State:        state,
			AccessGroups: slices.Clone(secret.AccessGroups),
			AccessUsers:  v.vstate.UserForGroups(secret.AccessGroups),
			UnrevealedByMode: state == SecretStateNoRevealedPath &&
				revealModes[revealedPath] != sesamConf.RevealModeAlways,
		}

		sort.Strings(sff.AccessGroups)
		sort.Strings(sff.AccessUsers)
		status.Files = append(status.Files, sff)
	}

	sort.Slice(status.Files, func(i, j int) bool {
		return status.Files[i].RevealedPath < status.Files[j].RevealedPath
	})

	if opts.WriteDiffDirs {
		tmpDir, err := v.statusToDiffDir(&status)
		if err != nil {
			return nil, err
		}
		status.DiffDir = tmpDir
	}

	return &status, nil
}

// expandSecretFiles resolves a sesam-relative path into the concrete regular
// files it represents. Directories are walked recursively, skipping the .git
// and .sesam metadata trees and sesam.yml. Returned paths are sesam-relative.
// Unlocked helper: callers hold v.mu.
func (v *View) expandSecretFiles(rel string) ([]string, error) {
	rel = filepath.Clean(rel)
	info, err := v.root.Stat(rel)
	if err != nil {
		return nil, err
	}

	if !info.IsDir() {
		return []string{rel}, nil
	}

	var files []string
	err = fs.WalkDir(v.root.FS(), filepath.ToSlash(rel), func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}

		if d.IsDir() {
			if name := d.Name(); name == gitSuffix || name == sesamSuffix {
				return fs.SkipDir
			}
			return nil
		}

		if !d.Type().IsRegular() || d.Name() == "sesam.yml" {
			return nil
		}

		files = append(files, filepath.Clean(filepath.FromSlash(p)))
		return nil
	})
	if err != nil {
		return nil, err
	}

	return files, nil
}

// secretsUnder returns every managed secret at or beneath the sesam-relative
// path rel, enumerated from verified state.
func (v *View) secretsUnder(rel string) []core.SecretAccess {
	target := filepath.Clean(rel)

	var out []core.SecretAccess
	for _, s := range v.vstate.Secrets {
		secretRel := filepath.Clean(s.RevealedPath)
		if secretRel == target || isUnder(target, secretRel) {
			out = append(out, s)
		}
	}

	slices.SortFunc(out, func(a, b core.SecretAccess) int {
		return strings.Compare(a.RevealedPath, b.RevealedPath)
	})

	return out
}

func (v *View) cleanablePaths(ctx context.Context) ([]string, error) {
	paths := []string{}
	err := cleanup(ctx, v.root, v.gitRepo, func(path string) (bool, error) {
		paths = append(paths, path)
		return false, nil
	})
	if err != nil {
		return nil, err
	}

	return paths, nil
}

func (v *View) statusToDiffDir(status *Status) (diffDir string, err error) {
	// The diff tree is consumed by an external `git diff` process, so it is
	// built with absolute paths
	tmpDir, removeTmp, err := scratchDir(v.sesamDir, "status-diff-")
	if err != nil {
		return "", err
	}

	defer func() {
		if err != nil {
			removeTmp()
		}
	}()

	sealTmpDir := filepath.Join(tmpDir, "sealed")
	plainTmpDir := filepath.Join(tmpDir, "revealed")

	for _, file := range status.Files {
		sealTmpPath := filepath.Join(sealTmpDir, file.RevealedPath)
		if err := os.MkdirAll(filepath.Dir(sealTmpPath), 0o700); err != nil {
			return "", fmt.Errorf("failed to make sub temp dir for diff: %w", err)
		}

		switch file.State {
		case SecretStateNoSealedPath, SecretStateUserHasNoAccess, SecretStateNone:
			desc, _ := file.State.MarshalJSON()
			if err := renameio.WriteFile(sealTmpPath, desc, 0o600); err != nil {
				return "", fmt.Errorf("failed write sealed state file: %w", err)
			}
		case SecretStateInSync, SecretStateFileModeChanged:
			// no need to write same files.
		default:
			//nolint:gosec
			sealFd, err := os.OpenFile(sealTmpPath, os.O_CREATE|os.O_WRONLY|os.O_SYNC, 0o600)
			if err != nil {
				return "", fmt.Errorf("failed to open sealed file: %w", err)
			}

			if _, err := core.ShowSecret(v.root, v.identities, file.RevealedPath, sealFd); err != nil {
				_ = sealFd.Close()
				return "", err
			}

			if err := sealFd.Close(); err != nil {
				return "", fmt.Errorf("failed to close seal file: %w", err)
			}
		}

		plainTmpPath := filepath.Join(plainTmpDir, file.RevealedPath)
		if err := os.MkdirAll(filepath.Dir(plainTmpPath), 0o700); err != nil {
			return "", fmt.Errorf("failed to make sub temp dir for diff: %w", err)
		}

		switch file.State {
		case SecretStateNoRevealedPath, SecretStateNone, SecretStateUserHasNoAccess:
			desc := fmt.Sprintf("-- sesam: %s --", file.State.String())
			if err := renameio.WriteFile(plainTmpPath, []byte(desc), 0o600); err != nil {
				return "", fmt.Errorf("failed write revealed state file: %w", err)
			}
		case SecretStateInSync, SecretStateFileModeChanged:
			// no need to write same files.
		default:
			if err := os.Link(filepath.Join(v.sesamDir, file.RevealedPath), plainTmpPath); err != nil {
				return "", fmt.Errorf("failed to link revealed file: %w", err)
			}
		}
	}

	return tmpDir, nil
}
