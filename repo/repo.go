// Package repo provides the high-level sesam repository API.
//
// A Repo is a handle to a sesam repository on disk. Load (or Init) acquires
// the on-disk `.sesam.lock`, opens the audit log, and builds the secret / user
// managers - all of which stay open for the lifetime of the Repo and are
// released by Close. Read operations live on the embedded View; state-changing
// operations live on a Stage opened via Stage()/Update(), which commits with a
// single atomic swap of the whole `.sesam` directory (see stage.go).
//
// Methods reuse the same managers across calls and serialize on a shared mutex
// (the underlying managers are not goroutine-safe).
package repo

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/gofrs/flock"
	"opensesam.org/sesam/core"
	sesamConf "opensesam.org/sesam/repo/config"
	"opensesam.org/sesam/repo/diff"
)

const defaultLockTimeout = 30 * time.Second

const (
	sesamSuffix    = ".sesam"
	gitSuffix      = ".git"
	objectsSegment = sesamSuffix + "/objects/"

	// sesamLockName is the repo lock file, a sibling of .sesam at the worktree
	// root (see acquireLock). It is sesam-internal infrastructure, not a secret.
	sesamLockName = sesamSuffix + ".lock"
)

var ErrClosed = errors.New("sesam repo is closed")

// Repo is a handle to a sesam repo. See package-level docs for lifetime
// semantics. It embeds the live View, so committed-state reads (ListUsers,
// Status, Verify, …) are callable directly on the Repo.
type Repo struct {
	*View
	lock  *flock.Flock
	stage *Stage
}

type VerifyMode string

const (
	// VerifyModeDisk runs the default check (chain verify + root hash verify)
	VerifyModeDisk = "disk"

	// VerifyModeNoDisk will skip the root hash check
	VerifyModeNoDisk = "no-disk"

	VerifyModeDefault = VerifyModeDisk
)

func ToVerifyMode(s string) (VerifyMode, error) {
	switch s {
	case VerifyModeDisk:
	case VerifyModeNoDisk:
	default:
		return VerifyMode(""), fmt.Errorf("invalid verify mode: %s", s)
	}

	return VerifyMode(s), nil
}

// RepoOpts controls runtime behavior shared across all Repo operations.
type RepoOpts struct {
	// Interactive should be true when we can talk to the user via the terminal.
	Interactive bool

	// AskpassProgram overrides SESAM_ASKPASS when set.
	AskpassProgram string

	// AskpassRequired controls whether askpass is used: prefer, force, or never.
	// Empty means prefer.
	AskpassRequired string

	// LockTimeout bounds how long acquiring the on-disk repo lock waits.
	// Zero means use the default.
	LockTimeout time.Duration

	// VerifyMode defines how the on-disk state is verified
	VerifyMode VerifyMode

	// Identities, when set, are used instead of unlocking identityPaths again.
	// A process that already holds them would otherwise ask for the passphrase
	// a second time whenever the keyring cache is unavailable.
	Identities core.Identities

	// InMerge relaxes the checks that cannot hold while a merge-like operation
	// has the tree half-merged. The caller decides: only the CLI knows what git
	// is doing, and finding out costs a subprocess we do not want on every Load.
	InMerge bool

	// AllowNoGit allows loading a repository without git. The git based checks
	// (init file history, truncation) are skipped and git-only operations
	// fail with ErrNoGit.
	AllowNoGit bool

	// RevealOverride, when set, replaces the reveal mode of every secret,
	// whatever sesam.yml declares (e.g. SESAM_REVEAL on a CI machine).
	RevealOverride sesamConf.RevealMode
}

type GitConfigOpts struct {
	InstallHooks bool
	InstallMerge bool
	InstallDiff  bool
	InstallAlias bool
}

type RepoInitOpts struct {
	RepoOpts

	// InitialUserName is the name of the first admin user.
	// If empty, we try to guess it from the git config.
	InitialUserName string

	// InitStep receives logs whenever something interesting happens
	InitStep func(fmt string, args ...any)

	// GitConfigOpts tells init what to configure
	GitConfigOpts GitConfigOpts

	// RecipientSpecs are stored for the initial admin instead of the identities' raw public keys.
	RecipientSpecs []string

	// NoReadme skips creating the example README.md secret.
	NoReadme bool
}

func (rio *RepoInitOpts) PrintStep(fmt string, args ...any) {
	if rio.InitStep == nil {
		return
	}

	rio.InitStep(fmt, args...)
}

func (opts RepoOpts) lockTimeout() time.Duration {
	if opts.LockTimeout <= 0 {
		return defaultLockTimeout
	}
	return opts.LockTimeout
}

func (opts RepoOpts) pluginUI() *core.PluginUI {
	if opts.Interactive {
		return core.NewInteractivePluginUI()
	}
	return core.NewNonInteractivePluginUI()
}

func (opts RepoOpts) askpassRequired() string {
	switch opts.AskpassRequired {
	case "never", "force", "prefer":
		return opts.AskpassRequired
	default:
		return "prefer"
	}
}

func (opts RepoOpts) passphraseProvider(keyFingerprint string) core.PassphraseProvider {
	var fallback core.PassphraseProvider
	if opts.Interactive && opts.askpassRequired() != "force" {
		fallback = &core.StdinPassphraseProvider{}
	}
	if opts.askpassRequired() != "never" {
		fallback = &core.AskpassProvider{Program: opts.AskpassProgram, Fallback: fallback}
	}
	return &core.KeyringPassphraseProvider{
		KeyFingerprint: keyFingerprint,
		Fallback:       fallback,
	}
}

// LoadIdentities reads the user's age identity files.
func LoadIdentities(ctx context.Context, identityPaths []string, opts RepoOpts) (core.Identities, error) {
	return loadIdentitiesWith(ctx, identityPaths, opts.passphraseProvider, opts.pluginUI())
}

func guessInitUserNameFromGitConfig(ctx context.Context, repo *core.Git) (string, error) {
	// This checks:
	// - repo .git/config
	// - ~/.gitconfig
	// - /etc/gitconfig
	// and whatever they include.
	email, err := gitConfigGet(ctx, repo.Root(), "user.email")
	if err != nil {
		return "", fmt.Errorf("failed to read git config: %w", err)
	}

	if email != "" {
		return strings.ToLower(email), nil
	}

	name, err := gitConfigGet(ctx, repo.Root(), "user.name")
	if err != nil {
		return "", fmt.Errorf("failed to read git config: %w", err)
	}

	if name != "" {
		n := name
		n = strings.ReplaceAll(n, " ", "_")
		n = strings.ReplaceAll(n, "/", "_")
		n = strings.ToLower(n)
		return n, nil
	}

	return "", fmt.Errorf("user.email is not set in git-config - please pass --user")
}

// ResolveSesamDir resolves the sesam repository root. It walks up from
// sesamPath until it finds a directory containing `.sesam/`, or returns
// the absolute path of sesamPath unchanged if none is found (the latter
// is used during `sesam init` before `.sesam/` exists). noGit is as in
// RepoOpts.AllowNoGit.
func ResolveSesamDir(ctx context.Context, sesamPath string, noGit bool) (string, error) {
	sesamDir, _, err := resolveSesamDirAndGit(ctx, sesamPath, noGit)
	return sesamDir, err
}

// Init initializes a new sesam repository at sesamDir.
//
// ids are paths to the admin's age identity files. The sesam config is written
// to <sesamDir>/sesam.yml. On success the returned Repo holds the on-disk lock
// and has the secret / user managers ready for use; the caller must Close it.
//
// The initial user's name is derived from git config (if possible) or taken from the options if given explicitly.
func Init(ctx context.Context, sesamDir string, idPaths []string, opts RepoInitOpts) (*Repo, error) {
	resolvedDir, gitRepo, err := resolveSesamDirAndGit(ctx, sesamDir, false)
	if err != nil {
		return nil, err
	}

	if err := isInitialized(resolvedDir); err != nil {
		return nil, err
	}

	if opts.InitialUserName == "" {
		opts.InitialUserName, err = guessInitUserNameFromGitConfig(ctx, gitRepo)
		if err != nil {
			return nil, err
		}

		opts.PrintStep(
			"Guessed initial user's name from git-config as »%s« (use --user to override)",
			opts.InitialUserName,
		)
	}

	if err := core.ValidUserName(opts.InitialUserName); err != nil {
		return nil, fmt.Errorf("invalid initial user %q: %w", opts.InitialUserName, err)
	}

	root, err := os.OpenRoot(resolvedDir)
	if err != nil {
		return nil, fmt.Errorf("failed to open repo root %q: %w", resolvedDir, err)
	}

	r := newRepo(resolvedDir, root, gitRepo, idPaths, opts.RepoOpts)
	r.whoami = opts.InitialUserName
	success := false
	defer func() {
		if !success {
			_ = r.Close()

			// cleanup half created state:
			_ = os.RemoveAll(filepath.Join(resolvedDir, ".sesam"))
			_ = os.RemoveAll(filepath.Join(resolvedDir, "sesam.yml"))
		}
	}()

	identities, err := loadIdentities(ctx, idPaths, r.pluginUI)
	if err != nil {
		return nil, err
	}
	r.identities = identities

	opts.PrintStep("Will use identities at %q…", strings.Join(idPaths, ", "))

	opts.PrintStep("Creating repo at »%s«…", filepath.Join(resolvedDir, ".sesam"))
	if err := ensureSesamDirs(resolvedDir); err != nil {
		return nil, err
	}

	if err := r.acquireLock(ctx); err != nil {
		return nil, err
	}

	initialSpecs := identities.RecipientStrings()
	initialRecipients, err := core.ParseAndResolveRecipients(ctx, root, initialSpecs, r.pluginUI)
	if err != nil {
		return nil, err
	}

	if len(opts.RecipientSpecs) > 0 {
		resolved, err := core.ParseAndResolveRecipients(ctx, root, opts.RecipientSpecs, r.pluginUI)
		if err != nil {
			return nil, fmt.Errorf("passed recipient cannot be parsed: %w", err)
		}

		// Every identity must be a recipient, or the admin locks themselves out.
		// Extra keys (e.g. other devices on a forge account) are kept.
		var missing []string
		for _, idRecp := range initialRecipients {
			if !slices.ContainsFunc(resolved, func(r *core.Recipient) bool { return idRecp.Equal(r) }) {
				missing = append(missing, idRecp.String())
			}
		}

		if len(missing) > 0 {
			return nil, fmt.Errorf("passed recipients do not include identity key(s): %s", strings.Join(missing, ", "))
		}

		initialSpecs, initialRecipients = opts.RecipientSpecs, resolved
	}

	// An existing README.md belongs to the user, so it is not turned into a secret.
	withReadme := !opts.NoReadme
	if withReadme {
		if _, err := os.Stat(filepath.Join(resolvedDir, "README.md")); err == nil {
			withReadme = false
		} else if !os.IsNotExist(err) {
			return nil, fmt.Errorf("failed to access README.md: %w", err)
		}
	}

	opts.PrintStep("Creating initial sesam.yml")
	configPath := filepath.Join(resolvedDir, "sesam.yml")
	if err := createInitialConfig(
		configPath,
		opts.InitialUserName,
		initialSpecs,
		withReadme,
	); err != nil {
		return nil, err
	}

	configRepo, err := sesamConf.Load(root, "sesam.yml")
	if err != nil {
		return nil, err
	}
	r.config = configRepo

	opts.PrintStep("Creating initial user »%s«…", opts.InitialUserName)
	signer, auditLog, err := core.InitAdminUser(
		root,
		opts.InitialUserName,
		initialRecipients,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to initialize admin user: %w", err)
	}
	r.auditLog = auditLog

	r.keyring = core.EmptyKeyring()

	var vstate *core.VerifiedState
	if opts.VerifyMode == VerifyModeNoDisk {
		vstate, err = core.VerifyChain(auditLog, r.keyring, r.pluginUI)
	} else {
		vstate, err = core.Verify(ctx, auditLog, r.keyring, r.pluginUI, gitRepo)
	}
	if err != nil {
		return nil, fmt.Errorf("failed to verify audit log: %w", err)
	}
	r.vstate = vstate

	r.secret, err = core.BuildSecretManager(resolvedDir, root, identities, signer, r.keyring, auditLog, vstate, "")
	if err != nil {
		return nil, fmt.Errorf("failed to build secret manager: %w", err)
	}

	r.user, err = core.BuildUserManager(root, signer, auditLog, vstate, r.secret)
	if err != nil {
		return nil, fmt.Errorf("failed to build user manager: %w", err)
	}

	if err := configureGitIntegration(ctx, gitRepo, resolvedDir, opts); err != nil {
		return nil, err
	}

	if withReadme {
		opts.PrintStep("Creating initial README.md as first secret…")
		if err := ensureSesamReadme(resolvedDir); err != nil {
			return nil, err
		}

		if _, err := r.secret.SecretAdd("README.md", []string{"admin"}, 0, false); err != nil {
			return nil, fmt.Errorf("failed to create README secret: %w", err)
		}
	}

	eggs := []string{
		"Blessing the rains down in Africa…",
		"Greeting the darkness, my old friend…",
		"Refusing to never gonna give you up…",
		"Waiting for the final countdown…",
		"Checking if the cake is a lie…",
		"Making sure another one bites the dust…",
		"Always looking on the bright side of life...",
	}

	opts.PrintStep(eggs[rand.IntN(len(eggs))]) //nolint:gosec
	if err := r.secret.Seal(ctx, true, nil, true); err != nil {
		return nil, err
	}

	opts.PrintStep("Staging initial files…")
	stageInitFiles(ctx, resolvedDir)

	opts.PrintStep("Welcome to…")
	success = true
	return r, nil
}

// IsInitialized reports whether sesamDir already holds a sesam repository:
// its audit log or sesam.yml present. Either alone is a damaged repo, not none
// at all, so hooks still guard it. A bare .sesam dir does not count: git leaves
// its ignored files behind when checking out a branch without the vault.
func IsInitialized(ctx context.Context, sesamDir string) (bool, error) {
	resolvedDir, _, err := resolveSesamDirAndGit(ctx, sesamDir, false)
	if err != nil {
		return false, err
	}

	for _, name := range []string{filepath.Join(sesamSuffix, "audit", "log.jsonl"), "sesam.yml"} {
		switch _, err := os.Stat(filepath.Join(resolvedDir, name)); {
		case err == nil:
			return true, nil
		case !os.IsNotExist(err):
			return false, fmt.Errorf("stat %s: %w", name, err)
		}
	}

	return false, nil
}

// Setup wires sesam's git integration into an already-initialized repository.
// This is meant to be called to onboard users that cloned the repo but did not run init.
func Setup(ctx context.Context, sesamDir string, idPaths []string, opts RepoInitOpts) error {
	resolvedDir, gitRepo, err := resolveSesamDirAndGit(ctx, sesamDir, false)
	if err != nil {
		return err
	}

	// The vault is the audit log in .sesam; sesam.yml can be rebuilt from it.
	logPath := filepath.Join(sesamSuffix, "audit", "log.jsonl")
	if _, err := os.Stat(filepath.Join(resolvedDir, logPath)); err != nil {
		if os.IsNotExist(err) {
			return fmt.Errorf(
				"no audit log at %s - restore it from git: git checkout HEAD -- %s",
				filepath.Join(resolvedDir, logPath), filepath.Join(resolvedDir, sesamSuffix),
			)
		}
		return fmt.Errorf("stat %s: %w", logPath, err)
	}

	if err := configureGitIntegration(ctx, gitRepo, resolvedDir, opts); err != nil {
		return err
	}

	switch _, err := os.Stat(filepath.Join(resolvedDir, "sesam.yml")); {
	case os.IsNotExist(err):
		opts.PrintStep("sesam.yml is missing - run »sesam config reset --force« to rebuild it.")
	case err != nil:
		return fmt.Errorf("stat sesam.yml: %w", err)
	}

	if len(idPaths) == 0 {
		opts.PrintStep("No identity given - run »sesam reveal« once you have one to decrypt your secrets.")
		return nil
	}

	// Load maps the identity to a known user and would hard-fail for a user
	// who is not a recipient yet. That is expected on a fresh clone, so we
	// downgrade it to a hint rather than failing the (already done) wiring.
	r, err := Load(ctx, resolvedDir, idPaths, opts.RepoOpts)
	if err != nil {
		opts.PrintStep("Git is wired up, but your identity can't be used here yet (%v).", err)
		opts.PrintStep("If you are new to this repo, ask an admin to run »sesam tell« for you, then »sesam reveal«.")
		return nil
	}
	defer func() { _ = r.Close() }()

	who, _ := r.Whoami()
	opts.PrintStep("Revealing secrets available to »%s«…", who)
	if err := r.RevealAll(ctx); err != nil {
		opts.PrintStep("Could not reveal yet (%v) - run »sesam reveal« once your access is set up.", err)
	}

	return nil
}

// Load loads an existing sesam repository at sesamDir. The on-disk repo
// lock is held until Close.
func Load(ctx context.Context, sesamDir string, ids []string, opts RepoOpts) (*Repo, error) {
	resolvedDir, gitRepo, err := resolveSesamDirAndGit(ctx, sesamDir, opts.AllowNoGit)
	if err != nil {
		return nil, err
	}

	root, err := os.OpenRoot(resolvedDir)
	if err != nil {
		return nil, fmt.Errorf("failed to open repo root %q: %w", resolvedDir, err)
	}

	// The config is lazy-loaded on first use (see View.cfg); most commands
	// never read sesam.yml, and mutating ones load it once in their stage.
	r := newRepo(resolvedDir, root, gitRepo, ids, opts)
	success := false
	defer func() {
		if !success {
			_ = r.Close()
		}
	}()

	if err := r.acquireLock(ctx); err != nil {
		return nil, err
	}

	// Recovery: a crashed stage may have left a .sesam-tmp fork behind. The
	// live .sesam is always authoritative (the commit swap is atomic), so the
	// fork is always safe to reap.
	if err := root.RemoveAll(forkSuffix); err != nil {
		return nil, fmt.Errorf("remove leftover staging copy: %w", err)
	}

	identities := opts.Identities
	if identities == nil {
		identities, err = LoadIdentities(ctx, ids, opts)
		if err != nil {
			return nil, err
		}
	}
	r.identities = identities

	r.keyring = core.EmptyKeyring()

	auditLog, err := core.LoadAuditLog(root, identities)
	if err != nil {
		return nil, fmt.Errorf("failed to load audit log: %w", err)
	}
	r.auditLog = auditLog

	// Disable a couple checks if we're mid-merge.
	var vstate *core.VerifiedState
	if opts.VerifyMode == VerifyModeNoDisk || opts.InMerge {
		vstate, err = core.VerifyChain(auditLog, r.keyring, r.pluginUI)
	} else {
		vstate, err = core.Verify(ctx, auditLog, r.keyring, r.pluginUI, gitRepo)
	}
	if err != nil {
		return nil, fmt.Errorf("failed to verify audit log: %w", err)
	}
	r.vstate = vstate

	whoami, signIdentity, err := identityToUser(identities, r.keyring.ListUsers())
	if err != nil {
		return nil, fmt.Errorf("failed to map identity to user: %w", err)
	}
	r.whoami = whoami

	signer, err := core.LazyUserSignKey(root, whoami, signIdentity, r.keyring)
	if err != nil {
		return nil, fmt.Errorf("failed to load sign key for %s: %w", whoami, err)
	}

	r.secret, err = core.BuildSecretManager(resolvedDir, root, identities, signer, r.keyring, auditLog, vstate, "")
	if err != nil {
		return nil, fmt.Errorf("failed to build secret manager: %w", err)
	}

	r.user, err = core.BuildUserManager(root, signer, auditLog, vstate, r.secret)
	if err != nil {
		return nil, fmt.Errorf("failed to build user manager: %w", err)
	}

	success = true
	return r, nil
}

func newRepo(sesamDir string, root *os.Root, gitRepo *core.Git, ids []string, opts RepoOpts) *Repo {
	// sesamDir is already absolute - resolveSesamDirAndGit normalizes it, the
	// single place that resolves it against the cwd. config stays nil and is
	// lazy-loaded on first use (View.cfg); Init sets it eagerly after writing it.
	return &Repo{
		View: &View{
			mu:            &sync.Mutex{},
			sesamDir:      sesamDir,
			root:          root,
			opts:          opts,
			gitRepo:       gitRepo,
			pluginUI:      opts.pluginUI(),
			identityPaths: ids,
		},
	}
}

// SesamDir returns the resolved absolute path of the sesam repository.
func (r *Repo) SesamDir() string {
	return r.sesamDir
}

// HasGit reports whether the repository was loaded with git (see RepoOpts.AllowNoGit).
func (r *Repo) HasGit() bool {
	return r.gitRepo != nil
}

// PluginUI returns the plugin UI matching the repo's interactivity.
func (r *Repo) PluginUI() *core.PluginUI {
	return r.pluginUI
}

// Close releases the on-disk lock and closes the audit log.
func (r *Repo) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()

	errs := []error{r.closeState()}

	if r.lock != nil {
		if err := r.lock.Unlock(); err != nil {
			errs = append(errs, fmt.Errorf("unlock repository: %w", err))
		}
		r.lock = nil
	}
	if r.root != nil {
		if err := r.root.Close(); err != nil {
			errs = append(errs, fmt.Errorf("close repo root: %w", err))
		}
		r.root = nil
	}
	return errors.Join(errs...)
}

type SecretInfo struct {
	core.VerifiedSecret
	Config sesamConf.Secret `json:"config"`

	// RevealMode is the secret's effective reveal mode.
	RevealMode sesamConf.RevealMode `json:"reveal"`
}

// VerifyOptions selects which verification checks Verify should run.
type VerifyOptions struct {
	// History checks if the audit log was truncated over the git history.
	History bool

	// HistoryWorktree makes History also check the uncommitted log on disk,
	// not only the staged one.
	HistoryWorktree bool

	// KeyReuse checks if different users re-use the same public keys.
	// This should be forbidden by logic in sesam while adding for a single
	// user, but someone could play dirty tricks (or we have a bug...)
	KeyReuse bool

	// KeySources will check if the public keys at the users' key sources changed.
	KeySources bool

	// Integrity checks the integrity of all files and whether they match the
	// current seal's root hash.
	Integrity bool

	// Config checks that sesam.yml does not declare a change that already
	// arrived committed (see docs/src/design.md, "Invalid modified config").
	Config bool

	// SignKey unlocks the caller's own sign key and checks it against the
	// audit log. Off in hooks: it costs a decryption (a touch or KMS request
	// for plugin identities).
	SignKey bool

	// PostQuantum reports users still holding classic signing keys or
	// recipients. It only warns: classic repositories stay valid.
	PostQuantum bool
}

// VerifyReport carries the per-check outcome from Verify.
type VerifyReport struct {
	Success      bool                  `json:"success"`
	Integrity    *core.IntegrityReport `json:"integrity,omitempty"`
	HistoryError error                 `json:"history_error,omitempty"`
	SignKeyError error                 `json:"sign_key_error,omitempty"`
	// HistoryStoppedAt is the commit the history check could not read past.
	HistoryStoppedAt string `json:"history_stopped_at,omitempty"`
	// HistoryUnreadable are commits between readable ones whose audit log the
	// identity could not decrypt; the check compared across them.
	HistoryUnreadable []string               `json:"history_unreadable,omitempty"`
	KeySources        *core.KeySourceReport  `json:"key_sources,omitempty"`
	SharedPublicKeys  []core.SharedPublicKey `json:"shared_public_keys,omitempty"`

	// CommittedConfigChanges are steps sesam.yml currently declares that the
	// config committed at HEAD would already carry out on its own. Verify only
	// reports it: applying (or not) is still the applier's call, force or otherwise.
	CommittedConfigChanges []diff.Change `json:"committed_config_changes,omitempty"`

	// ClassicSignKeyUsers and ClassicRecipientUsers are not post-quantum yet.
	// They do not affect OK().
	ClassicSignKeyUsers   []string `json:"non_pq_sign_key_users,omitempty"`
	ClassicRecipientUsers []string `json:"non_pq_recipient_users,omitempty"`
}

// OK reports whether every requested check passed.
func (rep *VerifyReport) OK() bool {
	if rep == nil {
		return true
	}

	if rep.Integrity != nil && !rep.Integrity.OK() {
		return false
	}

	if rep.HistoryError != nil {
		return false
	}

	if rep.SignKeyError != nil {
		return false
	}

	if len(rep.SharedPublicKeys) > 0 {
		return false
	}

	if len(rep.CommittedConfigChanges) > 0 {
		return false
	}

	// NOTE: KeySources may exist, they're more informal.
	return true
}

type CleanOpts struct {
	Aggressive bool

	// CleanEditedOrUnsealed removes plaintext even when it was edited since it
	// was last sealed, or never sealed at all - content nothing else holds.
	// Only the repo-backed, non-aggressive clean checks this; the aggressive
	// walk deletes whatever CheckFunc allows.
	CleanEditedOrUnsealed bool

	// Sync scopes the edit check above.
	Sync SyncOpts

	// CheckFunc is called for every path that should be cleaned.
	// Return true to allow, false to disallow.
	// Return errors immediately stops cleaning.
	//
	// NOTE: This is holding a mutex. Calling other repo API will deadlock.
	CheckFunc func(path string) (bool, error)
}

// CleanResult names what Clean left in place.
type CleanResult struct {
	// Kept is plaintext that was edited or never sealed; CleanEditedOrUnsealed removes it.
	Kept []string
}

// SealOpts controls one seal.
type SealOpts struct {
	// All reseals every readable secret from its plaintext as it is, stale and
	// diverged ones included.
	All bool

	// Sync scopes the classification Seal runs when States is nil.
	Sync SyncOpts

	// States is a classification the caller already ran; nil makes Seal run
	// its own. Paths missing from it are compared with their object.
	States SyncStates

	// Paths are sealed from their plaintext whatever their state, stale and
	// diverged included; everything else is sealed as usual.
	Paths []string

	// ForceStale and ForceDiverged seal every stale or diverged secret from
	// its plaintext, like Paths does for named ones.
	ForceStale    bool
	ForceDiverged bool
}

// SealResult names what Seal left alone.
type SealResult struct {
	// Stale objects are newer than their plaintext and were kept as they are;
	// a reveal refreshes the plaintext.
	Stale []string
}

// DivergedError refuses a seal that would have to pick a side: the plaintext
// was edited here and a git operation replaced the object underneath it.
type DivergedError struct {
	Paths []string
}

func (e *DivergedError) Error() string {
	return fmt.Sprintf(
		"%d secret(s) changed both here and in git since they were last in sync: %s",
		len(e.Paths), strings.Join(e.Paths, ", "),
	)
}

// SecretState is how a secret's plaintext relates to its sealed object.
type SecretState int

const (
	SecretStateNone = SecretState(iota)
	SecretStateNoSealedPath
	SecretStateNoRevealedPath
	SecretStateUserHasNoAccess
	SecretStateInSync

	// SecretStateNotInSync: the plaintext was edited since it was last sealed
	// or revealed. A seal takes it.
	SecretStateNotInSync
	SecretStateUnmanaged

	// SecretStateConflicted marks a revealed secret whose plaintext still holds
	// git conflict markers from a merge. git can't see it (the tracked object is
	// ciphertext, the plaintext is gitignored), so sesam surfaces it here.
	SecretStateConflicted

	// SecretStateStale: the object moved on (a pull, checkout or merge) and the
	// plaintext is still the decryption of an earlier version. A reveal takes it.
	SecretStateStale

	// SecretStateDiverged: both happened - the plaintext was edited and a git
	// operation replaced the object. Somebody has to pick a side.
	SecretStateDiverged

	// SecretStateRecipientsChanged: plaintext and object agree, but the secret's
	// recipients changed since it was sealed (a user told into its group). A
	// seal re-encrypts it.
	SecretStateRecipientsChanged

	// SecretStateFileModeChanged: plaintext and object agree, but the plaintext
	// has other permissions than the secret's mode. A reveal applies the mode.
	SecretStateFileModeChanged
)

func (s SecretState) String() string {
	var desc string
	switch s {
	case SecretStateNoSealedPath:
		desc = "unsealed"
	case SecretStateNoRevealedPath:
		desc = "unrevealed"
	case SecretStateUserHasNoAccess:
		desc = "no_access"
	case SecretStateInSync:
		desc = "in_sync"
	case SecretStateNotInSync:
		desc = "modified"
	case SecretStateUnmanaged:
		desc = "unmanaged"
	case SecretStateConflicted:
		desc = "conflicted"
	case SecretStateStale:
		desc = "stale"
	case SecretStateDiverged:
		desc = "diverged"
	case SecretStateRecipientsChanged:
		desc = "recipients_changed"
	case SecretStateFileModeChanged:
		desc = "mode_changed"
	default:
		desc = "undefined"
	}

	return desc
}

func (s SecretState) MarshalJSON() ([]byte, error) {
	return []byte(fmt.Sprintf("%q", s.String())), nil
}

// StatusForFile describes wether the sealed file differs from the revealed file.
//
// Cases:
//
//  1. Seal exists, Revealed does not exist => Not yet revealed, because cleaned.
//  2. Seal exists, Revealed does not exist => Not revealed, because user has no access.
//  3. Seal exists not, Reveaed exists      => Not yet sealed.
//  4. Both exist and user has access to it => Either equal or not.
type StatusForFile struct {
	RevealedPath string      `json:"revealed_path"`
	State        SecretState `json:"state"`

	// AccessGroups are the groups granted access to this secret. Empty for
	// unmanaged files (SecretStateNoSesamSecret).
	AccessGroups []string `json:"access_groups,omitempty"`

	// AccessUsers are the users having access to this file.
	AccessUsers []string `json:"access_users,omitempty"`
}

// Status describes how the revealed state compares to the sealed state
type Status struct {
	// Files are the reports for each known secret
	Files []StatusForFile `json:"files"`

	// DiffDir is only set when WriteDiffDirs is true.
	DiffDir string `json:"-"`
}

// StatusOpts can be given to Status()
type StatusOpts struct {
	// WriteDiffDirs will return a tmp directory that has a sealed/ and revealed/ sub-directory.
	// It contains the whole repo in a way that can be easily passed to `git diff`.
	// You are supposed to delete this directory after use.
	WriteDiffDirs bool

	// IgnoreUnmanaged will ignore files not managed by sesam.
	IgnoreUnmanaged bool

	// Sync scopes the classification behind the per-secret states.
	Sync SyncOpts
}

// Uninstall removes the git integration of sesam from the git repo,
// and if all is true it will remove also all sesam specific files.
func Uninstall(ctx context.Context, sesamDir string, all bool) error {
	resolvedDir, gitRepo, err := resolveSesamDirAndGit(ctx, sesamDir, false)
	if err != nil {
		return fmt.Errorf("failed to resolve: %w", err)
	}

	if err := isInitialized(resolvedDir); err == nil {
		// not yet initialized.
		return nil
	}

	if err := clearGitConfig(ctx, gitRepo, resolvedDir, ""); err != nil {
		return fmt.Errorf("failed to clear git config: %w", err)
	}

	suffix, err := sesamSubsectionSuffix(gitRepo, resolvedDir)
	if err != nil {
		return fmt.Errorf("failed to compute subsection suffix: %w", err)
	}

	if err := clearGitAttributes(resolvedDir, suffix); err != nil {
		return fmt.Errorf("failed to clear .gitattributes: %w", err)
	}

	if err := clearGitIgnore(resolvedDir); err != nil {
		return fmt.Errorf("failed to clear .gitignore: %w", err)
	}

	if !all {
		return nil
	}

	root, err := os.OpenRoot(resolvedDir)
	if err != nil {
		return err
	}

	// Remove all sesam.yml files
	if err := fs.WalkDir(root.FS(), ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}

		if d.Type().IsRegular() && filepath.Base(path) == "sesam.yml" {
			return root.Remove(path)
		}

		return nil
	}); err != nil {
		return fmt.Errorf("failed to remove sesam.yml files: %w", err)
	}

	// remove all of sesam:
	return root.RemoveAll(".sesam")
}

// InstallHooks (re)installs sesam's git hooks for the repo at sesamDir. It only
// writes git config, so it neither loads the audit log nor takes the repo lock.
func InstallHooks(ctx context.Context, sesamDir string) error {
	resolvedDir, gitRepo, err := resolveSesamDirAndGit(ctx, sesamDir, false)
	if err != nil {
		return err
	}

	if ok, err := IsInitialized(ctx, resolvedDir); err != nil {
		return err
	} else if !ok {
		return fmt.Errorf("no sesam repository at %s", resolvedDir)
	}

	return ensureGitConfig(ctx, gitRepo, resolvedDir, RepoInitOpts{
		GitConfigOpts: GitConfigOpts{InstallHooks: true},
	})
}

// UninstallHooks removes sesam's git hooks from the repo at sesamDir. Like
// InstallHooks it only touches git config.
func UninstallHooks(ctx context.Context, sesamDir string) error {
	resolvedDir, gitRepo, err := resolveSesamDirAndGit(ctx, sesamDir, false)
	if err != nil {
		return err
	}

	return clearGitConfig(ctx, gitRepo, resolvedDir, "hook")
}
