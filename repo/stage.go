package repo

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"opensesam.org/sesam/core"
	sesamConf "opensesam.org/sesam/repo/config"
)

// forkSuffix is the sibling directory that holds the staged copy of .sesam.
// It lives next to .sesam (a child of sesamDir, not of .sesam) so it never
// participates in flock identity and is ignored by the generated .gitignore.
const forkSuffix = ".sesam-tmp"

// ErrStageFinalized is returned when Commit/Rollback is called on a stage that
// was already committed or rolled back.
var ErrStageFinalized = errors.New("stage already finalized")

// ErrStageOpen is returned when a second stage is opened while one is still
// running. Stages do not nest: handing out the open one would let the inner
// Commit make the outer transaction's half-finished work live.
var ErrStageOpen = errors.New("a stage is already open")

// Stage is a read-write transaction over a forked copy of .sesam.
//
// Repo.Stage() hardlinks the live .sesam into .sesam-tmp (byte-copying the
// append-mutated audit log), then binds a fork-bound View (sesam-internal base
// ".sesam-tmp", in-memory state cloned from the live view). Mutators write into
// the fork; the embedded View's reads reflect the staged state ("see your own
// writes"). Commit makes the fork live with a single atomic directory swap;
// Rollback discards it.
type Stage struct {
	*View

	repo *Repo
	done bool

	// touched are worktree paths the stage created outside the fork, in
	// creation order. Rollback removes them; Commit keeps them.
	touched []string

	// moved are plaintext renames (old, new) that Rollback moves back.
	moved [][2]string
}

// Stage opens a read-write transaction. It errors if a stage is already open
// or the repo is closed. The caller must finish it with Commit or Rollback.
func (r *Repo) Stage() (*Stage, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.isClosed() {
		return nil, ErrClosed
	}
	if r.stage != nil {
		return nil, ErrStageOpen
	}

	// Drop any fork left behind by a crashed previous run before re-forking.
	if err := r.root.RemoveAll(forkSuffix); err != nil {
		return nil, fmt.Errorf("remove leftover staging copy: %w", err)
	}

	if err := r.materializeFork(); err != nil {
		_ = r.root.RemoveAll(forkSuffix)
		return nil, fmt.Errorf("create staging copy: %w", err)
	}

	s, err := r.buildStage()
	if err != nil {
		_ = r.root.RemoveAll(forkSuffix)
		return nil, err
	}

	r.stage = s
	return s, nil
}

// Update runs fn inside a stage, committing on success and rolling back on any
// error or panic. It is the convenience entry point RW CLI commands use.
//
// Updates do not nest: an Update from inside fn fails with ErrStageOpen, which
// aborts the outer one as well. Do the work on the stage fn was handed.
func (r *Repo) Update(fn func(*Stage) error) error {
	s, err := r.Stage()
	if err != nil {
		return err
	}
	defer func() { _ = s.Rollback() }() // no-op once committed

	if err := fn(s); err != nil {
		return err
	}

	return s.Commit()
}

// buildStage binds a fork-bound View to .sesam-tmp using the memory-based
// clone: the live audit log, keyring and verified state are cloned in memory
// (no replay), the audit log gets a fresh fd on the byte-copied fork log, and
// every sesam-internal path is pointed at the fork via SetBase. The signer is
// immutable and reused from the live secret manager.
func (r *Repo) buildStage() (*Stage, error) {
	// Fork operations write renameio temps into the fork's own tmp dir so a
	// crash leaves nothing stray in the live tree. materializeFork mirrors it,
	// but ensure it exists defensively (renameio fails hard on a missing dir).
	if err := r.root.MkdirAll(filepath.Join(forkSuffix, "tmp"), 0o700); err != nil {
		return nil, fmt.Errorf("create fork tmp dir: %w", err)
	}

	audit, err := r.auditLog.Fork(r.root, forkSuffix)
	if err != nil {
		return nil, fmt.Errorf("fork audit log: %w", err)
	}

	keyring := r.keyring.Clone()
	vstate := r.vstate.Clone(audit, keyring)
	signer := r.secret.Signer

	secret, err := core.BuildSecretManager(
		r.sesamDir,
		r.root,
		r.identities,
		signer,
		keyring,
		audit,
		vstate,
		forkSuffix,
	)
	if err != nil {
		_ = audit.Close()
		return nil, fmt.Errorf("build fork secret manager: %w", err)
	}

	user, err := core.BuildUserManager(
		r.root,
		signer,
		audit,
		vstate,
		secret,
	)
	if err != nil {
		_ = audit.Close()
		return nil, fmt.Errorf("build fork user manager: %w", err)
	}
	user.SetBase(forkSuffix)

	// config stays nil: it is lazy-loaded (View.cfg) the first time a config
	// mutator runs, giving the fork its own independent in-memory copy. Staged
	// edits never touch the live config and are written only on Commit, so a
	// Rollback (or a stage that never touches config) leaves sesam.yml untouched.
	fork := &View{
		mu:            r.mu, // shared with the Repo
		sesamDir:      r.sesamDir,
		root:          r.root,
		opts:          r.opts,
		pluginUI:      r.pluginUI,
		gitRepo:       r.gitRepo,
		whoami:        r.whoami,
		identityPaths: r.identityPaths,
		identities:    r.identities,
		auditLog:      audit,
		keyring:       keyring,
		vstate:        vstate,
		secret:        secret,
		user:          user,
	}

	return &Stage{View: fork, repo: r}, nil
}

// PruneUnusedAfterMerge removes secrets and signkeys that are not present in the vstate anymore.
func (s *Stage) PruneUnusedAfterMerge() error {
	users := make(map[string]bool, len(s.vstate.Users))
	for _, u := range s.vstate.Users {
		users[u.Name] = true
	}

	secrets := make(map[string]bool, len(s.vstate.Secrets))
	for _, sec := range s.vstate.Secrets {
		secrets[sec.RevealedPath] = true
	}

	prunedKeys, err := core.PruneOrphanSignKeys(s.root, forkSuffix, users)
	if err != nil {
		return fmt.Errorf("sync signkeys with the log: %w", err)
	}

	prunedObjs, err := core.PruneOrphanObjects(s.root, forkSuffix, secrets)
	if err != nil {
		return fmt.Errorf("sync objects with the log: %w", err)
	}

	if len(prunedKeys) > 0 || len(prunedObjs) > 0 {
		slog.Info(
			"merge: removed files the merged log no longer has",
			slog.Any("signkeys", prunedKeys),
			slog.Any("objects", prunedObjs),
		)
	}

	return nil
}

// materializeFork builds .sesam-tmp as a hardlink mirror of .sesam. The
// append-mutated audit log is byte-copied (a hardlink would let staged appends
// touch the live inode, defeating Rollback); everything else is hard-linked
// (cheap, and rewrites go through renameio which replaces inodes rather than
// mutating shared ones).
func (r *Repo) materializeFork() error {
	auditLogRel := filepath.Join(sesamSuffix, "audit", "log.jsonl")

	return fs.WalkDir(r.root.FS(), sesamSuffix, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}

		rel := filepath.FromSlash(p)
		dst := forkSuffix + strings.TrimPrefix(rel, sesamSuffix)

		if d.IsDir() {
			return r.root.MkdirAll(dst, 0o700)
		}

		// The audit log gets a forced byte copy (a hardlink would let staged
		// appends touch the live inode and survive a Rollback); everything else
		// hardlinks (cheap), copying only on filesystems that refuse.
		return core.CopyFile(r.root, rel, dst, rel != auditLogRel)
	})
}

// Commit makes the fork live with one atomic directory swap, then promotes the
// fork View onto the Repo so subsequent reads see committed state.
func (s *Stage) Commit() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.done {
		return ErrStageFinalized
	}

	// Durability before the swap: fsync the fork's directory tree so the
	// hardlink entries and the copied audit log are on disk for sure.
	// See man(2) fsync - not 100% sure it's necessary anymore, but better safe than sorry.
	if err := fsyncTree(s.repo.root, forkSuffix); err != nil {
		return fmt.Errorf("fsync fork: %w", err)
	}

	live := filepath.Join(s.repo.sesamDir, sesamSuffix)
	fork := filepath.Join(s.repo.sesamDir, forkSuffix)
	if err := atomicSwapDirs(live, fork); err != nil {
		return fmt.Errorf("swap fork into place: %w", err)
	}
	s.done = true // past the point of no return

	// Make the swap itself durable.
	_ = fsyncDir(s.repo.root, ".")

	// Promote: the fork's managers already hold the committed in-memory state
	// and their fds follow the swapped-in inodes. Re-base them to the live tree
	// and make the fork View the Repo's live View. No reopen, no replay.
	_ = s.repo.closeStateQuiet(false)

	s.auditLog.SetBase("")
	s.secret.SetBase("")
	s.user.SetBase("")

	s.repo.View = s.View
	s.repo.stage = nil

	// Persist the staged config to the live sesam.yml file(s), but only if a
	// config mutator actually loaded it (s.config != nil) — a config-free stage
	// (e.g. a plain seal) neither loads nor rewrites sesam.yml. Done after the
	// swap because the audit log is the authoritative state and sesam.yml is
	// only the desired-state mirror: if this fails the operation is already
	// committed, so a stale config is a warning, not a rollback.
	if s.config != nil {
		if err := s.config.Save(); err != nil {
			slog.Warn(
				"committed, but failed to persist sesam.yml",
				slog.String("err", err.Error()),
			)
		}
	}

	// Reap the old tree (now sitting at .sesam-tmp).
	if err := s.repo.root.RemoveAll(forkSuffix); err != nil {
		slog.Warn(
			"committed, but failed to remove the old tree (.sesam-tmp); it is removed on next load",
			slog.String("err", err.Error()),
		)
	}

	return nil
}

// Rollback discards the fork. Idempotent and safe to defer.
func (s *Stage) Rollback() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.done {
		return nil
	}
	s.done = true

	_ = s.closeStateQuiet(false)
	s.repo.stage = nil

	for _, mv := range slices.Backward(s.moved) {
		_ = s.repo.root.Rename(mv[1], mv[0])
	}

	// Newest first, so files go before the directories created for them.
	// Remove, not RemoveAll: a directory something else wrote into stays.
	for _, path := range slices.Backward(s.touched) {
		_ = s.repo.root.Remove(path)
	}

	// Repo's live state was never touched, so nothing to restore.
	return s.repo.root.RemoveAll(forkSuffix)
}

// UserTell adds or updates a user. For a new user it creates the account with
// access to `groups`, encrypting their secrets to `recipients`. For an existing
// user it changes the group membership (merging when additive) and adds any
// given recipients - reusing the exact change-groups and add-recipient paths so
// the behaviour matches those commands.
func (s *Stage) UserTell(ctx context.Context, user string, recipients, groups []string, additive bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, exists := s.vstate.UserExists(user); exists {
		// Both are optional when updating
		if len(groups) == 0 && len(recipients) == 0 {
			// no-op
			return nil
		}
		if len(groups) > 0 {
			if err := s.changeGroups(user, groups, additive); err != nil {
				return err
			}
		}
		if len(recipients) > 0 {
			if err := s.addRecipient(ctx, user, recipients); err != nil {
				return err
			}
		}
		return nil
	}

	return s.createUser(ctx, user, recipients, groups)
}

// createUser records a brand-new user in both the audit log and the config.
func (s *Stage) createUser(ctx context.Context, user string, recipients, groups []string) error {
	if err := s.user.UserTell(ctx, user, recipients, groups); err != nil {
		return fmt.Errorf("failed to add user: %w", err)
	}
	// Config edits stay in memory until Commit (see buildStage).
	cfg, err := s.cfg()
	if err != nil {
		return err
	}
	return cfg.UserTell(user, recipients, groups)
}

// UserKill removes a user from the set of authenticated users.
func (s *Stage) UserKill(user string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if err := s.user.UserKill(user); err != nil {
		return fmt.Errorf("failed to remove user: %w", err)
	}
	cfg, err := s.cfg()
	if err != nil {
		return err
	}
	return cfg.UserKill(user)
}

// Seal writes edited plaintext into the objects. Stale plaintext - older than
// its object - is left out and reported; a secret that changed on both sides
// is refused with a DivergedError, unless opts.All says to take the plaintext
// as it is everywhere, or opts.Paths and the Force flags do so for some.
func (s *Stage) Seal(ctx context.Context, opts SealOpts) (*SealResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	states := opts.States
	if states == nil {
		var err error
		if states, err = s.syncStates(ctx, opts.Sync); err != nil {
			return nil, err
		}
	}

	s.warnTracked(ctx, slices.Sorted(maps.Keys(states)))

	force, err := forcedPaths(states, opts)
	if err != nil {
		return nil, err
	}

	var diverged []string
	for _, p := range states.Paths(SecretStateDiverged) {
		if !force[p] && !opts.All {
			diverged = append(diverged, p)
		}
	}
	if len(diverged) > 0 {
		return nil, &DivergedError{Paths: diverged}
	}

	var stale []string
	advice := make(map[string]core.SealAdvice, len(states))
	for p, state := range states {
		switch {
		case state == SecretStateNotInSync, state == SecretStateNoSealedPath, state == SecretStateDiverged:
			// Edited or never sealed; a diverged one only gets here when forced.
			advice[p] = core.AdviceChanged
		case force[p], opts.All:
			// In sync or stale: sealed again, but no new content.
			advice[p] = core.AdviceForced
		case state == SecretStateInSync, state == SecretStateRecipientsChanged:
			advice[p] = core.AdviceUnchanged
		case state == SecretStateStale:
			advice[p] = core.AdviceKeep
			stale = append(stale, p)
		default:
			// missing plaintext, no access: sealOrPreserve preserves the object.
		}
	}

	// Merged content was sealed on the other side, possibly for users that our
	// side removed, so it does not count as rotated.
	if err := s.secret.Seal(ctx, opts.All, advice, !s.opts.InMerge); err != nil {
		return nil, fmt.Errorf("failed to seal secrets: %w", err)
	}

	slices.Sort(stale)
	return &SealResult{Stale: stale}, nil
}

// forcedPaths is the set of secrets opts wants sealed from their plaintext
// regardless of state. Named paths must be tracked and have readable plaintext,
// or the seal would silently preserve their object instead.
func forcedPaths(states SyncStates, opts SealOpts) (map[string]bool, error) {
	force := make(map[string]bool, len(opts.Paths))
	for _, p := range opts.Paths {
		state, ok := states[p]
		switch {
		case !ok:
			return nil, fmt.Errorf("%s: not a tracked secret", p)
		case state == SecretStateUserHasNoAccess:
			return nil, fmt.Errorf("%s: you have no access to this secret", p)
		case state == SecretStateNoRevealedPath:
			return nil, fmt.Errorf("%s: no plaintext to seal, reveal it first", p)
		}

		force[p] = true
	}

	var forceStates []SecretState
	if opts.ForceStale {
		forceStates = append(forceStates, SecretStateStale)
	}
	if opts.ForceDiverged {
		forceStates = append(forceStates, SecretStateDiverged)
	}
	for _, p := range states.Paths(forceStates...) {
		force[p] = true
	}

	return force, nil
}

// SecretAdd starts tracking the secret(s) at each path. Paths are sesam-relative.
// When additive, the groups are merged into an already-tracked secret's access
// list instead of replacing it. A non-zero mode is recorded for new and existing
// secrets alike and written to the config; zero means none was given: an
// existing secret keeps its mode and a new one gets the mode the config resolves for it.
// A non-nil revealMode is written to the config only, as it is not signed.
func (s *Stage) SecretAdd(ctx context.Context, revealedPaths, groups []string, mode core.SecretFileMode, revealMode *sesamConf.RevealMode, additive, nested bool) error {
	if len(revealedPaths) == 0 {
		return fmt.Errorf("missing secret path: pass at least one path")
	}

	if err := mode.Validate(); err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	cfg, err := s.cfg()
	if err != nil {
		return err
	}

	var files []string
	for _, p := range revealedPaths {
		if err := core.IsForbiddenPath(p); err != nil {
			return err
		}
		expanded, err := s.expandSecretFiles(p)
		if err != nil {
			return fmt.Errorf("failed to expand %q: %w", p, err)
		}
		files = append(files, expanded...)
	}

	for _, rel := range files {
		if err := core.IsForbiddenPath(rel); err != nil {
			continue
		}

		if err := s.addSecret(cfg, rel, groups, mode, revealMode, additive, nested); err != nil {
			return err
		}
	}

	return nil
}

// addSecret is SecretAdd for a single, already expanded path.
func (s *Stage) addSecret(cfg *sesamConf.Config, rel string, groups []string, fileMode core.SecretFileMode, revealMode *sesamConf.RevealMode, additive, nested bool) error {
	// A new secret takes the mode the config would declare for it, so the
	// two do not start out diverged.
	newFileMode, err := cfg.SecretFileMode(rel)
	if err != nil {
		return err
	}
	if fileMode != 0 {
		newFileMode = fileMode
	}

	_, existed := s.vstate.SecretExists(rel)
	vs, err := s.secret.SecretAdd(rel, groups, newFileMode, additive)
	if err != nil {
		return fmt.Errorf("failed to add secret %q: %w", rel, err)
	}

	if existed && fileMode != 0 && vs.FileMode.Perm() != fileMode.Perm() {
		if err := s.secret.SecretChangeFileMode(rel, fileMode); err != nil {
			return fmt.Errorf("failed to change mode of %q: %w", rel, err)
		}
		vs, _ = s.vstate.SecretExists(rel)
	}

	// cfg.SecretAdd reads empty groups as "no change", but for an existing
	// secret `--group admin` declares exactly that.
	var placed bool
	err = sesamConf.ErrNoSuchSecret
	if existed && len(groups) > 0 {
		err = cfg.SecretChangeGroups(rel, vs.DeclaredGroups())
	}
	if errors.Is(err, sesamConf.ErrNoSuchSecret) {
		// New, or missing from the config (e.g. removed by hand): add it.
		placed, err = cfg.SecretAdd(rel, nested, vs.DeclaredGroups())
	}
	if err != nil {
		return fmt.Errorf("failed to add secret %q to config: %w", rel, err)
	}

	// Like mode below: without --reveal the declared one stays.
	if revealMode != nil {
		if err := cfg.SecretChangeRevealMode(rel, *revealMode); err != nil {
			return fmt.Errorf("failed to set reveal mode of %q in config: %w", rel, err)
		}
	}

	// Without --mode an entry already in the config keeps whatever mode it
	// declares, so an edit not yet applied is not overwritten.
	if fileMode == 0 && !placed {
		return nil
	}

	declared, err := cfg.SecretFileMode(rel)
	if err != nil {
		return err
	}
	if declared.Perm() == vs.FileMode.Perm() {
		return nil
	}

	if err := cfg.SecretChangeFileMode(rel, vs.FileMode); err != nil {
		return fmt.Errorf("failed to set mode of %q in config: %w", rel, err)
	}

	return nil
}

// warnTracked warns about secrets whose plaintext git already tracks:
// .gitignore does not keep those out of the next commit.
func (s *Stage) warnTracked(ctx context.Context, revealedPaths []string) {
	prefix, err := core.SesamGitPrefix(s.gitRepo, s.sesamDir)
	if err != nil {
		return
	}
	trackedFiles, err := s.gitRepo.TrackedFiles(ctx, prefix)
	if err != nil {
		return
	}

	tracked := make(map[string]bool, len(trackedFiles))
	for _, name := range trackedFiles {
		tracked[name] = true
	}

	for _, p := range revealedPaths {
		if tracked[path.Join(prefix, filepath.ToSlash(p))] {
			slog.Warn(
				"plaintext is tracked by git and will keep being committed; untrack it with »git rm --cached«",
				slog.String("path", p),
			)
		}
	}
}

// SecretRemove stops tracking the secret(s) at each path.
func (s *Stage) SecretRemove(revealedPaths []string) error {
	if len(revealedPaths) == 0 {
		return fmt.Errorf("missing secret path: pass at least one path")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	cfg, err := s.cfg()
	if err != nil {
		return err
	}

	for _, p := range revealedPaths {
		targets := s.secretsUnder(p)
		if len(targets) == 0 {
			return fmt.Errorf("no secrets found for %q", p)
		}
		for _, secret := range targets {
			rel := secret.RevealedPath
			// A hand edit may have dropped the entry already: same intent.
			if err := cfg.SecretRemove(rel); err != nil && !errors.Is(err, sesamConf.ErrNoSuchSecret) {
				return fmt.Errorf("failed to remove secret %q from config: %w", rel, err)
			}
			if err := s.secret.SecretRemove(rel); err != nil {
				return fmt.Errorf("failed to remove secret %q: %w", rel, err)
			}
		}
	}

	return nil
}

// SecretMarkNeedsRotate marks the secret(s) at each path as needing rotation.
// A directory covers the secrets below it that do not need rotation yet. It
// returns the secrets skipped for lack of access.
func (s *Stage) SecretMarkNeedsRotate(revealedPaths []string, note string) (noAccess []string, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	targets, _, noAccess, err := s.rotationTargets(revealedPaths, true, nil)
	if err != nil {
		return nil, err
	}

	for _, rel := range targets {
		if err := s.secret.SecretMarkNeedsRotate(rel, note); err != nil {
			return nil, err
		}
	}

	return noAccess, nil
}

// ResolveRotationMarker clears the rotation need of the secret(s) at each
// path. A directory covers the flagged secrets below it. seqIDs limits it to
// the secrets that only these audit entries flag; those flagged by others too
// are returned as kept. noAccess are the secrets skipped for lack of access.
func (s *Stage) ResolveRotationMarker(revealedPaths []string, note string, seqIDs []uint64) (kept, noAccess []string, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	targets, kept, noAccess, err := s.rotationTargets(revealedPaths, false, seqIDs)
	if err != nil {
		return nil, nil, err
	}

	if len(seqIDs) > 0 {
		// Keep the link to the resolved entries in the log.
		ref := "resolves " + seqIDList(seqIDs)
		if note != "" {
			ref = note + " (" + ref + ")"
		}
		note = ref
	}

	for _, rel := range targets {
		if err := s.secret.ResolveRotationMarker(rel, note); err != nil {
			return nil, nil, err
		}
	}

	return kept, noAccess, nil
}

// rotationTargets returns the secrets at or beneath each path that are not in
// the state mark asks for yet, and apart from them those the user has no access
// to. With seqIDs, secrets that other entries flag too are kept instead. A
// path left without a target is an error.
func (s *Stage) rotationTargets(revealedPaths []string, mark bool, seqIDs []uint64) (targets, kept, noAccess []string, err error) {
	if len(revealedPaths) == 0 {
		return nil, nil, nil, fmt.Errorf("missing secret path: pass at least one path")
	}

	skip, refused := core.RotationNeeded, "already needs rotation"
	if !mark {
		skip, refused = core.RotationNotNeeded, "needs no rotation"
	}
	if len(seqIDs) > 0 {
		refused = "is not flagged by " + seqIDList(seqIDs)
	}

	user := s.secret.Signer.UserName()
	for _, p := range revealedPaths {
		secrets := s.secretsUnder(p)
		if len(secrets) == 0 {
			return nil, nil, nil, fmt.Errorf("no secrets found for %q", p)
		}

		wanted, readable, keptHere := 0, 0, 0
		for _, sec := range secrets {
			if sec.RotationState() == skip {
				continue
			}

			if len(seqIDs) > 0 {
				named := 0
				for _, reason := range sec.RotationReasons {
					if slices.Contains(seqIDs, reason.SeqID) {
						named++
					}
				}
				if named == 0 {
					continue
				}
				if named < len(sec.RotationReasons) {
					wanted++
					keptHere++
					kept = append(kept, sec.RevealedPath)
					continue
				}
			}

			wanted++
			if !s.vstate.UserHasAccess(user, sec.AccessGroups) {
				noAccess = append(noAccess, sec.RevealedPath)
				continue
			}

			readable++
			targets = append(targets, sec.RevealedPath)
		}

		switch {
		case wanted == 0 && p == "." && len(seqIDs) > 0:
			return nil, nil, nil, fmt.Errorf("no secret is flagged by %s", seqIDList(seqIDs))
		case wanted == 0:
			return nil, nil, nil, fmt.Errorf("%s %s", p, refused)
		case readable+keptHere == 0:
			return nil, nil, nil, fmt.Errorf("no access to %s", p)
		}
	}

	slices.Sort(targets)
	slices.Sort(kept)
	slices.Sort(noAccess)
	return slices.Compact(targets), slices.Compact(kept), slices.Compact(noAccess), nil
}

// seqIDList renders seq ids as #12, #14.
func seqIDList(seqIDs []uint64) string {
	refs := make([]string, len(seqIDs))
	for i, id := range seqIDs {
		refs[i] = "#" + strconv.FormatUint(id, 10)
	}
	return strings.Join(refs, ", ")
}

// SecretMove relocates the secret(s) at oldRevealedPath to newRevealedPath. A
// single secret is renamed directly; a directory moves every secret beneath it,
// preserving each one's path relative to the source root.
func (s *Stage) SecretMove(oldRevealedPath, newRevealedPath string, nested bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	cfg, err := s.cfg()
	if err != nil {
		return err
	}

	oldBase := filepath.Clean(oldRevealedPath)
	newBase := filepath.Clean(newRevealedPath)

	targets := s.secretsUnder(oldBase)
	if len(targets) == 0 {
		return fmt.Errorf("no secrets found for %q", oldRevealedPath)
	}

	for _, secret := range targets {
		oldRel := filepath.Clean(secret.RevealedPath)
		sub, err := filepath.Rel(oldBase, oldRel)
		if err != nil {
			return err
		}

		newRel := newBase
		if sub != "." {
			newRel = filepath.Join(newBase, sub)
		}

		if err := core.IsForbiddenPath(newRel); err != nil {
			return err
		}

		if err := s.secret.SecretMove(oldRel, newRel); err != nil {
			return fmt.Errorf("failed to move secret %q: %w", oldRel, err)
		}
		s.moved = append(s.moved, [2]string{oldRel, newRel})

		if err := cfg.SecretMove(oldRel, newRel, nested); err != nil {
			return fmt.Errorf("failed to move secret %q in config: %w", oldRel, err)
		}
	}

	return nil
}

// UserRename renames a user
func (s *Stage) UserRename(oldName, newName string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if err := s.user.UserRename(oldName, newName); err != nil {
		return err
	}
	if s.whoami == oldName {
		s.whoami = newName
	}

	cfg, err := s.cfg()
	if err != nil {
		return err
	}

	return cfg.UserRename(oldName, newName)
}

// UserChangeGroups sets the group membership of a user. When additive, the
// groups are merged into the user's current membership instead of replacing it.
func (s *Stage) UserChangeGroups(user string, groups []string, additive bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.changeGroups(user, groups, additive)
}

// changeGroups is the lock-free body of UserChangeGroups, also reused by the
// UserTell upsert path.
func (s *Stage) changeGroups(user string, groups []string, additive bool) error {
	// The audit layer resolves the additive merge and returns the final set, so
	// the config is written from the same list that was recorded.
	merged, err := s.user.UserChangeGroups(user, groups, additive)
	if err != nil {
		return err
	}

	cfg, err := s.cfg()
	if err != nil {
		return err
	}

	return cfg.UserChangeGroups(user, merged)
}

// UserAddRecipient grants additional public keys to a user.
func (s *Stage) UserAddRecipient(ctx context.Context, user string, pubKeySpecs []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.addRecipient(ctx, user, pubKeySpecs)
}

func (s *Stage) addRecipient(ctx context.Context, user string, pubKeySpecs []string) error {
	if err := s.user.UserAddRecipient(ctx, user, pubKeySpecs); err != nil {
		return err
	}

	cfg, err := s.cfg()
	if err != nil {
		return err
	}

	return cfg.UserAddRecipient(user, pubKeySpecs)
}

// UserRmRecipient removes public keys from a user.
func (s *Stage) UserRmRecipient(ctx context.Context, user string, pubKeySpecs []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if err := s.user.UserRmRecipient(ctx, user, pubKeySpecs); err != nil {
		return err
	}

	cfg, err := s.cfg()
	if err != nil {
		return err
	}

	return cfg.UserRmRecipient(user, pubKeySpecs)
}

// UserRegenerateSignKey issues a fresh signing key for a user.
func (s *Stage) UserRegenerateSignKey(user string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.user.UserRegenerateSignKey(user)
}

// fsyncTree fsyncs every directory under dir (inclusive) within root, so newly
// created directory entries (hardlinks, copies) are durable before the swap.
func fsyncTree(root *os.Root, dir string) error {
	return fs.WalkDir(root.FS(), dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return fsyncDir(root, filepath.FromSlash(p))
		}
		return nil
	})
}

func fsyncDir(root *os.Root, dir string) error {
	fd, err := root.Open(dir)
	if err != nil {
		return err
	}
	defer func() { _ = fd.Close() }()
	return fd.Sync()
}
