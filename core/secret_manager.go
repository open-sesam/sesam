package core

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"

	"filippo.io/age"
	"golang.org/x/sync/errgroup"
)

// SecretManager is the high level API to manage secrets,
// i.e. seal & reveal them and also add/remove/change secrets.
type SecretManager struct {
	// SesamDir is the absolute path to the sesam repository (the dir the
	// .sesam directory is in). It is kept only for operations that cannot go
	// through root: the renameat2 directory swap and handing paths to git.
	SesamDir string

	// root confines all of sesam's own file I/O to the repository. Every
	// path passed to it is relative to SesamDir.
	root *os.Root

	// Identities are the private keys the current user of sesam supplies.
	Identities Identities

	// Signer is our way to sign things with a per-user generated key.
	Signer Signer

	// Keyring is a collection of public keys
	Keyring Keyring

	// AuditLog is the log we can write our new entries to.
	AuditLog *AuditLog

	// State is the state won by replaying the audit log.
	State *VerifiedState

	base string
}

// SealAdvice is what a caller already knows about one plaintext, so Seal does
// not have to compare it with its object again. The zero value compares.
type SealAdvice int

const (
	// AdviceCompare decides by comparing plaintext and object (NeedsSeal).
	AdviceCompare SealAdvice = iota

	// AdviceChanged: the plaintext changed, seal it.
	AdviceChanged

	// AdviceUnchanged: the plaintext matches the object, reseal only when the
	// recipients changed or the footer no longer verifies.
	AdviceUnchanged

	// AdviceKeep: the plaintext is older than the object, leave the object alone.
	AdviceKeep

	// AdviceForced: seal it without knowing whether the plaintext changed.
	AdviceForced
)

// sealOutcome is what Seal did with one secret, counted into DetailSeal.
type sealOutcome int

const (
	sealKept sealOutcome = iota
	sealResealed
	sealNoAccess

	// sealChanged is sealResealed for a plaintext known to differ from the object.
	sealChanged
)

// ObjectMatch is how the plaintext of a secret relates to one sealed object -
// not necessarily the one on disk: any version git holds can be asked.
type ObjectMatch struct {
	// Content: the plaintext is what this object was sealed from.
	Content bool

	// Recipients: the object was sealed for the recipients the secret has now.
	Recipients bool
}

// SetBase points the manager's sesam-internal paths at base (a stage's fork
// dir, e.g. ".sesam-tmp"). Worktree (plaintext) paths are unaffected. Must be
// called before any sealing if the manager operates on a stage.
func (sm *SecretManager) SetBase(base string) { sm.base = base }

// BuildSecretManager uses the passed facilities to build a new SecretManager.
// root confines all file I/O to the repository; sesamDir is its absolute path,
// kept for the directory swap and git interop. `base` is the sesam-internal
// prefix the manager works under ("" for the live tree, a stage's fork dir
// otherwise) - it has to be known here because the scratch dir is scrubbed
// below, and a fork must not empty the live one.
func BuildSecretManager(
	sesamDir string,
	root *os.Root,
	identities Identities,
	signer Signer,
	keyring Keyring,
	log *AuditLog,
	state *VerifiedState,
	base string,
) (*SecretManager, error) {
	mgr := &SecretManager{
		SesamDir:   sesamDir,
		root:       root,
		Identities: identities,
		Signer:     signer,
		Keyring:    keyring,
		AuditLog:   log,
		State:      state,
		base:       base,
	}

	// Clear tmp dir before continuing:
	tmpDir := sesamTmpDir(base)
	_ = root.RemoveAll(tmpDir)
	_ = root.MkdirAll(tmpDir, 0o700)

	return mgr, nil
}

// recipientsFor returns the recipients that may reveal `revealedPath`,
// derived from the current verified state and keyring. The set of secrets
// lives in sm.State.Secrets - the source of truth - so the recipient list
// is always recomputed here rather than cached.
func (sm *SecretManager) recipientsFor(revealedPath string) Recipients {
	return sm.Keyring.Recipients(sm.State.UsersForSecret(revealedPath))
}

// The path helpers return repo-relative paths (relative to SesamDir). Callers
// needing an absolute path (the directory swap, the external git-diff tree)
// join them with SesamDir explicitly.

func (sm *SecretManager) cryptPath(path string) string {
	return filepath.Join(sm.objectsDir(), path+".sesam")
}

func (sm *SecretManager) objectsDir() string {
	return filepath.Join(sesamBase(sm.base), "objects")
}

// SealedPath returns the repo-relative path of the encrypted object for path.
func (sm *SecretManager) SealedPath(path string) string {
	return sm.cryptPath(path)
}

// SecretAdd adds a new secret to be managed by sesam. It returns the resulting
// verified secret, or nil when nothing changed. mode is only recorded for a new
// secret; an existing one keeps its mode (see SecretChangeFileMode).
func (sm *SecretManager) SecretAdd(revealedPath string, groups []string, mode SecretFileMode, additive bool) (*VerifiedSecret, error) {
	return sm.addOrChangeSecret(revealedPath, groups, mode, additive)
}

// SecretChangeFileMode changes the mode the secret at `revealedPath` is revealed
// with. Like SecretChangeGroups, it does not need the plaintext on disk.
func (sm *SecretManager) SecretChangeFileMode(revealedPath string, mode SecretFileMode) error {
	if err := validSecretPathFormat(revealedPath); err != nil {
		return fmt.Errorf("invalid secret path (%s): %w", revealedPath, err)
	}

	return sm.State.FeedEntry(
		sm.Signer,
		newAuditEntry(sm.Signer.UserName(), &DetailSecretChangeFileMode{
			RevealedPath: revealedPath,
			FileMode:     mode.Canonical(),
		}),
	)
}

// SecretMarkNeedsRotate records that the secret at revealedPath needs rotation.
func (sm *SecretManager) SecretMarkNeedsRotate(revealedPath, note string) error {
	if sec, ok := sm.State.SecretExists(revealedPath); ok && sec.RotationState() == RotationNeeded {
		return fmt.Errorf("%s already needs rotation", revealedPath)
	}

	return sm.State.FeedEntry(
		sm.Signer,
		newAuditEntry(sm.Signer.UserName(), &DetailMarkNeedsRotate{RevealedPath: revealedPath, Note: note}),
	)
}

// SecretUnmarkNeedsRotate records that the secret at revealedPath no longer
// needs rotation. A secret that does not need it is refused.
func (sm *SecretManager) SecretUnmarkNeedsRotate(revealedPath, note string) error {
	if sec, ok := sm.State.SecretExists(revealedPath); ok && sec.RotationState() == RotationNotNeeded {
		return fmt.Errorf("%s does not need rotation", revealedPath)
	}

	return sm.State.FeedEntry(
		sm.Signer,
		newAuditEntry(sm.Signer.UserName(), &DetailUnmarkNeedsRotate{RevealedPath: revealedPath, Note: note}),
	)
}

// SecretChangeGroups changes the access groups for the secret at `revealedPath`.
//
// Unlike SecretAdd, an empty list is a meaningful value here, meaning "admin only"
// so the change is always recorded. It also does not require the plaintext to be on disk:
// who may read a secret is independent of whether this machine has it revealed.
func (sm *SecretManager) SecretChangeGroups(revealedPath string, groups []string) error {
	if err := validSecretPathFormat(revealedPath); err != nil {
		return fmt.Errorf("invalid secret path (%s): %w", revealedPath, err)
	}

	return sm.changeAccess(revealedPath, groups)
}

// addOrChangeSecret emits a secret.add entry for a new secret and a
// secret.change_access entry for an existing one, deciding which based on
// whether the secret is already known. When additive and the secret exists, the
// given groups are merged into its current access list rather than replacing
// it. It returns the resulting verified secret.
func (sm *SecretManager) addOrChangeSecret(revealedPath string, groups []string, mode SecretFileMode, additive bool) (*VerifiedSecret, error) {
	if err := validSecretPath(sm.root, revealedPath); err != nil {
		return nil, fmt.Errorf("invalid secret path (%s): %w", revealedPath, err)
	}

	existing, exists := sm.State.SecretExists(revealedPath)
	if exists {
		if additive {
			// "admin" is implicit for secrets, so strip it from the current
			// list before merging to keep it out of the persisted set.
			groups = unionGroups(withoutAdmin(existing.AccessGroups), groups)
		}

		if len(groups) == 0 {
			// if no groups were given, there is nothing to change. Saying
			// "admin only" explicitly goes through SecretChangeGroups.
			return existing, nil
		}

		if err := sm.changeAccess(revealedPath, groups); err != nil {
			return nil, err
		}
	} else if err := sm.State.FeedEntry(
		sm.Signer,
		newAuditEntry(sm.Signer.UserName(), &DetailSecretAdd{
			RevealedPath: revealedPath,
			AccessGroups: groups,
			FileMode:     mode.Canonical(),
		}),
	); err != nil {
		return nil, err
	}

	vs, _ := sm.State.SecretExists(revealedPath)
	return vs, nil
}

// changeAccess records a secret.change_access entry for an already tracked
// secret. The verification layer rejects an unknown path or an author without
// access to it.
func (sm *SecretManager) changeAccess(revealedPath string, groups []string) error {
	return sm.State.FeedEntry(
		sm.Signer,
		newAuditEntry(sm.Signer.UserName(), &DetailSecretChangeAccess{
			RevealedPath: revealedPath,
			AccessGroups: groups,
		}),
	)
}

// Seal (re-)seals the known secrets. With all=false only secrets whose plaintext
// or recipient set drifted are re-encrypted; unchanged ones keep their existing
// ciphertext. When nothing was re-sealed or pruned, no audit entry is written,
// so a no-op seal (e.g. the pre-commit hook on a commit that touched no secrets)
// does not churn the log.
// Seal writes every secret's plaintext into its object. `all` reseals even what
// is in sync; otherwise `advice` (may be nil) says per plaintext what is already
// known about it, and everything else is compared with its object.
func (sm *SecretManager) Seal(ctx context.Context, all bool, advice map[string]SealAdvice) error {
	return sm.seal(ctx, all, advice, true)
}

// SealMerged is Seal while a merge is in progress. It records no content
// changes: merged content was sealed on the other side, possibly for users that
// our side removed, so it does not count as rotated.
func (sm *SecretManager) SealMerged(ctx context.Context, advice map[string]SealAdvice) error {
	return sm.seal(ctx, false, advice, false)
}

func (sm *SecretManager) seal(ctx context.Context, all bool, advice map[string]SealAdvice, recordChanges bool) error {
	objects := sm.objectsDir()
	if err := sm.root.MkdirAll(objects, 0o700); err != nil {
		return fmt.Errorf("create objects dir: %w", err)
	}

	// jobs are partly I/O bound, so allow more than we have cores.
	parallelJobs := 4 * runtime.GOMAXPROCS(0)
	errg := &errgroup.Group{}
	errg.SetLimit(parallelJobs)

	mu := sync.Mutex{}
	wanted := make(map[string]bool, len(sm.State.Secrets))
	sigs := make([]*secretFooter, 0, len(sm.State.Secrets))
	outcomes := map[sealOutcome]int{}
	var changed []string

	for _, vsecret := range sm.State.Secrets {
		errg.Go(func() error {
			if err := ctx.Err(); err != nil {
				return err
			}

			sig, outcome, err := sm.sealOrPreserve(vsecret.RevealedPath, all, advice[vsecret.RevealedPath])
			if err != nil {
				return fmt.Errorf("seal %s: %w", vsecret.RevealedPath, err)
			}

			mu.Lock()
			wanted[sm.cryptPath(vsecret.RevealedPath)] = true
			sigs = append(sigs, sig)
			outcomes[outcome]++
			if outcome == sealChanged && recordChanges {
				changed = append(changed, vsecret.RevealedPath)
			}
			mu.Unlock()
			return nil
		})
	}

	if err := errg.Wait(); err != nil {
		return err
	}

	// safety net: remove left over files or anything that was manually created.
	if err := sm.pruneObjects(wanted); err != nil {
		return fmt.Errorf("prune stale objects: %w", err)
	}

	// Check if the root hash actually changed, we might be able to just skip
	// adding the seal entry because nothing effectively happened.
	//
	// The exception are operations like "adding a user that has access to nothing"
	// That will still trigger the warning that we should seal, but in this case
	// we can just append the audit entry anyways.
	rootHash := buildRootHash(sigs)
	if rootHash == sm.State.LastSealRootHash && sm.State.SealRequiredSeqID == 0 {
		return nil
	}

	slices.Sort(changed)
	return sm.State.FeedEntry(
		sm.Signer,
		newAuditEntry(sm.Signer.UserName(), &DetailSeal{
			RootHash:       rootHash,
			FilesSealed:    len(sigs),
			Sealed:         outcomes[sealResealed] + outcomes[sealChanged],
			Kept:           outcomes[sealKept],
			NoAccess:       outcomes[sealNoAccess],
			ContentChanged: changed,
		}),
	)
}

// sealOrPreserve seals revealedPath in place under objects/. With access to the
// plaintext it re-encrypts (renameio replaces the object); otherwise it leaves
// the existing ciphertext untouched and reads back its footer. It is an error
// if there is neither plaintext nor an existing object.
func (sm *SecretManager) sealOrPreserve(revealedPath string, all bool, advice SealAdvice) (*secretFooter, sealOutcome, error) {
	dest := sm.cryptPath(revealedPath)
	if err := sm.root.MkdirAll(filepath.Dir(dest), 0o700); err != nil {
		return nil, 0, fmt.Errorf("create objects subdir: %w", err)
	}

	if err := NoSymlinks(sm.root, revealedPath); err != nil {
		return nil, 0, fmt.Errorf("refusing to seal: %w", err)
	}

	switch _, err := sm.root.Stat(revealedPath); {
	case err == nil:
		sealer := sm.Signer.UserName()
		if sm.State.SealerAuthorized(sealer, revealedPath) {
			outcome, footer, err := sm.decideSeal(revealedPath, all, advice)
			if err != nil {
				return nil, 0, fmt.Errorf("failed to check whether reseal is needed: %w", err)
			}

			if outcome == sealKept {
				return footer, sealKept, nil
			}

			footer, err = sealSecret(sm, revealedPath, sm.recipientsFor(revealedPath), dest, sealer)
			return footer, outcome, err
		}

		// Expected for non-recipients: they cannot re-seal what they cannot
		// read, so the existing ciphertext is preserved below. Debug, not Warn.
		slog.Debug(
			"not re-sealing path: user not authorized, preserving existing ciphertext",
			slog.String("user", sealer),
			slog.String("path", revealedPath),
		)
	case !os.IsNotExist(err):
		return nil, 0, fmt.Errorf("stat plaintext: %w", err)
	}

	// No (authorized) plaintext: the existing ciphertext stays in place,
	// unless its recipients drifted.
	if _, err := sm.root.Stat(dest); err != nil {
		return nil, 0, fmt.Errorf(
			"no plaintext at %q and no existing ciphertext at %q",
			revealedPath, dest,
		)
	}

	footer, err := sm.readSecretFooter(dest)
	if err != nil {
		return nil, 0, err
	}

	if !sm.State.SealerAuthorized(sm.Signer.UserName(), revealedPath) {
		return footer, sealNoAccess, nil
	}

	drifted, err := sm.recipientsDrifted(footer, revealedPath)
	if err != nil || !drifted {
		return footer, sealKept, err
	}

	return sm.resealObject(revealedPath, dest, footer)
}

// resealObject re-encrypts the object of a secret without plaintext on disk
// for its current recipients. The object is verified first, so a reseal never
// signs content its sealer was not allowed to write.
func (sm *SecretManager) resealObject(revealedPath, dest string, footer *secretFooter) (*secretFooter, sealOutcome, error) {
	// Buffered in .sesam/tmp, not streamed, otherwise big secrets could knock us out.
	tmpPath := filepath.Join(sesamTmpDir(sm.base), "reseal-"+rand.Text())
	plain, err := sm.root.OpenFile(tmpPath, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, 0, fmt.Errorf("create reseal buffer: %w", err)
	}
	defer func() {
		_ = plain.Close()
		_ = sm.root.Remove(tmpPath)
	}()

	err = sm.Reveal(revealedPath, plain)

	var noIdentity *age.NoIdentityMatchError
	if errors.As(err, &noIdentity) {
		// Not a recipient of the old object (e.g. just granted access): only
		// someone who is can reseal it.
		return footer, sealNoAccess, nil
	}
	if err != nil {
		return nil, 0, fmt.Errorf("verify object before reseal: %w", err)
	}

	if _, err := plain.Seek(0, io.SeekStart); err != nil {
		return nil, 0, fmt.Errorf("rewind reseal buffer: %w", err)
	}

	footer, err = sealReaderTo(sm, plain, revealedPath, sm.recipientsFor(revealedPath), dest, sm.Signer.UserName())
	return footer, sealResealed, err
}

// decideSeal says whether the plaintext at revealedPath has to be sealed
// (sealKept if not), and whether it is known to have changed (sealChanged).
// When it read the existing object's footer on the way, it hands that back so
// the caller need not read it again.
func (sm *SecretManager) decideSeal(revealedPath string, all bool, advice SealAdvice) (sealOutcome, *secretFooter, error) {
	switch {
	case all, advice == AdviceForced:
		return sealResealed, nil, nil
	case advice == AdviceChanged:
		return sealChanged, nil, nil
	case advice == AdviceKeep, advice == AdviceUnchanged:
		footer, err := sm.readSecretFooter(sm.cryptPath(revealedPath))
		if errors.Is(err, os.ErrNotExist) {
			// Nothing to keep or compare with; the plaintext is all there is.
			return sealChanged, nil, nil
		}
		if err != nil {
			return sealKept, nil, err
		}

		if advice == AdviceKeep {
			return sealKept, footer, nil
		}

		outdated, err := sm.footerOutdated(footer, revealedPath)
		if outdated {
			return sealResealed, footer, err
		}

		return sealKept, footer, err
	default:
		return sm.needsSeal(revealedPath)
	}
}

// pruneObjects removes object files under objects/ whose sesam-relative path is
// not in `wanted` (the set just sealed/preserved). Empty directories are left in
// place.
func (sm *SecretManager) pruneObjects(wanted map[string]bool) error {
	objects := sm.objectsDir()
	if _, err := sm.root.Stat(objects); os.IsNotExist(err) {
		return nil
	}

	var stale []string
	err := fs.WalkDir(sm.root.FS(), filepath.ToSlash(objects), func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(p, ".sesam") {
			return nil
		}
		if rel := filepath.FromSlash(p); !wanted[rel] {
			stale = append(stale, rel)
		}
		return nil
	})
	if err != nil {
		return err
	}

	for _, p := range stale {
		if err := sm.root.Remove(p); err != nil {
			return fmt.Errorf("remove stale object %s: %w", p, err)
		}
	}

	// Drop directories left empty by the removals. The old stage->objects swap
	// rebuilt the tree and never carried empty dirs; this keeps that property.
	if _, err := PruneEmptyDirs(sm.root, objects, nil, nil); err != nil {
		return err
	}
	return nil
}

func (sm *SecretManager) readSecretFooter(path string) (*secretFooter, error) {
	fd, err := sm.root.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	defer closeLogged(fd)

	_, footer, err := readFooter(fd)
	if err != nil {
		return nil, fmt.Errorf("read footer of %s: %w", path, err)
	}
	return footer, nil
}

// Reveal verifies and decrypts one managed secret to dst. Discard output on error.
func (sm *SecretManager) Reveal(revealedPath string, dst io.Writer) error {
	secret, exists := sm.State.SecretExists(revealedPath)
	if !exists {
		return fmt.Errorf("no such secret: %s", revealedPath)
	}
	if !sm.State.UserHasAccess(sm.Signer.UserName(), secret.AccessGroups) {
		return fmt.Errorf("user %s has no access to %s", sm.Signer.UserName(), revealedPath)
	}

	srcFd, err := sm.root.Open(sm.cryptPath(revealedPath))
	if err != nil {
		return fmt.Errorf("opening secret file failed: %w", err)
	}
	defer closeLogged(srcFd)

	_, err = RevealStreamAndVerify(
		srcFd,
		dst,
		sm.Identities.AgeIdentities(),
		sm.Keyring,
		sm.State.SealerAuthorized,
		revealedPath,
	)
	return err
}

// RevealAll writes out every secret the user can read, whatever the plaintext
// holds right now.
func (sm *SecretManager) RevealAll(ctx context.Context) error {
	return sm.reveal(ctx, nil)
}

// RevealPaths writes out the named secrets, whatever their plaintext holds.
// Unknown or inaccessible paths are skipped, so callers can pass a raw list
// from git.
func (sm *SecretManager) RevealPaths(ctx context.Context, paths []string) error {
	want := make(map[string]bool, len(paths))
	for _, p := range paths {
		want[p] = true
	}

	return sm.reveal(ctx, want)
}

// reveal writes out every secret in want, or all of them when want is nil. The
// nil case stays in here: an empty RevealPaths must reveal nothing, not everything.
func (sm *SecretManager) reveal(ctx context.Context, want map[string]bool) error {
	parallelJobs := 4 * runtime.GOMAXPROCS(0)
	g := new(errgroup.Group)
	g.SetLimit(parallelJobs)

	for _, vsecret := range sm.State.Secrets {
		g.Go(func() error {
			if err := ctx.Err(); err != nil {
				return err
			}

			if want != nil && !want[vsecret.RevealedPath] {
				return nil
			}

			if !sm.State.UserHasAccess(sm.Signer.UserName(), vsecret.AccessGroups) {
				// ignore files we can't decrypt:
				return nil
			}

			if err := revealSecret(sm, vsecret.RevealedPath); err != nil {
				return fmt.Errorf("failed to reveal %s: %w", vsecret.RevealedPath, err)
			}

			return nil
		})
	}

	return g.Wait()
}

// RevealTo reveals one known secret to dstPath. The copy is always private (0600)
func (sm *SecretManager) RevealTo(revealedPath, dstPath string) error {
	return revealSecretToPath(sm, revealedPath, dstPath, DefaultSecretFileMode.Perm())
}

// SyncFileModes chmods the revealed plaintext of every secret the user can read
// to the secret's mode, then widens the directories above (see syncDirModes).
// A mode change alone leaves the plaintext in sync, so no reveal would ever
// rewrite it. Missing plaintext and symlinks are skipped.
func (sm *SecretManager) SyncFileModes() error {
	var errs []error
	for _, vsecret := range sm.State.Secrets {
		if !sm.State.UserHasAccess(sm.Signer.UserName(), vsecret.AccessGroups) {
			continue
		}

		if err := NoSymlinks(sm.root, vsecret.RevealedPath); err != nil {
			continue
		}

		info, err := sm.root.Lstat(vsecret.RevealedPath)
		if err != nil || !info.Mode().IsRegular() {
			continue
		}

		want := vsecret.FileMode.Perm()
		if info.Mode().Perm() == want {
			continue
		}

		if err := sm.root.Chmod(vsecret.RevealedPath, want); err != nil {
			errs = append(errs, fmt.Errorf("chmod %s: %w", vsecret.RevealedPath, err))
		}
	}

	return errors.Join(append(errs, sm.syncDirModes())...)
}

// syncDirModes widens every directory between the sesam dir and a secret to
// the DirPerm of all secrets below it, so the secret's mode can take effect.
// It never narrows: a directory may hold files sesam does not manage. All
// secrets count, readable or not, so every user ends up with the same modes.
func (sm *SecretManager) syncDirModes() error {
	dirs := map[string]fs.FileMode{}
	for _, vsecret := range sm.State.Secrets {
		perm := vsecret.FileMode.DirPerm()
		for dir := filepath.Dir(vsecret.RevealedPath); dir != "."; dir = filepath.Dir(dir) {
			dirs[dir] |= perm
		}
	}

	var errs []error
	for dir, want := range dirs {
		if err := NoSymlinks(sm.root, dir); err != nil {
			continue
		}

		info, err := sm.root.Lstat(dir)
		if err != nil || !info.IsDir() {
			continue
		}

		have := info.Mode().Perm()
		if have|want == have {
			continue
		}

		if err := sm.root.Chmod(dir, have|want); err != nil {
			errs = append(errs, fmt.Errorf("chmod %s: %w", dir, err))
		}
	}

	return errors.Join(errs...)
}

// SecretRemove removes a secret from sesam's management.
// The encrypted files (+associated) are deleted, but the original file is not touched.
func (sm *SecretManager) SecretRemove(revealedPath string) error {
	if _, exists := sm.State.SecretExists(revealedPath); !exists {
		return fmt.Errorf("no such secret")
	}

	if err := sm.State.FeedEntry(
		sm.Signer,
		newAuditEntry(sm.Signer.UserName(), &DetailSecretRemove{
			RevealedPath: revealedPath,
		}),
	); err != nil {
		return fmt.Errorf("failed to add secret remove entry: %w", err)
	}

	return sm.root.RemoveAll(sm.cryptPath(revealedPath))
}

func (sm *SecretManager) SecretMove(oldRevealedPath, newRevealedPath string) error {
	if _, exists := sm.State.SecretExists(oldRevealedPath); !exists {
		return fmt.Errorf("failed to move non-existing secret: %s", oldRevealedPath)
	}

	for _, p := range []string{oldRevealedPath, newRevealedPath} {
		if err := NoSymlinks(sm.root, p); err != nil {
			return fmt.Errorf("refusing to move: %w", err)
		}
	}

	if _, err := sm.root.Lstat(newRevealedPath); !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("refusing to move: %s already exists", newRevealedPath)
	}

	_, statErr := sm.root.Stat(oldRevealedPath)
	needsReveal := statErr != nil
	if needsReveal {
		// Not yet revealed; reveal so the rename has plaintext to move. The
		// secret was not revealed before, so it must not be left revealed on
		// ANY exit path. Defer the cleanup (rather than only on success) so a
		// partial failure does not strand plaintext in the worktree — which a
		// Stage.Rollback could not remove, since it lives outside the fork.
		// The plaintext may sit at the old path (failure before rename) or the
		// new path (after), so remove both best-effort.
		if err := revealSecret(sm, oldRevealedPath); err != nil {
			return err
		}
		defer func() {
			_ = sm.root.Remove(newRevealedPath)
			_ = sm.root.Remove(oldRevealedPath)
		}()
	}

	if err := sm.State.FeedEntry(
		sm.Signer,
		newAuditEntry(sm.Signer.UserName(), &DetailSecretMove{
			OldRevealedPath: oldRevealedPath,
			NewRevealedPath: newRevealedPath,
		}),
	); err != nil {
		return fmt.Errorf("failed to add secret move entry: %w", err)
	}

	if err := sm.root.MkdirAll(filepath.Dir(newRevealedPath), 0o700); err != nil {
		return err
	}

	if err := sm.root.Rename(oldRevealedPath, newRevealedPath); err != nil {
		return err
	}

	if err := sm.root.RemoveAll(sm.cryptPath(oldRevealedPath)); err != nil {
		return err
	}

	// Materialize the moved object so it survives the cleanup above and the
	// caller's Seal can preserve it. No per-move seal entry is emitted: the
	// caller runs a single Seal after the whole move cascade, which writes
	// the one authoritative seal entry (instead of one per moved secret).
	_, err := sealSecret(
		sm,
		newRevealedPath,
		sm.recipientsFor(newRevealedPath),
		sm.cryptPath(newRevealedPath),
		sm.Signer.UserName(),
	)
	return err
}

// ShowSecret outputs the secret content of `path` to `dst`.
// It uses `ids` to decrypt it.
//
// `path` can be a path of an encrypted file (.sesam) or a revealed path.
//
// NOTE: This is primarily used to calculate content diffs. For performance reasons
// it does not verify signatures - this requires parsing all of the audit log.
// As a consequence it also does not check whether the sealer was authorized
// to seal this path. Use `sesam reveal` or `sesam verify --all` for that.
func ShowSecret(root *os.Root, ids Identities, path string, dst io.Writer) (bool, error) {
	if !strings.HasSuffix(path, ".sesam") {
		// Revealed path given: map it to its object. The plaintext need not
		// exist (not revealed, or no access).
		if err := validSecretPathFormat(path); err == nil {
			path = filepath.Join(".sesam", "objects", path+".sesam")
		}
	}

	srcFd, err := openForShow(root, path)
	if err != nil {
		// assume it's not something we can "show"
		return false, nil
	}

	defer closeLogged(srcFd)

	_, _, _, err = RevealStream(srcFd, dst, ids.AgeIdentities())
	return true, err
}

// openForShow reads in-repo paths through the root. An absolute path comes
// from git's diff textconv, which extracts the blob to a temp file outside the
// repo and passes that path; those are opened directly. Showing is a read-only
// decryption for display, so reading outside the root sandbox is acceptable.
func openForShow(root *os.Root, path string) (*os.File, error) {
	if filepath.IsAbs(path) {
		//nolint:gosec // textconv hands us an external blob temp path to read.
		return os.Open(path)
	}
	return root.Open(path)
}

// needsSeal is the fallback when nothing is known about a plaintext: the object
// has to be resealed if the recipients changed or the plaintext is not what it
// was sealed from (sealChanged). A missing plaintext or object counts as "needs
// seal" rather than an error. When the object is read, its footer is returned so the caller
// can reuse it instead of reading it again.
//
// The recipient check works off the signed footer alone (no decryption), so it
// holds even when the current sealer cannot read the existing object; only the
// plaintext comparison decrypts the sealed file's age key.
func (sm *SecretManager) needsSeal(revealedPath string) (sealOutcome, *secretFooter, error) {
	// TODO: During seal we can get the file key directly without re-reading, should be a parameter here.
	sealFd, err := sm.root.Open(sm.cryptPath(revealedPath))
	if errors.Is(err, os.ErrNotExist) {
		return sealChanged, nil, nil
	}
	if err != nil {
		return sealKept, nil, err
	}
	defer closeLogged(sealFd)

	if _, err := sm.root.Stat(revealedPath); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return sealResealed, nil, nil
		}

		return sealKept, nil, err
	}

	_, footer, err := readFooter(sealFd)
	if err != nil {
		return sealKept, nil, err
	}

	// An outdated footer is resealed without comparing: whether the content
	// changed stays unknown rather than costing a decrypt.
	outdated, err := sm.footerOutdated(footer, revealedPath)
	if err != nil {
		return sealKept, footer, err
	}
	if outdated {
		return sealResealed, footer, nil
	}

	matches, err := sm.plaintextMatches(revealedPath, sealFd, footer)
	if err != nil {
		return sealKept, footer, err
	}
	if matches {
		return sealKept, footer, nil
	}

	return sealChanged, footer, nil
}

// MatchObject compares the plaintext at revealedPath with one sealed object,
// on disk or fished out of git history, and says whether it is what the object
// was sealed from and whether the object still names the secret's recipients.
func (sm *SecretManager) MatchObject(revealedPath string, object io.ReadSeeker) (ObjectMatch, error) {
	_, footer, err := readFooter(object)
	if err != nil {
		return ObjectMatch{}, err
	}

	drifted, err := sm.recipientsDrifted(footer, revealedPath)
	if err != nil {
		return ObjectMatch{}, err
	}

	matches, err := sm.plaintextMatches(revealedPath, object, footer)

	var noIdentity *age.NoIdentityMatchError
	if errors.As(err, &noIdentity) {
		return ObjectMatch{Recipients: !drifted}, nil
	}

	return ObjectMatch{Content: matches, Recipients: !drifted}, err
}

// plaintextMatches hashes the plaintext the way footer says and compares under
// the object's age key. `object` has to be positioned at the start of the age
// stream (readFooter leaves it there).
func (sm *SecretManager) plaintextMatches(revealedPath string, object io.Reader, footer *secretFooter) (bool, error) {
	newHash, hashCode, err := hasherForStored(footer.CipherTextHash)
	if err != nil {
		return false, err
	}

	ageKey, err := readAgeEncryptionKey(object, sm.Identities.AgeIdentities())
	if err != nil {
		return false, err
	}

	plainFd, err := sm.root.Open(revealedPath)
	if err != nil {
		return false, err
	}
	defer closeLogged(plainFd)

	plainContentHash := newHash()
	if _, err := io.Copy(plainContentHash, plainFd); err != nil {
		return false, err
	}
	_, _ = plainContentHash.Write([]byte(revealedPath))

	got := MulticodeEncode(keyContentHash(newHash, ageKey, plainContentHash.Sum(nil)), hashCode)
	return got == footer.HMACContentHash, nil
}

// footerOutdated reports whether the object has to be resealed even though its
// plaintext did not change: the recipients drifted, the footer signature no
// longer verifies against the keyring (e.g. the sealer's signing key was
// regenerated), its sealer may not seal this path, or the object's bytes do
// not match the footer. No decryption.
func (sm *SecretManager) footerOutdated(footer *secretFooter, revealedPath string) (bool, error) {
	drifted, err := sm.recipientsDrifted(footer, revealedPath)
	if err != nil || drifted {
		return drifted, err
	}

	if !sm.State.SealerAuthorized(footer.SealedBy, revealedPath) {
		return true, nil
	}

	if ok, err := sm.objectMatchesFooter(footer, revealedPath); err != nil || !ok {
		return !ok, err
	}

	if sm.footerVerifies(footer) {
		return false, nil
	}

	// Either the sealer's key was regenerated or the footer was tampered with.
	// Both look the same from here, and resealing erases the evidence.
	slog.Warn(
		"seal: footer signature does not verify (might happen after regen-sign-key, but could mean someone changed the file)",
		slog.String("path", revealedPath),
		slog.String("sealed_by", footer.SealedBy),
	)
	return true, nil
}

func (sm *SecretManager) objectMatchesFooter(footer *secretFooter, revealedPath string) (bool, error) {
	fd, err := sm.root.Open(sm.cryptPath(revealedPath))
	if err != nil {
		return false, err
	}
	defer closeLogged(fd)

	ageRd, _, err := readFooter(fd)
	if err != nil {
		return false, err
	}

	return cipherTextMatches(ageRd, footer, revealedPath)
}

// footerVerifies checks the footer signature against the current keyring. The
// ciphertext hash is taken from the footer as is; comparing it to the actual
// ciphertext is up to reveal and verify.
func (sm *SecretManager) footerVerifies(footer *secretFooter) bool {
	var data []byte
	for _, h := range []string{footer.CipherTextHash, footer.HMACContentHash, footer.RecipientsHash} {
		raw, _, err := multicodeDecode(h)
		if err != nil {
			return false
		}
		data = append(data, raw...)
	}

	_, err := sm.Keyring.Verify(SesamDomainSignSecretTag, data, footer.Signature, footer.SealedBy)
	return err == nil
}

// recipientsDrifted reports whether the footer was sealed for a different
// recipient set than revealedPath has now. Footer only, no decryption.
func (sm *SecretManager) recipientsDrifted(footer *secretFooter, revealedPath string) (bool, error) {
	newHash, hashCode, err := hasherForStored(footer.CipherTextHash)
	if err != nil {
		return false, err
	}

	want := MulticodeEncode(recipientsHash(newHash, sm.recipientsFor(revealedPath)), hashCode)
	return footer.RecipientsHash != want, nil
}
