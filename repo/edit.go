package repo

import (
	"context"
	"fmt"
	"io"
	"path/filepath"

	"github.com/sahib/renameio/v2"
	"opensesam.org/sesam/core"
	sesamConf "opensesam.org/sesam/repo/config"
)

// EditSecret reveals one secret to .sesam/tmp, runs edit on that file, copies
// the result back into the worktree, and seals the repository. seal.Sync also
// decides whether the plaintext or the object is the current content.
func (r *Repo) EditSecret(ctx context.Context, revealedPath string, edit func(path string) error, seal SealOpts) error {
	if edit == nil {
		return fmt.Errorf("missing editor")
	}

	tmpPath, before, err := r.stageForEdit(ctx, revealedPath, seal.Sync)
	if err != nil {
		return err
	}
	defer func() { _ = r.root.Remove(tmpPath) }()

	if err := edit(filepath.Join(r.sesamDir, tmpPath)); err != nil {
		return err
	}
	if err := r.copyEditedSecret(tmpPath, revealedPath); err != nil {
		return err
	}

	if err := r.Update(func(s *Stage) error {
		_, err := s.Seal(ctx, seal)
		return err
	}); err != nil {
		return err
	}

	return r.hideAfterEdit(ctx, revealedPath, before)
}

// hideAfterEdit removes the plaintext the edit left at revealedPath when its
// reveal mode would not have put it there: never, or explicit and not
// revealed before. Clean keeps it should it hold anything unsealed.
func (r *Repo) hideAfterEdit(ctx context.Context, revealedPath string, before SecretState) error {
	modes, err := r.RevealModes()
	if err != nil {
		return err
	}

	switch modes[revealedPath] {
	case sesamConf.RevealModeNever:
	case sesamConf.RevealModeExplicit:
		if before != SecretStateNoRevealedPath {
			return nil
		}
	default:
		return nil
	}

	_, err = r.Clean(ctx, CleanOpts{
		CheckFunc: func(path string) (bool, error) { return path == revealedPath, nil },
	})
	return err
}

// stageForEdit puts the secret's current content into .sesam/tmp: the plaintext
// when the user has one (unsealed edits included), the object when the
// plaintext is missing or older than the object. It returns the sync state
// the secret was in.
func (r *Repo) stageForEdit(ctx context.Context, revealedPath string, sync SyncOpts) (string, SecretState, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.isClosed() {
		return "", SecretStateNone, ErrClosed
	}

	// The copy in and out would follow a symlink and then replace it, so the
	// seal's own check would never see it.
	if err := core.NoSymlinks(r.root, revealedPath); err != nil {
		return "", SecretStateNone, fmt.Errorf("refusing to edit: %w", err)
	}

	sync.Paths = []string{revealedPath}
	states, err := r.syncStates(ctx, sync)
	if err != nil {
		return "", SecretStateNone, err
	}

	state, ok := states[revealedPath]
	if !ok {
		return "", SecretStateNone, fmt.Errorf("no such secret: %s", revealedPath)
	}

	tmpPath := filepath.Join(core.SesamTmpDir(), revealedPath)
	switch state {
	case SecretStateUserHasNoAccess:
		return "", SecretStateNone, fmt.Errorf("no access to %s", revealedPath)
	case SecretStateNoRevealedPath, SecretStateStale:
		if err := r.secret.RevealTo(revealedPath, tmpPath); err != nil {
			return "", SecretStateNone, fmt.Errorf("failed to reveal %s: %w", revealedPath, err)
		}
	default:
		if err := r.root.MkdirAll(filepath.Dir(tmpPath), 0o700); err != nil {
			return "", SecretStateNone, fmt.Errorf("create tmp dir: %w", err)
		}
		if err := core.CopyFile(r.root, revealedPath, tmpPath, false); err != nil {
			return "", SecretStateNone, fmt.Errorf("copy %s for editing: %w", revealedPath, err)
		}
	}

	return tmpPath, state, nil
}

func (r *Repo) copyEditedSecret(tmpPath, revealedPath string) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.isClosed() {
		return ErrClosed
	}
	if err := r.root.MkdirAll(filepath.Dir(revealedPath), 0o700); err != nil {
		return fmt.Errorf("create revealed dir: %w", err)
	}

	perm := core.DefaultSecretMode.Perm()
	if vs, ok := r.vstate.SecretExists(revealedPath); ok {
		perm = vs.Mode.Perm()
	}

	src, err := r.root.Open(tmpPath)
	if err != nil {
		return fmt.Errorf("open edited secret: %w", err)
	}
	defer func() { _ = src.Close() }()

	dst, err := renameio.NewPendingFile(
		revealedPath,
		renameio.WithRoot(r.root),
		renameio.WithTempDir(core.SesamTmpDir()),
		renameio.WithPermissions(perm),
	)
	if err != nil {
		return fmt.Errorf("create revealed file: %w", err)
	}
	defer func() { _ = dst.Cleanup() }()

	if _, err := io.Copy(dst, src); err != nil {
		return fmt.Errorf("copy edited secret: %w", err)
	}
	_ = dst.Chmod(perm)
	if err := dst.CloseAtomicallyReplace(); err != nil {
		return fmt.Errorf("replace revealed file: %w", err)
	}
	return nil
}
