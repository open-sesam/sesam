package repo

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"path/filepath"

	"opensesam.org/sesam/core"
	sesamConf "opensesam.org/sesam/repo/config"
)

// EditSecret reveals one secret to .sesam/tmp, runs edit on that file, copies
// the result back into the worktree, and seals the repository. seal.Sync also
// decides whether the plaintext or the object is the current content. If the
// edit fails, a plaintext that was not there before is removed again.
func (r *Repo) EditSecret(ctx context.Context, revealedPath string, edit func(path string) error, seal SealOpts) (err error) {
	if edit == nil {
		return fmt.Errorf("missing editor")
	}

	tmpPath, before, err := r.stageForEdit(ctx, revealedPath, seal.Sync)
	if err != nil {
		return err
	}
	defer func() { _ = r.root.Remove(tmpPath) }()
	defer func() {
		if err == nil || before != SecretStateNoRevealedPath {
			return
		}
		if rmErr := r.root.Remove(revealedPath); rmErr != nil && !errors.Is(rmErr, fs.ErrNotExist) {
			err = errors.Join(err, fmt.Errorf("remove revealed %s: %w", revealedPath, rmErr))
		}
	}()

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

	if before != SecretStateNoRevealedPath {
		return nil
	}
	return r.HideManual(ctx, []string{revealedPath})
}

// HideManual removes the plaintext of the manual secrets among paths again,
// after an operation revealed them for its own use. Clean keeps it should it
// hold anything unsealed.
func (r *Repo) HideManual(ctx context.Context, paths []string) error {
	modes, err := r.RevealModes()
	if err != nil {
		return err
	}

	hide := map[string]bool{}
	for _, p := range paths {
		if modes[p] == sesamConf.RevealModeManual {
			hide[p] = true
		}
	}
	if len(hide) == 0 {
		return nil
	}

	_, err = r.Clean(ctx, CleanOpts{
		CheckFunc: func(path string) (bool, error) { return hide[path], nil },
	})
	return err
}

// RevealForReseal reveals stale and missing plaintext before an operation that
// drops or replaces signing keys: the seal re-signs only objects with current
// plaintext beside them, the others it would verify against keys that are gone.
// The returned func hides the manual secrets again; auto ones stay revealed,
// as after any hook.
func (r *Repo) RevealForReseal(ctx context.Context, sync SyncOpts) (func(), error) {
	states, err := r.SyncStates(ctx, sync)
	if err != nil {
		return func() {}, err
	}

	hide := func() {
		if err := r.HideManual(ctx, states.Paths(SecretStateNoRevealedPath)); err != nil {
			slog.Warn("failed to hide manual secrets again, see »sesam clean«", slog.Any("err", err))
		}
	}

	if err := r.RevealPaths(ctx, states.Paths(SecretStateNoRevealedPath, SecretStateStale)); err != nil {
		return hide, fmt.Errorf("reveal secrets before resealing: %w - every secret gets re-signed, so fix this one or remove it with »sesam rm«", err)
	}

	return hide, nil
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

	src, err := r.root.Open(tmpPath)
	if err != nil {
		return fmt.Errorf("open edited secret: %w", err)
	}
	defer func() { _ = src.Close() }()

	return writeRevealedFile(r.root, revealedPath, src, r.vstate.SecretPerm(revealedPath))
}
