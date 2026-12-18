package repo

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/gofrs/flock"
)

// acquireLock grabs `<sesamDir>/.sesam.lock` for the lifetime of the Repo,
// released by Close.
//
// The lock deliberately lives *outside* `.sesam/`: every mutating operation
// atomically swaps the whole `.sesam` directory (see stage.go), and a lock
// file inside it would get a fresh inode on every swap, breaking flock's
// per-inode mutual exclusion. Keeping it a sibling gives it a stable inode.
func (r *Repo) acquireLock(ctx context.Context) error {
	sesamDir := filepath.Join(r.sesamDir, sesamSuffix)
	if _, err := os.Stat(sesamDir); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("%w at %s", ErrNoSesamDir, r.sesamDir)
		}
		return err
	}

	lockPath := filepath.Join(r.sesamDir, sesamLockName)
	fl, err := acquireRepoLock(ctx, lockPath, r.opts.lockTimeout())
	if err != nil {
		return err
	}
	r.lock = fl
	return nil
}

// TryAcquireMergeLock grabs the repo lock without waiting or fails immediately.
func TryAcquireMergeLock(sesamDir string) (*flock.Flock, error) {
	lockPath := filepath.Join(sesamDir, sesamLockName)
	fl, err := newLock(lockPath)
	if err != nil {
		return nil, err
	}

	locked, err := fl.TryLock()
	if err != nil {
		return nil, fmt.Errorf("acquire repository lock %s: %w", lockPath, err)
	}
	if !locked {
		return nil, fmt.Errorf("repository is locked by another sesam process (%s); finish or stop it, then retry the merge", lockPath)
	}

	return fl, nil
}

func acquireRepoLock(ctx context.Context, lockPath string, timeout time.Duration) (*flock.Flock, error) {
	lockCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	fl, err := newLock(lockPath)
	if err != nil {
		return nil, err
	}

	locked, err := fl.TryLockContext(lockCtx, 150*time.Millisecond)
	switch {
	case err == nil && locked:
		return fl, nil
	// Running out of time means someone else still holds it; the caller's own
	// cancellation (Ctrl-C) falls through and is reported as such.
	case err == nil, ctx.Err() == nil && errors.Is(err, context.DeadlineExceeded):
		return nil, fmt.Errorf("%w (waited %s for %s)", ErrLocked, timeout, lockPath)
	default:
		return nil, fmt.Errorf("failed to acquire repository lock %s: %w", lockPath, err)
	}
}

// newLock refuses a lock path that is not a regular file: flock follows
// symlinks, so a committed one would create files outside the repo.
func newLock(lockPath string) (*flock.Flock, error) {
	if info, err := os.Lstat(lockPath); err == nil && !info.Mode().IsRegular() {
		return nil, fmt.Errorf("lock file %s is not a regular file; remove it", lockPath)
	}

	return flock.New(lockPath), nil
}
