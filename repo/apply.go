package repo

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"slices"
	"strings"

	"opensesam.org/sesam/core"
	"opensesam.org/sesam/repo/diff"
)

// ConfigApplyOpts controls how an apply behaves.
type ConfigApplyOpts struct {
	// Force applies steps that arrived already committed, which
	// CommittedChangesError otherwise refuses. Reserve it for a declaration
	// whose origin you have checked.
	Force bool
}

// CommittedChangesError reports steps the working tree did not ask for: they
// are already in the committed configuration, so they reached this repository
// with a commit rather than with the edit in front of the user.
//
// Refusing them is what keeps a pushed sesam.yml from being applied by an
// admin who was only asked to "run sesam apply" - see the invalid modified
// config attack in docs/src/design.md.
//
// Error() is a short, library-friendly summary. Changes carries the full list
// for a caller - the cli - that wants to render it in detail instead.
type CommittedChangesError struct {
	Changes []diff.Change
}

func (e *CommittedChangesError) Error() string {
	return fmt.Sprintf(
		"sesam.yml declares %d change(s) that are already committed; pass --force to apply them anyway",
		len(e.Changes),
	)
}

// ConfigApply records what sesam.yml declares in the audit log, one entry per
// step of the diff.
//
// # It runs inside a stage, so the whole plan is a transaction
//
// The returned changes are the ones that were carried out, in the order they
// were applied. Nothing to do yields no changes and no error.
func (s *Stage) ConfigApply(ctx context.Context, opts ConfigApplyOpts) ([]diff.Change, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.isClosed() {
		return nil, ErrClosed
	}

	// Read sesam.yml once and reuse the declaration for the self-check below:
	// re-reading it there would compare against whatever the file says by the
	// time the last step finishes, not the declaration that was actually
	// planned against and applied
	declared, err := s.declaredState()
	if err != nil {
		return nil, err
	}

	// every step below is fed straight to the staged audit log,
	// which already rejects anything not validating
	plan := diff.Delta(s.vstate, declared)

	if plan.IsEmpty() {
		// plan.Changes, not nil: diff.Delta already guarantees a non-nil empty
		// slice here, so an apply with nothing to do matches diff's own
		// "nothing changed" output ([], not null) under --json.
		return plan.Changes, nil
	}

	if err := s.applyPreflight(ctx, plan.Changes, opts); err != nil {
		return nil, err
	}

	// Key work waits for the last step, so one apply can move every user from
	// classic to post-quantum keys (age cannot encrypt to both at once).
	// An error rolls the stage back, batch included.
	s.user.BeginKeyBatch()
	for _, change := range plan.Changes {
		if err := s.applyChange(ctx, change); err != nil {
			return nil, fmt.Errorf("failed to apply %q: %w%s", change, err, keyMoveHint(plan.Changes, change, err))
		}
	}
	if err := s.user.EndKeyBatch(); err != nil {
		return nil, fmt.Errorf("failed to apply sesam.yml: %w", err)
	}

	// The plan is only correct if it actually closed the gap. Re-diffing
	// against the same declaration catches anything the steps did not express.
	rest := diff.Delta(s.vstate, declared)

	if !rest.IsEmpty() {
		// An error rolls the stage back, so nothing is committed.
		return nil, fmt.Errorf("applied state differs from sesam.yml - this is a bug, nothing was changed: %v", rest.Changes)
	}

	return plan.Changes, nil
}

// keyMoveHint explains a key that is added to one user while still held by
// another one the same plan removes. Additions run before removals (see
// diff.opRank), so a key cannot move between users within one apply.
func keyMoveHint(plan []diff.Change, failed diff.Change, err error) string {
	var dup *core.DuplicatePubkeyError
	if !errors.As(err, &dup) {
		return ""
	}

	for _, c := range plan {
		if c.User != dup.Holder() {
			continue
		}

		switch {
		case c.Op == core.OpUserKill && failed.Op == core.OpUserTell:
			return fmt.Sprintf(
				"; to rename %s to %s run `sesam user rename %s %s` instead",
				dup.Holder(), failed.User, dup.Holder(), failed.User,
			)
		case c.Op == core.OpUserKill || c.Op == core.OpUserRmRecipients:
			return fmt.Sprintf(
				"; a key cannot move between users in one apply: remove it from %s first",
				dup.Holder(),
			)
		}
	}

	return ""
}

// applyPreflight rejects plans that would fail part-way through, so the user
// gets one clear reason instead of an error from the middle of the log.
func (s *Stage) applyPreflight(ctx context.Context, changes []diff.Change, opts ConfigApplyOpts) error {
	me, exists := s.vstate.UserExists(s.whoami)
	if !exists {
		return fmt.Errorf("user %s is not part of this repository", s.whoami)
	}

	// User operations are admin-only. Secret operations are open to anyone
	// with access to the secret, which verify checks per step.
	if !me.IsAdmin() {
		var userChanges []string
		for _, change := range changes {
			if change.User != "" {
				userChanges = append(userChanges, change.String())
			}
		}

		if len(userChanges) > 0 {
			return fmt.Errorf(
				"%s is not an admin and can only apply secret changes, but sesam.yml also declares: %s",
				s.whoami, strings.Join(userChanges, "; "),
			)
		}
	}

	// Every step is signed by whoever is applying, and verified against the
	// state the previous ones built - so a self-kill/self-demote anywhere but
	// the last step already dooms the rest of the plan to a verify failure,
	// rolling the whole stage back on its own. What that can't catch is the
	// self-kill/self-demote itself landing as the last (or only) step: nothing
	// follows it to fail, so it would otherwise go through and quietly cut off
	// the person who just ran the apply.
	for _, change := range changes {
		if change.User != s.whoami {
			continue
		}

		switch change.Op {
		case core.OpUserKill:
			return fmt.Errorf(
				"sesam.yml drops %s, who is applying it - have another admin apply this",
				s.whoami,
			)
		case core.OpUserChangeGroups:
			if !slices.Contains(change.Groups, "admin") {
				return fmt.Errorf(
					"sesam.yml takes admin from %s, who is applying it - have another admin apply this",
					s.whoami,
				)
			}
		}
	}

	return s.requireLocalChanges(ctx, changes, opts)
}

// requireLocalChanges enforces the rule that an apply may only carry out what
// the working tree asks for: a step the committed configuration already
// declares did not originate with the user running the command.
func (s *Stage) requireLocalChanges(ctx context.Context, changes []diff.Change, opts ConfigApplyOpts) error {
	if opts.Force {
		return nil
	}

	alreadyCommitted, err := s.committedConflicts(ctx, changes)
	if err != nil {
		return err
	}

	if len(alreadyCommitted) > 0 {
		return &CommittedChangesError{Changes: alreadyCommitted}
	}

	return nil
}

// applyChange carries out a single step against the audit log.
//
// It deliberately bypasses the Stage mutators: those keep sesam.yml in sync
// with the log, which is backwards here. The declaration is the input, so
// writing it back would re-marshal the user's file and, for a user or secret
// the config already declares, be refused outright.
func (s *Stage) applyChange(ctx context.Context, change diff.Change) error {
	switch change.Op {
	case core.OpUserTell:
		return s.user.UserTell(ctx, change.User, change.Keys, change.Groups)

	case core.OpUserKill:
		return s.user.UserKill(change.User)

	case core.OpUserChangeGroups:
		_, err := s.user.UserChangeGroups(change.User, change.Groups, false)
		return err

	case core.OpUserAddRecipients:
		return s.user.UserAddRecipient(ctx, change.User, change.Keys)

	case core.OpUserRmRecipients:
		return s.user.UserRmRecipient(ctx, change.User, change.Keys)

	case core.OpSecretAdd:
		// sesam.yml declared this secret before its plaintext existed on disk
		if err := s.touchIfMissing(change.Path); err != nil {
			return err
		}
		_, err := s.secret.SecretAdd(change.Path, change.Groups, false)
		return err

	case core.OpSecretRemove:
		return s.secret.SecretRemove(change.Path)

	case core.OpSecretChangeAccess:
		return s.secret.SecretChangeGroups(change.Path, change.Groups)

	default:
		return fmt.Errorf("unexpected core.Operation: %#v", change.Op)
	}
}

// touchIfMissing creates an empty file at path (and its parent directories)
// if nothing is there yet, recording what it created so Rollback can undo it.
func (s *Stage) touchIfMissing(path string) error {
	// Stat follows a dangling link and calls it missing; Create would follow it too.
	if err := core.NoSymlinks(s.root, path); err != nil {
		return fmt.Errorf("refusing to create: %w", err)
	}

	_, err := s.root.Stat(path)
	if err == nil {
		return nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("stat %s: %w", path, err)
	}

	var dirs []string
	for dir := filepath.Dir(path); dir != "."; dir = filepath.Dir(dir) {
		if _, err := s.root.Stat(dir); err == nil {
			break
		}
		dirs = append(dirs, dir)
	}

	if len(dirs) > 0 {
		if err := s.root.MkdirAll(dirs[0], 0o700); err != nil {
			return fmt.Errorf("create directory for %s: %w", path, err)
		}

		// Outermost first, so Rollback removes them innermost first.
		slices.Reverse(dirs)
		s.touched = append(s.touched, dirs...)
	}

	f, err := s.root.Create(path)
	if err != nil {
		return fmt.Errorf("touch %s: %w", path, err)
	}
	s.touched = append(s.touched, path)

	return f.Close()
}
