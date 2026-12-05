package commands

import (
	"context"
	"errors"
	"fmt"

	"github.com/urfave/cli/v3"
	"opensesam.org/sesam/repo"
)

// HandleOpen reveals what is missing or stale and keeps plaintext edited here,
// naming it. Named paths and --force-diverged take the object over such edits;
// --all overwrites everything.
func HandleOpen(ctx context.Context, cmd *cli.Command, r *repo.Repo) error {
	if cmd.Bool("all") && cmd.Args().Present() {
		return errors.New("--all reveals every secret, it takes no paths")
	}

	if cmd.Bool("all") {
		kept, err := r.RevealAll(ctx, true)
		printKeptNever(kept)
		return err
	}

	paths, err := toRepoPaths(r.SesamDir(), cmd.Args().Slice())
	if err != nil {
		return err
	}

	states, err := r.SyncStates(ctx, syncOpts(ctx, r.SesamDir()))
	if err != nil {
		return err
	}

	if err := r.CheckRevealable(states, paths); err != nil {
		return err
	}

	if cmd.Bool("force-diverged") {
		paths = append(paths, states.Paths(repo.SecretStateDiverged)...)
	}

	// Only edited plaintext is lost; the rest is a plain refresh.
	discarded := repo.SyncStates{}
	for _, p := range paths {
		if st := states[p]; st == repo.SecretStateNotInSync || st == repo.SecretStateDiverged {
			discarded[p] = st
		}
	}

	if err := r.RevealPaths(ctx, paths); err != nil {
		return err
	}

	for _, p := range paths {
		states[p] = repo.SecretStateInSync
	}

	if err := refreshStale(ctx, r, states, true); err != nil {
		return err
	}

	printDiscardedEdits(discarded)
	printKeptEdits(states)
	return nil
}

// printDiscardedEdits names the edited plaintext a reveal overwrote: it was
// gitignored and unsealed, so this is the only trace of it.
func printDiscardedEdits(discarded repo.SyncStates) {
	paths := discarded.Paths(repo.SecretStateNotInSync, repo.SecretStateDiverged)
	if len(paths) == 0 {
		return
	}

	printNote(
		fmt.Sprintf("discarded your unsealed edits in %d %s:", len(paths), pluralize("secret", len(paths))),
		paths,
		"They were overwritten with the sealed version.",
	)
}

// refreshStale is RefreshRevealed, naming the never plaintext it kept.
func refreshStale(ctx context.Context, r *repo.Repo, states repo.SyncStates, missing bool) error {
	kept, err := r.RefreshRevealed(ctx, states, missing)
	printKeptNever(kept)
	return err
}

// printKeptNever names never plaintext that stayed because it holds content
// not sealed yet.
func printKeptNever(kept []string) {
	if len(kept) == 0 {
		return
	}

	printNote(
		fmt.Sprintf("kept %d %s with reveal mode never:", len(kept), pluralize("secret", len(kept))),
		kept,
		"They hold content that is not sealed yet. Seal or discard it; the next `sesam reveal` removes the plaintext.",
	)
}

// printKeptEdits names the secrets a reveal did not touch because their
// plaintext was edited here.
func printKeptEdits(states repo.SyncStates) {
	modified := states.Paths(repo.SecretStateNotInSync)
	diverged := states.Paths(repo.SecretStateDiverged)
	kept := len(modified) + len(diverged)
	if kept == 0 {
		return
	}

	lines := modified
	for _, p := range diverged {
		lines = append(lines, p+" (its object changed in git as well)")
	}

	printNote(
		fmt.Sprintf("kept %d edited %s (not revealed):", kept, pluralize("secret", kept)),
		lines,
		"`sesam seal` keeps your version (`--force-diverged` for diverged ones), `sesam reveal <path>` takes the object (`--force-diverged` for all diverged ones).",
	)
}
