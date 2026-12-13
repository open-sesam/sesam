package commands

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/urfave/cli/v3"
	"opensesam.org/sesam/core"
	"opensesam.org/sesam/repo"
)

func guessUserNameFromForgeID(recps []string) (string, error) {
	for _, recp := range recps {
		if email, ok := strings.CutPrefix(recp, "keyserver:"); ok {
			user, _, _ := strings.Cut(strings.TrimSpace(email), "@")
			slog.Info(fmt.Sprintf("guessed user %s from %s", user, recp))
			return user, nil
		}

		for _, prefix := range core.SupportedForges {
			if strings.HasPrefix(recp, prefix+":") {
				_, user, _ := strings.Cut(recp, ":")
				slog.Info(fmt.Sprintf("guessed user %s from %s", user, recp))
				return user, nil
			}
		}
	}

	return "", fmt.Errorf("failed to guess user name - please pass <user>")
}

// HandleTell adds a user/group relation and updates access.
func HandleTell(ctx context.Context, cmd *cli.Command, r *repo.Repo) error {
	recipients := cmd.StringSlice("recipient")
	groups, additive, err := resolveGroups(cmd, false)
	if err != nil {
		return err
	}

	// The "at least one group" rule is enforced where the resulting membership
	// is known: Stage.UserTell dispatches recipient-only/no-op updates for
	// existing users, and core rejects a brand-new user with no groups.
	user := cmd.StringArg("user")
	if user == "" {
		var err error
		user, err = guessUserNameFromForgeID(recipients)
		if err != nil {
			return err
		}
	}

	noSeal := cmd.Bool("no-seal")

	// tell + reseal commit atomically as a single .sesam swap.
	return r.Update(func(s *repo.Stage) error {
		if err := s.UserTell(ctx, user, recipients, groups, additive); err != nil {
			return err
		}
		if noSeal {
			return nil
		}
		return sealStage(ctx, cmd, r, s)
	})
}

func HandleKill(ctx context.Context, cmd *cli.Command, r *repo.Repo) error {
	user := cmd.StringArg("user")
	if user == "" {
		return fmt.Errorf("need <user>")
	}
	noSeal := cmd.Bool("no-seal")

	// kill + reseal commit atomically as a single .sesam swap.
	return r.Update(func(s *repo.Stage) error {
		if err := s.UserKill(user); err != nil {
			return err
		}
		if noSeal {
			return nil
		}
		return sealStage(ctx, cmd, r, s)
	})
}

func HandleRenameUser(_ context.Context, cmd *cli.Command, r *repo.Repo) error {
	oldName := cmd.StringArg("olduser")
	newName := cmd.StringArg("newuser")
	if oldName == "" || newName == "" {
		return fmt.Errorf("need <olduser> and <newuser>")
	}

	return r.Update(func(s *repo.Stage) error {
		return s.UserRename(oldName, newName)
	})
}

func HandleUserRemoveRecipient(ctx context.Context, cmd *cli.Command, r *repo.Repo) error {
	user := cmd.StringArg("user")
	if user == "" {
		return fmt.Errorf("need <user>")
	}
	recipients := cmd.StringSlice("recipient")
	noSeal := cmd.Bool("no-seal")

	if cmd.Bool("all-except") {
		users, err := r.ListUsers()
		if err != nil {
			return err
		}

		if len(recipients) == 0 {
			return fmt.Errorf("--all-except needs at least one recipient not to delete")
		}

		// Specs like github:bob or file:// only match stored keys once resolved.
		root, err := os.OpenRoot(r.SesamDir())
		if err != nil {
			return err
		}
		defer func() { _ = root.Close() }()

		keep, err := core.ParseAndResolveRecipients(ctx, root, recipients, r.PluginUI())
		if err != nil {
			return err
		}

		recipientsToDelete := []string{}
		for _, u := range users {
			if u.Name == user {
				// kick away all but the one mentioned:
				for _, recp := range u.Recps {
					if !slices.ContainsFunc(keep, func(k *core.Recipient) bool { return k.Equal(recp) }) {
						recipientsToDelete = append(recipientsToDelete, recp.String())
					}
				}

				recipients = recipientsToDelete
				break
			}
		}
	}

	if cmd.Bool("all-except") && len(recipients) == 0 {
		slog.Info("nothing to remove: the user only has the keys you kept", slog.String("user", user))
		return nil
	}

	return r.Update(func(s *repo.Stage) error {
		if err := s.UserRmRecipient(ctx, user, recipients); err != nil {
			return err
		}
		if noSeal {
			return nil
		}
		return sealStage(ctx, cmd, r, s)
	})
}

func HandleUserRegenerateSignKey(ctx context.Context, cmd *cli.Command, r *repo.Repo) error {
	user := cmd.StringArg("user")
	all := cmd.Bool("all")
	nonPQ := cmd.Bool("non-pq")

	set := 0
	for _, ok := range []bool{user != "", all, nonPQ} {
		if ok {
			set++
		}
	}
	if set != 1 {
		return fmt.Errorf("need exactly one of <user>, --all or --non-pq")
	}

	// New signing keys orphan the footers the old ones signed, and the seal
	// re-signs only those with current plaintext beside them. So stale
	// plaintext is refreshed, and missing plaintext is revealed for the
	// duration and removed again.
	sync := syncOpts(ctx, r.SesamDir())
	states, err := r.SyncStates(ctx, sync)
	if err != nil {
		return err
	}

	sync.Paths = states.Paths(repo.SecretStateNoRevealedPath)
	defer removeRevealed(ctx, r, sync)
	if err := r.RevealPaths(ctx, states.Paths(repo.SecretStateNoRevealedPath, repo.SecretStateStale)); err != nil {
		return fmt.Errorf("reveal secrets before regenerating signing keys: %w - the regen re-signs every secret, so fix this one or remove it with »sesam rm«", err)
	}

	return r.Update(func(s *repo.Stage) error {
		users := []string{user}
		if all || nonPQ {
			state, err := s.VerifiedState()
			if err != nil {
				return err
			}

			users = state.ClassicSignKeyUsers()
			if all {
				users = nil
				for _, u := range state.Users {
					users = append(users, u.Name)
				}
			}
			if len(users) == 0 {
				slog.Info("all signing keys are post-quantum already")
				return nil
			}
		}

		for _, u := range users {
			if err := s.UserRegenerateSignKey(u); err != nil {
				return err
			}
		}
		return sealStage(ctx, cmd, r, s)
	})
}

// removeRevealed deletes the plaintext at sync.Paths, revealed only for the
// duration of a command, and the directories above it that end up empty.
func removeRevealed(ctx context.Context, r *repo.Repo, sync repo.SyncOpts) {
	if len(sync.Paths) == 0 {
		return
	}

	_, err := r.Clean(ctx, repo.CleanOpts{
		Sync: sync,
		CheckFunc: func(path string) (bool, error) {
			return slices.ContainsFunc(sync.Paths, func(p string) bool {
				return p == path || strings.HasPrefix(p, path+string(filepath.Separator))
			}), nil
		},
	})
	if err != nil {
		slog.Warn("failed to remove plaintext revealed for the command, see »sesam clean«", slog.Any("err", err))
	}
}
