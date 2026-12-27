package commands

import (
	"context"
	"fmt"

	"github.com/urfave/cli/v3"
	"opensesam.org/sesam/repo"
)

// HandleRotateMark marks the secrets at the given paths as needing rotation.
func HandleRotateMark(_ context.Context, cmd *cli.Command, r *repo.Repo) error {
	return markRotation(cmd, r, (*repo.Stage).SecretMarkNeedsRotate)
}

// HandleRotateUnmark clears the rotation need of the secrets at the given paths.
func HandleRotateUnmark(_ context.Context, cmd *cli.Command, r *repo.Repo) error {
	return markRotation(cmd, r, (*repo.Stage).SecretUnmarkNeedsRotate)
}

func markRotation(cmd *cli.Command, r *repo.Repo, mark func(*repo.Stage, []string, string) error) error {
	if cmd.Args().Len() == 0 {
		return fmt.Errorf("missing secret path: pass a path argument")
	}

	paths, err := toRepoPaths(r.SesamDir(), cmd.Args().Slice())
	if err != nil {
		return err
	}

	return r.Update(func(s *repo.Stage) error {
		return mark(s, paths, cmd.String("note"))
	})
}
