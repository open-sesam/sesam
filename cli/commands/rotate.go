package commands

import (
	"context"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/muesli/termenv"
	"github.com/urfave/cli/v3"
	"opensesam.org/sesam/core"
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

// updateNotingRotation runs r.Update and then names the secrets the update
// flagged for rotation.
func updateNotingRotation(r *repo.Repo, fn func(*repo.Stage) error) error {
	vstate, err := r.VerifiedState()
	if err != nil {
		return err
	}
	since := vstate.VerifiedUntil

	if err := r.Update(fn); err != nil {
		return err
	}

	if vstate, err = r.VerifiedState(); err != nil {
		return err
	}

	var lines []string
	for _, sec := range vstate.Secrets {
		flagged := false
		var users []string
		for _, reason := range sec.Rotation {
			if reason.SeqID <= since {
				continue
			}

			flagged = true
			if reason.User != "" && !slices.Contains(users, reason.User) {
				users = append(users, reason.User)
			}
		}

		if !flagged {
			continue
		}

		line := DisplayPath(r.SesamDir(), sec.RevealedPath)
		if len(users) > 0 {
			line += " (read by " + strings.Join(users, ", ") + ")"
		}
		lines = append(lines, line)
	}

	if len(lines) == 0 {
		return nil
	}

	slices.Sort(lines)
	printNote(
		fmt.Sprintf("%d %s should be rotated now:", len(lines), pluralize("secret", len(lines))),
		lines,
		"once rotated, run »sesam rotate unmark <path>«.",
	)
	return nil
}

// rotationCell describes the rotation state of sec for a table cell, naming
// the audit entries behind it.
func rotationCell(sec core.VerifiedSecret) string {
	var state string
	switch sec.RotationState() {
	case core.RotationNotNeeded:
		return ""
	case core.RotationNeeded:
		state = "needed"
	case core.RotationProbablyDone:
		state = "probably done"
	}

	seqIDs := make([]string, 0, len(sec.Rotation))
	for _, reason := range sec.Rotation {
		seqIDs = append(seqIDs, "#"+strconv.FormatUint(reason.SeqID, 10))
	}

	return state + " " + strings.Join(seqIDs, ",")
}

// renderRotationReasons renders the audit entries that made any of secrets
// need rotation, the way »sesam log« does. Empty if none needs it.
func renderRotationReasons(r *repo.Repo, secrets []repo.SecretInfo) (string, error) {
	seqIDs := map[uint64]bool{}
	for _, sec := range secrets {
		for _, reason := range sec.Rotation {
			seqIDs[reason.SeqID] = true
		}
	}

	if len(seqIDs) == 0 {
		return "", nil
	}

	var entries []*core.AuditEntrySigned
	if err := r.Log(func(e *core.AuditEntrySigned) error {
		if seqIDs[e.SeqID] {
			entries = append(entries, e)
		}
		return nil
	}); err != nil {
		return "", err
	}

	return "\nRotation reasons:\n" + renderFlatLog(termenv.NewOutput(os.Stdout), entries, false), nil
}
