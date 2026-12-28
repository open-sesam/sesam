package commands

import (
	"cmp"
	"context"
	"fmt"
	"log/slog"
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

func markRotation(cmd *cli.Command, r *repo.Repo, mark func(*repo.Stage, []string, string) ([]string, error)) error {
	if cmd.Args().Len() == 0 {
		return fmt.Errorf("missing secret path: pass a path argument")
	}

	paths, err := toRepoPaths(r.SesamDir(), cmd.Args().Slice())
	if err != nil {
		return err
	}

	var noAccess []string
	if err := r.Update(func(s *repo.Stage) error {
		var err error
		noAccess, err = mark(s, paths, cmd.String("note"))
		return err
	}); err != nil {
		return err
	}

	if len(noAccess) > 0 {
		for i, p := range noAccess {
			noAccess[i] = DisplayPath(r.SesamDir(), p)
		}
		slog.Warn("skipped secrets you have no access to: " + strings.Join(noAccess, ", "))
	}
	return nil
}

// update runs r.Update for a command and points at the secrets that need
// rotation if it flagged any.
func update(r *repo.Repo, fn func(*repo.Stage) error) error {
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

	for _, sec := range vstate.Secrets {
		if slices.ContainsFunc(sec.RotationReasons, func(reason core.RotationReason) bool { return reason.SeqID > since }) {
			fmt.Print(rotationHint(vstate))
			break
		}
	}
	return nil
}

// rotationHint points at the secrets that need rotation, empty if none does.
func rotationHint(vstate *core.VerifiedState) string {
	n := 0
	for _, sec := range vstate.Secrets {
		if len(sec.RotationReasons) > 0 {
			n++
		}
	}

	var msg string
	switch {
	case n == 0:
		return ""
	case n == 1:
		msg = "↻ 1 secret needs rotation"
	default:
		msg = fmt.Sprintf("↻ %d secrets need rotation", n)
	}

	out := termenv.NewOutput(os.Stdout)
	msg += ", see »sesam ls --all --needs-rotate«."
	return out.String(msg).Foreground(out.Color(colorYellow)).String() + "\n"
}

// rotationCell describes the rotation state of sec for a table cell
func rotationCell(out *termenv.Output, sec core.VerifiedSecret) string {
	var state, color string
	switch sec.RotationState() {
	case core.RotationNotNeeded:
		return ""
	case core.RotationNeeded:
		state, color = "needed", colorYellow
	case core.RotationMaybeDone:
		state, color = "maybe done", colorBlue
	}

	seqIDs := make([]string, 0, len(sec.RotationReasons))
	for _, reason := range sec.RotationReasons {
		seqIDs = append(seqIDs, "#"+strconv.FormatUint(reason.SeqID, 10))
	}

	return out.String(state + " " + strings.Join(seqIDs, ",")).Foreground(out.Color(color)).String()
}

// logEntries returns the audit entries whose seq ids are in seqIDs.
func logEntries(r *repo.Repo, seqIDs map[uint64]bool) (map[uint64]*core.AuditEntrySigned, error) {
	entries := map[uint64]*core.AuditEntrySigned{}
	err := r.Log(func(e *core.AuditEntrySigned) error {
		if seqIDs[e.SeqID] {
			entries[e.SeqID] = e
		}
		return nil
	})
	return entries, err
}

// renderRotationReasons renders the audit entries that made any of secrets
// need rotation, newest first, the way »sesam log« does. Empty if none needs it.
func renderRotationReasons(out *termenv.Output, secrets []repo.SecretInfo, entries map[uint64]*core.AuditEntrySigned) string {
	var reasons []*core.AuditEntrySigned
	seen := map[uint64]bool{}
	for _, sec := range secrets {
		for _, reason := range sec.RotationReasons {
			if e := entries[reason.SeqID]; e != nil && !seen[reason.SeqID] {
				seen[reason.SeqID] = true
				reasons = append(reasons, e)
			}
		}
	}

	if len(reasons) == 0 {
		return ""
	}

	slices.SortFunc(reasons, func(a, b *core.AuditEntrySigned) int { return cmp.Compare(b.SeqID, a.SeqID) })
	return "\nRotation reasons:\n" + renderFlatLog(out, reasons, false)
}
