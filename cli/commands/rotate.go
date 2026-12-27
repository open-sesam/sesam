package commands

import (
	"cmp"
	"context"
	"fmt"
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

// updateNotingRotation runs r.Update and then tells how many secrets the
// update flagged for rotation.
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

	flagged := 0
	for _, sec := range vstate.Secrets {
		if slices.ContainsFunc(sec.Rotation, func(reason core.RotationReason) bool { return reason.SeqID > since }) {
			flagged++
		}
	}

	switch {
	case flagged == 1:
		fmt.Println("1 secret needs rotation now, see »sesam ls --all --needs-rotation«.")
	case flagged > 1:
		fmt.Printf("%d secrets need rotation now, see »sesam ls --all --needs-rotation«.\n", flagged)
	}
	return nil
}

// rotationCell describes the rotation state of sec for a table cell, naming
// the audit entries behind it.
func rotationCell(out *termenv.Output, sec core.VerifiedSecret) string {
	var state, color string
	switch sec.RotationState() {
	case core.RotationNotNeeded:
		return ""
	case core.RotationNeeded:
		state, color = "needed", colorYellow
	case core.RotationProbablyDone:
		state, color = "probably done", colorBlue
	}

	seqIDs := make([]string, 0, len(sec.Rotation))
	for _, reason := range sec.Rotation {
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
		for _, reason := range sec.Rotation {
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
