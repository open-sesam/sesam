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
	paths, err := rotationPaths(cmd, r, false)
	if err != nil {
		return err
	}

	var noAccess []string
	if err := r.Update(func(s *repo.Stage) error {
		var err error
		noAccess, err = s.SecretMarkNeedsRotate(paths, cmd.String("note"))
		return err
	}); err != nil {
		return err
	}

	warnNoAccess(r, noAccess)
	return nil
}

// HandleRotateResolve clears the rotation need of the secrets at the given
// paths, or of those that only the given audit entries flag.
func HandleRotateResolve(_ context.Context, cmd *cli.Command, r *repo.Repo) error {
	seqIDs := cmd.Uint64Slice("seq-id")
	paths, err := rotationPaths(cmd, r, len(seqIDs) > 0)
	if err != nil {
		return err
	}

	var kept, noAccess []string
	if err := r.Update(func(s *repo.Stage) error {
		var err error
		kept, noAccess, err = s.ResolveRotationMarker(paths, cmd.String("note"), seqIDs)
		return err
	}); err != nil {
		return err
	}

	warnNoAccess(r, noAccess)
	if len(kept) > 0 {
		vstate, err := r.VerifiedState()
		if err != nil {
			return err
		}
		slog.Info(keptHint(r, vstate, kept, seqIDs))
	}
	return nil
}

// rotationPaths returns the path arguments as sesam-relative paths. Without
// any, it is the whole repository if wholeRepo is set, else an error.
func rotationPaths(cmd *cli.Command, r *repo.Repo, wholeRepo bool) ([]string, error) {
	switch {
	case cmd.Args().Len() > 0:
		return toRepoPaths(r.SesamDir(), cmd.Args().Slice())
	case wholeRepo:
		return []string{"."}, nil
	default:
		return nil, fmt.Errorf("missing secret path: pass a path argument")
	}
}

// warnNoAccess warns about the secrets a command skipped for lack of access.
func warnNoAccess(r *repo.Repo, noAccess []string) {
	if len(noAccess) == 0 {
		return
	}

	for i, p := range noAccess {
		noAccess[i] = DisplayPath(r.SesamDir(), p)
	}
	slog.Warn("skipped secrets you have no access to: " + strings.Join(noAccess, ", "))
}

// keptHint lists the secrets a resolve by seq id left alone, each with the
// other entries that still flag it.
func keptHint(r *repo.Repo, vstate *core.VerifiedState, kept []string, seqIDs []uint64) string {
	msg := fmt.Sprintf("Kept %d %s that are marked by other audit log entries (use several --seq-id flags to match them too):", len(kept), pluralize("secret", len(kept)))

	var b strings.Builder
	b.WriteString(msg + "\n")
	for _, p := range kept {
		sec, _ := vstate.SecretExists(p)
		fmt.Fprintf(
			&b,
			"  %s %s\n",
			reasonRefs(sec.RotationReasons, seqIDs),
			DisplayPath(r.SesamDir(), p),
		)
	}
	return b.String()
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

	if n == 0 {
		return ""
	}

	out := termenv.NewOutput(os.Stdout)
	msg := fmt.Sprintf("↻ %d %s to rotate, see »sesam ls --all --needs-rotate«.", n, pluralize("secret", n))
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

	return out.String(state + " " + reasonRefs(sec.RotationReasons, nil)).Foreground(out.Color(color)).String()
}

// reasonRefs renders the seq ids of reasons as #12,#14, each once, leaving out
// those in skip. One entry flags a secret once for every user it cut off.
func reasonRefs(reasons []core.RotationReason, skip []uint64) string {
	var ids []uint64
	for _, reason := range reasons {
		if !slices.Contains(skip, reason.SeqID) {
			ids = append(ids, reason.SeqID)
		}
	}
	slices.Sort(ids)

	refs := make([]string, 0, len(ids))
	for _, id := range slices.Compact(ids) {
		refs = append(refs, "#"+strconv.FormatUint(id, 10))
	}
	return strings.Join(refs, ",")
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
