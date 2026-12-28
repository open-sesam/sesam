package commands

import (
	"context"
	"fmt"
	"math"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/jedib0t/go-pretty/v6/table"
	"github.com/jedib0t/go-pretty/v6/text"
	"github.com/muesli/termenv"
	"github.com/urfave/cli/v3"
	"golang.org/x/term"
	"opensesam.org/sesam/core"
	"opensesam.org/sesam/repo"
)

func HandleLogJSON(ctx context.Context, cmd *cli.Command, r *repo.Repo) error {
	entries := []*core.AuditEntrySigned{}
	if err := r.Log(func(e *core.AuditEntrySigned) error {
		entries = append(entries, e)
		return nil
	}); err != nil {
		return err
	}
	return printJSON(entries)
}

// logLine is the rendered glyph + colored description for one audit entry.
type logLine struct {
	glyph string
	color termenv.Color
	desc  string
}

// shortIDLen is how much of an id a shortened rendering keeps.
const shortIDLen = 12

// shortID truncates long ids (audit root hashes, init UUIDs) to a git-style
// prefix, unless full output was requested. Anything already at most that long
// is returned as is - key specs like "github:bob" are shorter than the cut.
func shortID(s string, full bool) string {
	if full || len(s) <= shortIDLen {
		return s
	}
	return s[:shortIDLen]
}

func formatLogTime(t time.Time, full bool) string {
	if full {
		return t.Format(time.RFC3339)
	}
	return t.Format("2006 Jan 02 15:04")
}

// accessGroupsOrAdmin renders a secret's access-group list, defaulting to the
// implicit "admin" when no groups are set
func accessGroupsOrAdmin(groups []string) string {
	if len(groups) == 0 {
		return "admin"
	}
	return strings.Join(groups, ", ")
}

// sealDesc renders a seal entry. Entries older than the split counts only
// carry the total.
func sealDesc(d *core.DetailSeal) string {
	if d.Sealed+d.Kept+d.NoAccess == 0 {
		return fmt.Sprintf("sealed (%d %s)", d.FilesSealed, pluralize("secret", d.FilesSealed))
	}

	parts := []string{fmt.Sprintf("%d sealed", d.Sealed)}
	if n := len(d.ContentChanged); n > 0 {
		parts[0] += fmt.Sprintf(" (%d content changed)", n)
	}
	if d.Kept > 0 {
		parts = append(parts, fmt.Sprintf("%d kept as-is", d.Kept))
	}
	if d.NoAccess > 0 {
		parts = append(parts, fmt.Sprintf("%d no access", d.NoAccess))
	}
	return strings.Join(parts, ", ")
}

// userGroups renders a user's group list as-is. Unlike a secret's access
// groups, a user's Groups is never legitimately empty
func userGroups(groups []string) string {
	return strings.Join(groups, ", ")
}

// shortMaterialLen is longer than shortIDLen: an SSH key's wire format repeats
// its algorithm name inside the base64 blob itself, so two different
// ed25519 keys share a prefix well past 12 characters
const shortMaterialLen = 32

func shortPubKeys(pubs []core.UserPubKey, full bool) string {
	ids := make([]string, 0, len(pubs))
	for _, pub := range pubs {
		ids = append(ids, shortKeyMaterial(pub.Key, full))
	}

	return strings.Join(ids, ", ")
}

// shortKeyMaterial shortens a key the way shortID shortens a hash, but keeps
// an SSH key's algorithm prefix intact and cuts only the material after it,
// at shortMaterialLen rather than shortIDLen (see shortMaterialLen).
func shortKeyMaterial(key string, full bool) string {
	if full {
		return key
	}

	algo, material, found := strings.Cut(key, " ")
	if !found {
		return shortID(key, false)
	}

	if len(material) <= shortMaterialLen {
		return key
	}

	return algo + " " + material[:shortMaterialLen]
}

// describeLogEntry maps an audit entry to a glyph (the action), a color (the
// object) and a colored one-line description. Glyph encodes the action
// (+ add, - remove, ~ change, → rename, ★ init, ✓ seal); color encodes the
// object (cyan = user, magenta = secret, green = repo/seal).
func describeLogEntry(out *termenv.Output, e *core.AuditEntrySigned, full bool) logLine {
	userColor := termenv.ANSICyan
	secretColor := termenv.ANSIMagenta
	repoColor := termenv.ANSIGreen
	groupColor := termenv.ANSIYellow
	dim := out.Color(colorGrey)

	c := func(v any, col termenv.Color) string {
		return out.String(fmt.Sprintf("%v", v)).Foreground(col).String()
	}
	sid := func(s string) string { return c(shortID(s, full), dim) }

	unknown := logLine{glyph: "?", color: dim, desc: "unknown"}

	switch e.Operation {
	case core.OpInit:
		d, ok := e.RawDetail().(*core.DetailInit)
		if !ok {
			return unknown
		}
		return logLine{"★", repoColor, "initialized repo " + sid(d.InitUUID)}

	case core.OpUserTell:
		d, ok := e.RawDetail().(*core.DetailUserTell)
		if !ok {
			return unknown
		}
		return logLine{
			"+", userColor,
			"told " + c(d.User, userColor) + " into " + c(userGroups(d.Groups), groupColor),
		}

	case core.OpUserKill:
		d, ok := e.RawDetail().(*core.DetailUserKill)
		if !ok {
			return unknown
		}
		return logLine{"-", userColor, "removed user " + c(d.User, userColor)}

	case core.OpUserRename:
		d, ok := e.RawDetail().(*core.DetailUserRename)
		if !ok {
			return unknown
		}
		return logLine{
			"→", userColor,
			"renamed user " + c(d.OldName, userColor) + " → " + c(d.NewName, userColor),
		}

	case core.OpUserChangeGroups:
		d, ok := e.RawDetail().(*core.DetailUserChangeGroups)
		if !ok {
			return unknown
		}
		return logLine{
			"~", userColor,
			"set groups of " + c(d.User, userColor) + " to " + c(userGroups(d.NewGroups), groupColor),
		}

	case core.OpUserAddRecipients:
		d, ok := e.RawDetail().(*core.DetailUserAddRecipients)
		if !ok {
			return unknown
		}
		return logLine{
			"⊕", userColor,
			"add " + pluralize("recipient", len(d.PubKeys)) + " of " + c(d.User, userColor) + " (" + c(shortPubKeys(d.PubKeys, full), groupColor) + ")",
		}

	case core.OpUserRmRecipients:
		d, ok := e.RawDetail().(*core.DetailUserRmRecipients)
		if !ok {
			return unknown
		}
		return logLine{
			"⊖", userColor,
			"removed " + pluralize("recipient", len(d.PubKeys)) + " of " + c(d.User, userColor) + " (" + c(shortPubKeys(d.PubKeys, full), groupColor) + ")",
		}

	case core.OpUserRegenerateSignKey:
		d, ok := e.RawDetail().(*core.DetailUserRegenerateSignKey)
		if !ok {
			return unknown
		}
		return logLine{
			"~", userColor,
			"regenerated signing key of " + c(d.User, userColor),
		}

	case core.OpSecretAdd:
		d, ok := e.RawDetail().(*core.DetailSecretAdd)
		if !ok {
			return unknown
		}
		desc := "added " + c(d.RevealedPath, secretColor) + " (" + c(accessGroupsOrAdmin(d.AccessGroups), groupColor) + ")"
		if d.FileMode.Perm() != core.DefaultSecretFileMode.Perm() {
			desc += " with mode " + d.FileMode.String()
		}
		return logLine{"+", secretColor, desc}

	case core.OpSecretRemove:
		d, ok := e.RawDetail().(*core.DetailSecretRemove)
		if !ok {
			return unknown
		}
		return logLine{"-", secretColor, "removed " + c(d.RevealedPath, secretColor)}

	case core.OpSecretMove:
		d, ok := e.RawDetail().(*core.DetailSecretMove)
		if !ok {
			return unknown
		}
		return logLine{
			"→", secretColor,
			"renamed " + c(d.OldRevealedPath, secretColor) + " → " + c(d.NewRevealedPath, secretColor),
		}

	case core.OpSecretChangeAccess:
		d, ok := e.RawDetail().(*core.DetailSecretChangeAccess)
		if !ok {
			return unknown
		}
		return logLine{
			"~", secretColor,
			"changed access of " + c(d.RevealedPath, secretColor) + " to " + c(accessGroupsOrAdmin(d.AccessGroups), groupColor),
		}

	case core.OpSecretChangeFileMode:
		d, ok := e.RawDetail().(*core.DetailSecretChangeFileMode)
		if !ok {
			return unknown
		}
		return logLine{
			"~", secretColor,
			"changed mode of " + c(d.RevealedPath, secretColor) + " to " + d.FileMode.String(),
		}

	case core.OpMarkNeedsRotate:
		d, ok := e.RawDetail().(*core.DetailMarkNeedsRotate)
		if !ok {
			return unknown
		}
		return logLine{"!", secretColor, "marked " + c(d.RevealedPath, secretColor) + " as needing rotation" + logNote(d.Note)}

	case core.OpResolveRotationMarker:
		d, ok := e.RawDetail().(*core.DetailResolveRotationMarker)
		if !ok {
			return unknown
		}
		return logLine{"✓", secretColor, "marked " + c(d.RevealedPath, secretColor) + " as not needing rotation" + logNote(d.Note)}

	case core.OpSeal:
		d, ok := e.RawDetail().(*core.DetailSeal)
		if !ok {
			return unknown
		}
		desc := sealDesc(d)
		if full {
			desc += " " + sid(d.RootHash)
		}
		return logLine{"✓", repoColor, desc}

	case core.OpMerge:
		d, ok := e.RawDetail().(*core.DetailMerge)
		if !ok {
			return unknown
		}
		return logLine{"⋈", repoColor, fmt.Sprintf(
			"merged audit log (%d applied, %d dropped)", d.Applied, d.Dropped,
		)}

	default:
		return unknown
	}
}

func HandleLog(ctx context.Context, cmd *cli.Command, r *repo.Repo) error {
	if cmd.Bool("json") {
		return HandleLogJSON(ctx, cmd, r)
	}

	var entries []*core.AuditEntrySigned
	if err := r.Log(func(e *core.AuditEntrySigned) error {
		entries = append(entries, e)
		return nil
	}); err != nil {
		return err
	}

	full := cmd.Bool("full")
	out := termenv.NewOutput(os.Stdout)

	// Grouped output is for reading; piped output keeps one self-contained
	// line per entry so grep and friends still see author and seq id.
	rendered := renderFlatLog(out, entries, full)
	if term.IsTerminal(int(os.Stdout.Fd())) {
		rendered = renderGroupedLog(out, entries, full, time.Now())
	}

	return page(ctx, os.Stdout, rendered, usePager(cmd))
}

// renderFlatLog renders one aligned line per entry, newest first.
func renderFlatLog(out *termenv.Output, entries []*core.AuditEntrySigned, full bool) string {
	dim := out.Color(colorGrey)
	timeColor := out.Color(colorGreen)
	userColor := termenv.ANSICyan

	t := table.NewWriter()
	t.SuppressTrailingSpaces()

	// A borderless table aligns the columns while staying ANSI-width aware, so
	// the colored cells line up where hand-padding would not.
	style := table.StyleDefault
	style.Options.DrawBorder = false
	style.Options.SeparateColumns = false
	style.Options.SeparateRows = false
	style.Options.SeparateHeader = false
	style.Box.PaddingLeft = ""
	style.Box.PaddingRight = "  "
	t.SetStyle(style)
	t.SetColumnConfigs([]table.ColumnConfig{
		{Number: 1, Align: text.AlignRight}, // sequence id
	})

	for _, e := range entries {
		line := describeLogEntry(out, e, full)
		t.AppendRow(table.Row{
			out.String("#" + strconv.FormatUint(e.SeqID, 10)).Foreground(dim).String(),
			out.String(line.glyph).Foreground(line.color).String(),
			out.String(formatLogTime(e.Time.Local(), full)).Foreground(timeColor).String(),
			out.String(logAuthor(e)).Foreground(userColor).String(),
			line.desc,
		})

		// A merge entry carries the noteworthy decisions it made; list them
		// indented beneath so a merge commit explains itself in the log.
		for _, decision := range mergeDecisions(e) {
			t.AppendRow(table.Row{
				"", "", "", "",
				out.String("  " + decision).Foreground(dim).String(),
			})
		}
	}

	return t.Render() + "\n"
}

// renderGroupedLog renders entries newest first under git-log-like headers,
// one per run of the same day and author. Unless full, a seal that directly
// followed its author's change is folded into that line as a trailing check.
// Entries a merge brought in keep their original, older time: they stay under
// the day they arrived and show their own date on the line.
func renderGroupedLog(out *termenv.Output, entries []*core.AuditEntrySigned, full bool, now time.Time) string {
	dim := out.Color(colorGrey)
	timeColor := out.Color(colorGreen)
	sealColor := termenv.ANSIGreen

	// Newest first, so the first entry has the widest seq id.
	seqWidth := 0
	if len(entries) > 0 {
		seqWidth = len(strconv.FormatUint(entries[0].SeqID, 10)) + 1
	}

	merged := mergedInEntries(entries, now.Location())

	var b strings.Builder
	prevHeader := ""
	var prevDay time.Time
	sealed := false
	for i, e := range entries {
		if !full && i+1 < len(entries) && sealFoldsInto(e, entries[i+1]) {
			sealed = true
			continue
		}

		day := e.Time
		if merged[i] && !prevDay.IsZero() {
			day = prevDay
		}
		prevDay = day

		header := logDayLabel(day, now) + " · " + logAuthor(e)
		if header != prevHeader {
			if prevHeader != "" {
				b.WriteString("\n")
			}
			b.WriteString(out.String(header).Bold().String() + "\n")
			prevHeader = header
		}

		line := describeLogEntry(out, e, full)
		b.WriteString("    ")
		if full {
			seq := fmt.Sprintf("%*s", seqWidth, "#"+strconv.FormatUint(e.SeqID, 10))
			b.WriteString(out.String(seq).Foreground(dim).String() + "  ")
		}
		b.WriteString(out.String(line.glyph).Foreground(line.color).String() + "  ")
		b.WriteString(out.String(formatLogClock(e.Time, now, full, merged[i])).Foreground(timeColor).String() + "  ")
		b.WriteString(line.desc)
		if sealed {
			b.WriteString(" " + out.String("✓").Foreground(sealColor).String())
			sealed = false
		}
		b.WriteString("\n")

		for _, decision := range mergeDecisions(e) {
			b.WriteString("        " + out.String(decision).Foreground(dim).String() + "\n")
		}
	}

	return b.String()
}

// mergeDecisions lists the noteworthy decisions of a merge entry, if e is one.
func mergeDecisions(e *core.AuditEntrySigned) []string {
	if e.Operation != core.OpMerge {
		return nil
	}
	d, ok := e.RawDetail().(*core.DetailMerge)
	if !ok {
		return nil
	}
	return mergeDecisionLines(d.Resolutions)
}

// sealFoldWindow is how soon after a change its author's seal must follow to
// count as part of it; commands that seal on their own do so within a second.
const sealFoldWindow = time.Minute

// sealFoldsInto reports whether seal is the seal that finished older, the
// entry right before it: same author, shortly after.
func sealFoldsInto(seal, older *core.AuditEntrySigned) bool {
	return seal.Operation == core.OpSeal &&
		older.Operation != core.OpSeal &&
		seal.ChangedBy == older.ChangedBy &&
		seal.Time.Sub(older.Time) <= sealFoldWindow
}

// logNote renders an optional note of an entry.
func logNote(note string) string {
	if note == "" {
		return ""
	}

	return fmt.Sprintf(": %q", note)
}

// logAuthor names who made the change. Merged-in entries are re-signed by the
// merger, so the original author comes first.
func logAuthor(e *core.AuditEntrySigned) string {
	if e.ChangedByBeforeMerge != "" && e.ChangedByBeforeMerge != e.ChangedBy {
		return e.ChangedByBeforeMerge + " (merged by " + e.ChangedBy + ")"
	}
	return e.ChangedBy
}

// logDayLabel names t's day relative to now: Today, Yesterday, a weekday
// within the last week, then the date (with year if not the current one).
func logDayLabel(t, now time.Time) string {
	t = t.In(now.Location())
	day := func(t time.Time) time.Time {
		y, m, d := t.Date()
		return time.Date(y, m, d, 0, 0, 0, 0, t.Location())
	}

	// Rounded, as DST makes some days 23 or 25 hours long.
	switch days := int(math.Round(day(now).Sub(day(t)).Hours() / 24)); {
	case days == 0:
		return "Today"
	case days == 1:
		return "Yesterday"
	case days > 1 && days < 7:
		return t.Format("Monday")
	case t.Year() == now.Year():
		return t.Format("Mon Jan 2")
	default:
		return t.Format("Mon Jan 2 2006")
	}
}

// formatLogClock is the time of day for a grouped line, whose header names
// the day. withDate adds the date for lines that sit under another day.
func formatLogClock(t, now time.Time, full, withDate bool) string {
	t = t.In(now.Location())
	layout := "15:04"
	if full {
		layout = "15:04:05 Z07:00"
	}
	if withDate {
		layout = "Jan 2 " + layout
		if t.Year() != now.Year() {
			layout = "2006 " + layout
		}
	}
	return t.Format(layout)
}

// mergedInEntries marks entries (newest first) that are from an earlier day
// than some entry logged before them: a merge appended them with their
// original time.
func mergedInEntries(entries []*core.AuditEntrySigned, loc *time.Location) []bool {
	merged := make([]bool, len(entries))
	latest := ""
	for i := len(entries) - 1; i >= 0; i-- {
		day := entries[i].Time.In(loc).Format(time.DateOnly)
		merged[i] = day < latest
		latest = max(latest, day)
	}
	return merged
}
