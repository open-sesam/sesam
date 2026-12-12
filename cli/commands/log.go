package commands

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/jedib0t/go-pretty/v6/table"
	"github.com/jedib0t/go-pretty/v6/text"
	"github.com/muesli/termenv"
	"github.com/urfave/cli/v3"
	"opensesam.org/sesam/core"
	"opensesam.org/sesam/repo"
)

func HandleLogJSON(ctx context.Context, cmd *cli.Command, r *repo.Repo) error {
	return r.Log(func(e *core.AuditEntrySigned) error {
		return printJSON(e)
	})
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
	userColor := termenv.ANSIBrightCyan
	secretColor := termenv.ANSIBrightMagenta
	repoColor := termenv.ANSIBrightGreen
	groupColor := termenv.ANSIBrightYellow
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

	case core.OpSeal:
		d, ok := e.RawDetail().(*core.DetailSeal)
		if !ok {
			return unknown
		}
		return logLine{"✓", repoColor, fmt.Sprintf(
			"sealed %d %s %s",
			d.FilesSealed, pluralize("secret", d.FilesSealed), sid(d.RootHash),
		)}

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

	full := cmd.Bool("full")
	out := termenv.NewOutput(os.Stdout)
	dim := out.Color(colorGrey)
	timeColor := out.Color("#008000")
	userColor := termenv.ANSIBrightCyan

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

	if err := r.Log(func(e *core.AuditEntrySigned) error {
		line := describeLogEntry(out, e, full)
		t.AppendRow(table.Row{
			out.String("#" + strconv.FormatUint(e.SeqID, 10)).Foreground(dim).String(),
			out.String(line.glyph).Foreground(line.color).String(),
			out.String(formatLogTime(e.Time, full)).Foreground(timeColor).String(),
			out.String(e.ChangedBy).Foreground(userColor).String(),
			line.desc,
		})

		// A merge entry carries the noteworthy decisions it made; list them
		// indented beneath so a merge commit explains itself in the log.
		if e.Operation == core.OpMerge {
			if d, ok := e.RawDetail().(*core.DetailMerge); ok {
				for _, decision := range mergeDecisionLines(d.Resolutions) {
					t.AppendRow(table.Row{
						"", "", "", "",
						out.String("  " + decision).Foreground(dim).String(),
					})
				}
			}
		}

		return nil
	}); err != nil {
		return err
	}

	return page(ctx, os.Stdout, t.Render()+"\n", usePager(cmd))
}
