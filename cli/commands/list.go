package commands

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/muesli/termenv"
	"github.com/urfave/cli/v3"
	"opensesam.org/sesam/core"
	"opensesam.org/sesam/repo"
)

// HandleListSecrets prints tracked secret metadata.
func HandleListSecrets(ctx context.Context, cmd *cli.Command, r *repo.Repo) error {
	args := cmd.StringArgs("dir")
	all := cmd.Bool("all")
	if all && len(args) > 0 {
		return errors.New("--all lists every secret, it takes no paths")
	}

	// Like `git ls-files`: without paths, list what is below the cwd.
	if !all && len(args) == 0 {
		args = []string{"."}
	}

	dirs, err := toRepoPaths(r.SesamDir(), args)
	if err != nil {
		return err
	}

	secrets, err := r.ListSecrets(dirs)
	if err != nil {
		return err
	}

	if cmd.Bool("needs-rotate") {
		secrets = slices.DeleteFunc(secrets, func(s repo.SecretInfo) bool { return len(s.RotationReasons) == 0 })
	}

	sort.Slice(secrets, func(i, j int) bool {
		return secrets[i].RevealedPath < secrets[j].RevealedPath
	})
	for i := range secrets {
		secrets[i].AccessGroups = sortedGroups(secrets[i].AccessGroups)
	}

	if cmd.Bool("json") {
		return printJSON(secrets)
	}

	if len(secrets) == 0 {
		return nil
	}

	seqIDs := map[uint64]bool{}
	for _, secret := range secrets {
		seqIDs[secret.ChangedAtSeqID] = true
		for _, reason := range secret.RotationReasons {
			seqIDs[reason.SeqID] = true
		}
	}

	entries, err := logEntries(r, seqIDs)
	if err != nil {
		return err
	}

	out := termenv.NewOutput(os.Stdout)
	now := time.Now()
	t := newTable("Secrets", "Path", "Access Groups", "File mode", "Reveal", "Changed", "Rotation", "Description")
	for _, secret := range secrets {
		t.AppendRow([]any{
			DisplayPath(r.SesamDir(), secret.RevealedPath),
			strings.Join(secret.AccessGroups, ","),
			secret.FileMode.String(),
			secret.RevealMode,
			dashify(changedCell(entries[secret.ChangedAtSeqID], now)),
			dashify(rotationCell(out, secret.VerifiedSecret)),
			dashify(secret.Config.Description),
		})
	}
	t.AppendFooter([]any{"", "", "", "", "", "", fmt.Sprintf("%d %s", len(secrets), pluralize("secret", len(secrets)))})

	reasons := renderRotationReasons(out, secrets, entries)
	return page(ctx, os.Stdout, t.Render()+"\n"+reasons, usePager(cmd))
}

// changedCell is when e, the last content change of a secret, happened. Days
// close by read relative, like the day headers of »sesam log«.
func changedCell(e *core.AuditEntrySigned, now time.Time) string {
	if e == nil {
		return ""
	}

	return logDayLabel(e.Time, now) + " " + formatLogClock(e.Time, now, false, false)
}

// HandleListUsers lists users, groups, and access bindings.
func HandleListUsers(ctx context.Context, cmd *cli.Command, r *repo.Repo) error {
	users, err := r.ListUsers()
	if err != nil {
		return err
	}

	sort.Slice(users, func(i, j int) bool {
		return users[i].Name < users[j].Name
	})
	for i := range users {
		users[i].Groups = sortedGroups(users[i].Groups)
	}

	if cmd.Bool("json") {
		return printJSON(users)
	}

	if len(users) == 0 {
		fmt.Println("no users")
		return nil
	}

	t := newTable("Users", "User", "Admin", "Groups", "Recipients", "Signing Keys", "Description")
	for _, user := range users {
		t.AppendRow([]any{
			user.Name,
			adminMark(user.IsAdmin()),
			strings.Join(user.Groups, ","),
			multiline(elideKeys(recipientKeys(user.Recps))),
			multiline(elideKeys([]string{user.SignPubKey})),
			dashify(user.Config.Description),
		})
	}
	t.AppendFooter([]any{"", "", "", "", "", fmt.Sprintf("%d users", len(users))})

	return page(ctx, os.Stdout, t.Render()+"\n", usePager(cmd))
}

func sortedGroups(groups []string) []string {
	out := append([]string(nil), groups...)
	sort.Strings(out)
	return out
}

// recipientKeys returns the public key strings for a user's recipients.
func recipientKeys(recps core.Recipients) []string {
	keys := make([]string, 0, len(recps))
	for _, recp := range recps {
		keys = append(keys, recp.String())
	}
	return keys
}

// keyDisplayLen is how many leading characters of a public key we show.
// Keys share a fixed prefix (age1… / a version tag), so this needs to be
// long enough to reach the bytes that actually differ between keys.
const keyDisplayLen = 50

// elideKeys truncates each key to a short, still-distinguishable prefix so
// the table stays narrow. Full keys are available via `list --json`.
func elideKeys(keys []string) []string {
	out := make([]string, 0, len(keys))
	for _, key := range keys {
		if len(key) > keyDisplayLen {
			key = key[:keyDisplayLen] + "…"
		}
		out = append(out, key)
	}
	return out
}

// multiline stacks values one per line so a single cell can hold several
// keys while keeping each row aligned. Empty input renders as a dash.
func multiline(values []string) string {
	if len(values) == 0 {
		return "-"
	}
	return strings.Join(values, "\n")
}

func adminMark(isAdmin bool) string {
	if isAdmin {
		return "✓"
	}
	return ""
}
