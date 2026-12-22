package commands

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"

	"github.com/muesli/termenv"
	"github.com/urfave/cli/v3"
	"opensesam.org/sesam/core"
	"opensesam.org/sesam/repo"
)

func verifyOpts(cmd *cli.Command) repo.VerifyOptions {
	opts := repo.VerifyOptions{}

	var anySpecified bool
	if cmd.Bool("history") {
		opts.History = true
		anySpecified = true
	}

	if cmd.Bool("key-sources") {
		opts.KeySources = true
		anySpecified = true
	}

	if cmd.Bool("key-reuse") {
		opts.KeyReuse = true
		anySpecified = true
	}

	if cmd.Bool("integrity") {
		opts.Integrity = true
		anySpecified = true
	}

	if cmd.Bool("post-quantum") {
		opts.PostQuantum = true
		anySpecified = true
	}

	if cmd.Bool("config") {
		opts.Config = true
		anySpecified = true
	}

	all := cmd.Bool("all")
	if all || !anySpecified {
		opts.Integrity = true
		opts.KeySources = true
		opts.KeyReuse = true
		opts.History = true
		opts.PostQuantum = true
		// Config is deliberately not part of a bare verify: sesam.yml's
		// plain-text merge and the audit log's own semantic merge can
		// legitimately disagree right after an ordinary merge (see
		// VerifyOptions.Config), which would make ordinary verify fail after
		// routine merge activity. Pass --config or --all to check for it,
		// e.g. before applying a branch you did not author yourself.
	}

	if all {
		opts.Config = true
	}

	opts.HistoryWorktree = opts.History

	// we disable sign key loading for hooks like pre-commit, otherwise
	// it would require a yubikey touch or other plugin calls, which is surprising to users.
	opts.SignKey = opts.Integrity
	return opts
}

// rewrittenHints explains a rewritten audit log: why it matters, how it
// usually happens and how to get out.
func rewrittenHints(ctx context.Context, r *repo.Repo, e *core.AuditLogRewrittenError) []hintLine {
	sesamDir := r.SesamDir()
	sesam := e.SesamPath
	if rev := revertedCommit(ctx, sesamDir, e); rev != "" {
		staged := e.Newer == core.SnapshotStaged
		state := revertCommitted
		if staged {
			state = revertStaged
		}

		lines := revertNote(sesam, rev, state, toRestore(ctx, rev, r.RevertedSecrets))
		if !staged && !isHead(ctx, sesamDir, e.Newer) {
			lines = append(lines, prose(
				"The revert "+short(e.Newer)+" is not the latest commit: run »git rebase -i "+short(e.Newer)+"^«, mark it »edit«",
				"and run the steps above when the rebase stops there, then »git rebase --continue«.",
			)...)
		}

		return lines
	}

	lines := prose(
		"Note that sesam's audit log may only grow. Every commit has to keep all entries of its parent's log.",
		"Dropped or rewritten entries could otherwise undo what was recorded, e.g. bring back a removed user.",
		"Often this happens due to git commands bringing back an older log, e.g. by one of those cases:",
		"  - git checkout <rev> -- "+sesam+"   (or git restore --source=<rev>)",
		"  - git revert of a commit that changed "+sesam,
		"  - a merge conflict in "+sesam+"/audit/log.jsonl resolved by taking one side (git checkout --theirs)",
	)

	if e.Newer == core.SnapshotStaged || e.Newer == core.SnapshotWorktree {
		// problematic log is not committed yet
		lines = append(lines, prose("To fix it, take "+sesam+" from HEAD and redo your change with sesam:")...)
		lines = append(lines, cmds(cdVaultCmd(sesam), "git checkout HEAD -- "+shellQuote(":/"+sesam), "sesam seal")...)

		if e.Newer == core.SnapshotStaged {
			lines = append(lines, prose("If you are amending a commit on purpose to drop its entries, »git commit --no-verify« skips this check.")...)
		}

		return lines
	}

	return append(lines, prose(
		"To fix it, rewrite history so commit "+e.Newer+" no longer drops entries: redo it on top of its parent's log,",
		"or squash it with the commits around it if the result only grows the log (e.g. »git rebase -i "+e.Newer+"^«).",
		"Note that the change was already committed, so you will have to force-push if it was published already.",
	)...)
}

func printReport(ctx context.Context, r *repo.Repo, opts repo.VerifyOptions, report *repo.VerifyReport) {
	out := termenv.NewOutput(os.Stdout)

	orange := func(s string) string {
		return out.String(s).Foreground(out.Color(colorYellow)).String()
	}

	red := func(s string) string {
		return out.String(s).Foreground(out.Color(colorRed)).String()
	}

	// Passed checks get a check mark instead of the info prefix; -q still hides them.
	stderr := termenv.NewOutput(os.Stderr)
	ok := func(check string) {
		if !slog.Default().Enabled(context.Background(), slog.LevelInfo) {
			return
		}
		green := stderr.Color(colorGreen)
		fmt.Fprintf(os.Stderr, "%s %s: %s\n",
			stderr.String("✓").Foreground(green), check, stderr.String("ok").Foreground(green))
	}

	if opts.Integrity {
		if report.Integrity != nil {
			slog.Warn(fmt.Sprintf("Integrity: %s", red("error")))
			for _, integErr := range report.Integrity.Errors {
				slog.Warn(fmt.Sprintf("  %s: %s", integErr.RevealedPath, integErr.Message))
			}
		} else {
			ok("Integrity")
		}
	}

	if opts.SignKey {
		if report.SignKeyError != nil {
			slog.Error(fmt.Sprintf("Sign key: %s - %s", red("error"), red(report.SignKeyError.Error())))
		} else {
			ok("Sign key")
		}
	}

	if opts.History {
		if report.HistoryError != nil {
			slog.Error(fmt.Sprintf(
				"History: %s - %s",
				red("truncated"),
				red(report.HistoryError.Error()),
			))

			var rewritten *core.AuditLogRewrittenError
			if errors.As(report.HistoryError, &rewritten) {
				writeHints(os.Stderr, rewrittenHints(ctx, r, rewritten), func(l string) {
					slog.Warn("  " + l)
				})
			}
		} else {
			ok("History")
		}

		if report.HistoryStoppedAt != "" {
			slog.Warn(fmt.Sprintf(
				"History: only checked down to commit %s - your identity cannot read the logs before (pass more -i flags, if you have older keys)",
				report.HistoryStoppedAt,
			))
		}

		warnHistoryUnreadable(report)
	}

	printKeySourceEntries := func(name string, entries []core.KeySourceReportEntry) {
		if len(entries) == 0 {
			return
		}

		slog.Warn(fmt.Sprintf("  - %s", name))
		for _, entry := range entries {
			slog.Warn(fmt.Sprintf("    - %s: %s", entry.User, entry.PubKey))
		}
	}

	if opts.KeySources {
		if report.KeySources == nil || report.KeySources.IsZero() {
			ok("Key sources")
		} else {
			added := report.KeySources.Added
			deleted := report.KeySources.Deleted
			errored := report.KeySources.Errored

			slog.Info(fmt.Sprintf(
				"Key sources: %d added, %d deleted, %d errored",
				len(added),
				len(deleted),
				len(errored),
			))

			printKeySourceEntries("Added", added)
			printKeySourceEntries("Deleted", deleted)

			if len(errored) > 0 {
				slog.Error("  - Errored:")
				for _, forgeErr := range errored {
					slog.Error(
						fmt.Sprintf(
							"    - %s (%s): %s",
							forgeErr.User,
							forgeErr.Source,
							red(forgeErr.Error.Error()),
						),
					)
				}
			}
		}
	}

	if opts.KeyReuse {
		if len(report.SharedPublicKeys) == 0 {
			ok("Key reuse")
		} else {
			slog.Error(
				fmt.Sprintf(
					"Key reuse: %s",
					red(fmt.Sprintf("%d shared", len(report.SharedPublicKeys))),
				),
			)

			for _, spk := range report.SharedPublicKeys {
				slog.Error(fmt.Sprintf(
					"  - %s share %s",
					orange(strings.Join(spk.Users, ", ")),
					orange(spk.PubKey),
				))
			}
		}
	}

	if opts.PostQuantum {
		signKeys, recps := report.ClassicSignKeyUsers, report.ClassicRecipientUsers
		if len(signKeys) == 0 && len(recps) == 0 {
			ok("Post-quantum")
		} else {
			slog.Warn(fmt.Sprintf("Post-quantum: %s", orange("non-pq keys left")))
			if len(signKeys) > 0 {
				slog.Warn(fmt.Sprintf("  - signing keys: %s (sesam user regen-sign-key --non-pq)", orange(strings.Join(signKeys, ", "))))
			}
			if len(recps) > 0 {
				slog.Warn(fmt.Sprintf("  - recipients: %s (declare age1pq1 keys in sesam.yml, then sesam config apply)", orange(strings.Join(recps, ", "))))
			}
		}
	}

	if opts.Config {
		if len(report.CommittedConfigChanges) == 0 {
			ok("Config")
		} else {
			slog.Error(fmt.Sprintf(
				"Config: %s",
				red("sesam.yml declares changes that already arrived committed"),
			))
			for _, change := range report.CommittedConfigChanges {
				slog.Error(fmt.Sprintf("  %s", orange(change.String())))
			}
			slog.Error("check where they came from (git log -p -- sesam.yml) before running apply")
		}
	}
}

// HandleVerify verifies repository audit and crypt state.
func HandleVerify(ctx context.Context, cmd *cli.Command, r *repo.Repo) error {
	opts := verifyOpts(cmd)
	if !r.HasGit() {
		if cmd.Bool("history") {
			return fmt.Errorf("--history: %w", repo.ErrNoGit)
		} else if opts.History {
			opts.History, opts.HistoryWorktree = false, false
			slog.Info("History: skipped (no git)")
		}

		// --all includes Config, which compares against HEAD.
		if opts.Config && !cmd.Bool("config") {
			opts.Config = false
			slog.Info("Config: skipped (no git)")
		}
	}
	report, err := r.Verify(ctx, opts)
	if err != nil {
		return err
	}

	if cmd.Bool("json") {
		if err := printJSON(report); err != nil {
			return err
		}
	} else {
		printReport(ctx, r, opts, report)
	}

	if !report.OK() {
		return fmt.Errorf("there were issues")
	}

	return nil
}

// warnHistoryUnreadable names audit logs the history check had to skip between
// readable ones: legit after losing access for a while, odd otherwise.
func warnHistoryUnreadable(report *repo.VerifyReport) {
	n := len(report.HistoryUnreadable)
	if n == 0 {
		return
	}

	slog.Warn(fmt.Sprintf(
		"History: cannot decrypt the audit log of %d %s between readable ones (first: %s) - checked across them",
		n, pluralize("commit", n), report.HistoryUnreadable[0],
	))
}
