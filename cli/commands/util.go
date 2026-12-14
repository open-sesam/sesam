package commands

import (
	"context"
	jsonv2 "encoding/json/v2"
	"fmt"
	"log/slog"
	"os"
	"strings"

	json "github.com/neilotoole/jsoncolor"

	"github.com/mattn/go-colorable"
	"github.com/urfave/cli/v3"
	"opensesam.org/sesam/repo"
	sesamConf "opensesam.org/sesam/repo/config"
)

// RepoAction is the signature every handler that needs a live sesam Repo
// uses. The Repo is loaded (lock + managers) by WithRepo before the handler
// runs and is closed afterwards.
type RepoAction func(ctx context.Context, cmd *cli.Command, r *repo.Repo) error

// WithRepo adapts a RepoAction to cli/v3's ActionFunc. It loads the repo
// from the shared --sesam-dir / --identity / --lock-timeout flags, defers
// Close, and surfaces Close errors:
//   - if the handler succeeded, a Close error becomes the action's error
//   - if the handler already failed, a Close error is logged at warn
func WithRepo(action RepoAction) cli.ActionFunc {
	return withRepo(action, false, repo.VerifyModeDefault)
}

// WithRepoAllowNoGit is WithRepo for commands that also work without git, once
// the user allowed that with --allow-no-git.
func WithRepoAllowNoGit(action RepoAction) cli.ActionFunc {
	return withRepo(action, true, repo.VerifyModeDefault)
}

// WithAuditLog is WithRepoAllowNoGit for commands that only read the audit
// log. They skip the disk check unless --verify-mode asks for it.
func WithAuditLog(action RepoAction) cli.ActionFunc {
	return withRepo(action, true, repo.VerifyModeNoDisk)
}

func withRepo(action RepoAction, gitOptional bool, defaultVerifyMode repo.VerifyMode) cli.ActionFunc {
	return func(ctx context.Context, cmd *cli.Command) (err error) {
		verifyMode := defaultVerifyMode
		if cmd.IsSet("verify-mode") {
			verifyMode, err = repo.ToVerifyMode(cmd.String("verify-mode"))
		}
		if err != nil {
			return err
		}

		allowNoGit := gitOptional && cmd.Bool("allow-no-git")
		sesamDir, err := repo.ResolveSesamDir(ctx, cmd.String("sesam-dir"), allowNoGit)
		if err != nil {
			return err
		}

		r, err := repo.Load(
			ctx,
			sesamDir,
			cmd.StringSlice("identity"),
			repo.RepoOpts{
				Interactive:     true,
				AskpassProgram:  cmd.String("askpass"),
				AskpassRequired: askpassRequired(),
				LockTimeout:     cmd.Duration("lock-timeout"),
				RevealOverride:  sesamConf.RevealMode(cmd.String("reveal-override")),
				VerifyMode:      verifyMode,
				InMerge:         mergeState(ctx, sesamDir).InProgress(),
				AllowNoGit:      allowNoGit,
			},
		)
		if err != nil {
			return err
		}

		defer func() {
			closeErr := r.Close()
			if closeErr == nil {
				return
			}
			if err == nil {
				err = fmt.Errorf("close repo: %w", closeErr)
				return
			}
			slog.Warn("close repo failed", slog.Any("error", closeErr))
		}()

		nudgeMissingGitIntegration(ctx, r)

		return action(ctx, cmd, r)
	}
}

// nudgeMissingGitIntegration prints a gentle hint when a repo is loaded whose
// git integration was never wired up (the typical "cloned and forgot `sesam
// init`" case). Best-effort: any check failure is logged, never fatal, so it can
// never block a command.
func nudgeMissingGitIntegration(ctx context.Context, r *repo.Repo) {
	if r.GitIntegrationNudgeSuppressed() {
		return
	}

	installed, err := r.GitIntegrationInstalled(ctx)
	if err != nil {
		slog.Debug("could not determine git integration status", slog.Any("err", err))
		return
	}
	if installed {
		return
	}

	slog.Info("git-integration is not installed - run »sesam init« to make sure it is available.")
	slog.Info("if you prefer to run without then run »touch .sesam/no-git-integration-warning« to disable this warning.")
	slog.Info("more info on this when you run »sesam doctor«.")
}

func askpassRequired() string {
	for _, name := range []string{"SESAM_ASKPASS_REQUIRED", "GIT_ASKPASS_REQUIRED", "SSH_ASKPASS_REQUIRED"} {
		switch s := strings.ToLower(strings.TrimSpace(os.Getenv(name))); s {
		case "never", "force", "prefer":
			return s
		}
	}
	return "prefer"
}

// resolveGroups reads the mutually exclusive --group/--group-add pair. It
// returns the requested groups and whether they extend (additive) rather than
// replace the current set. When required is true, exactly one of the flags must
// be given.
func resolveGroups(cmd *cli.Command, required bool) (groups []string, additive bool, err error) {
	setGroup := cmd.IsSet("group")
	setAdd := cmd.IsSet("group-add")

	switch {
	case setGroup && setAdd:
		return nil, false, fmt.Errorf("--group and --group-add are mutually exclusive")
	case setAdd:
		return cmd.StringSlice("group-add"), true, nil
	case setGroup:
		return cmd.StringSlice("group"), false, nil
	case required:
		return nil, false, fmt.Errorf("need --group or --group-add")
	default:
		return nil, false, nil
	}
}

func printJSON(value any) error {
	// v2 writes an empty list as [] rather than null, so consumers need no
	// null check. Unlike v1 it does not sort map keys by itself.
	raw, err := jsonv2.Marshal(value, jsonv2.Deterministic(true))
	if err != nil {
		return err
	}

	out := colorable.NewColorable(os.Stdout) // needed for Windows
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")

	// IsColorTerminal checks NO_COLOR env variable
	if json.IsColorTerminal(os.Stdout) {
		colors := json.DefaultColors()
		enc.SetColors(colors)
	}

	return enc.Encode(json.RawMessage(raw))
}

func printInfo(format string, args ...any) {
	// format is always a constant developer-supplied string; args are
	// rendered into the message, not used to forge log records.
	//nolint:gosec // G706: not attacker-controlled log injection
	slog.Info(fmt.Sprintf(format, args...))
}

// waysOut is the one sentence every "pick a side" message ends with.
const waysOut = "»sesam reveal <path>« takes the incoming version, »sesam seal <path>« keeps yours (»--force-diverged« for all)"

// printNote is sesam's "left these alone" notice on stderr: a headline, the
// paths, and how to get on. git shows nothing of it, the plaintext is gitignored.
func printNote(headline string, lines []string, hint string) {
	var b strings.Builder
	b.WriteString("sesam: " + headline + "\n")
	for _, l := range lines {
		b.WriteString("sesam:   " + l + "\n")
	}

	b.WriteString("sesam: " + hint + "\n")
	fmt.Fprint(os.Stderr, b.String())
}

func pluralize(s string, n int) string {
	if n == 1 {
		return s
	}

	return s + "s"
}
