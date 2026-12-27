package cli

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"os/signal"
	"slices"
	"strings"
	"syscall"

	"github.com/urfave/cli/v3"
	"opensesam.org/sesam/cli/commands"
	"opensesam.org/sesam/repo"
)

// Command categories group subcommands in `sesam --help`. urfave/cli sorts
// categories lexicographically by name with no ordering hook, so each label
// carries a numeric sort-prefix (gaps of ten leave room to insert later).
// installHelpOrdering strips the prefix before display - see help.go.
const catSep = "\x1f" // ASCII unit separator; never appears in a real label

const (
	catRepository = "10" + catSep + "REPOSITORY"
	catSecrets    = "20" + catSep + "SECRETS"
	catAccess     = "30" + catSep + "ACCESS"
	catConfig     = "40" + catSep + "CONFIG"
	catMeta       = "50" + catSep + "META"
)

// Main builds and runs the sesam CLI command tree.
//
// Commands wrapped in commands.WithRepo load a sesam Repo (acquire lock,
// build managers, defer Close) and hand it to the handler; the wrapping
// makes it obvious which commands need an initialized sesam repository.
func Main(ctx context.Context, args []string) error {
	installHelpOrdering()

	cli.VersionFlag = &cli.BoolFlag{
		Name:  "version",
		Usage: "Print the version and exit",
	}

	// Print just the banner, not the default "<name> version <v>" line.
	cli.VersionPrinter = func(cmd *cli.Command) {
		_, _ = fmt.Fprintln(cmd.Root().Writer, cmd.Version)
	}

	app := &cli.Command{
		Name:  "sesam",
		Usage: "Manage encrypted secrets in git repositories",
		Description: `
See https://opensesam.org or "sesam help" for the documentation.

If no sub-command is given, but the first argument is a path,
we assume 'sesam show path/to/secret' as convenience.`,
		Version: resolveBuildInfo().String(),
		Flags:   slices.Concat(flagsGeneral, flagsShowRoot),
		// pass-style shorthand: an argument that is not a subcommand falls
		// through to `show`, so `sesam -c path/to/secret` works. With no
		// arguments at all this lands in show with no object, which prints
		// the help - see HandleShow.
		DefaultCommand:         "show",
		EnableShellCompletion:  true,
		UseShortOptionHandling: true,
		Commands: []*cli.Command{
			// --- Repository: set up, tear down, and keep a repo healthy ---
			{
				Name:     "init",
				Category: catRepository,
				Flags:    flagsInit,
				Action:   commands.HandleInit,
				Usage:    "Initialize sesam in the current repository",
			},
			{
				Name:     "uninstall",
				Category: catRepository,
				Flags:    flagsUninstall,
				Action:   commands.HandleUninstall,
				Usage:    "Removes git integration and optionally all of the sesam repo",
			},
			{
				Name:     "verify",
				Category: catRepository,
				Flags:    flagsVerify,
				Action:   commands.WithRepoAllowNoGit(commands.HandleVerify),
				Usage:    "Verify sesam signatures and encryption state",
			},
			{
				Name:     "clean",
				Category: catRepository,
				Action:   commands.HandleClean,
				Usage:    "Remove revealed plaintext and other untracked files from the sesam directory",
				Flags:    flagsClean,
			},
			{
				Name:     "doctor",
				Category: catRepository,
				Action:   commands.HandleDoctor,
				Usage:    "Check sesam installation for possible problems",
			},
			{
				Name:     "merge",
				Hidden:   true,
				Category: catRepository,
				Usage:    "Merge driver (should be called by git)",
				Commands: []*cli.Command{
					{
						Name:   "secret",
						Usage:  "Merge secrets",
						Action: commands.HandleMergeSecret,
						Arguments: []cli.Argument{
							&cli.StringArg{
								Name:      "origin",
								UsageText: "%O",
							},
							&cli.StringArg{
								Name:      "our-path",
								UsageText: "%A",
							},
							&cli.StringArg{
								Name:      "their-path",
								UsageText: "%B",
							},
							&cli.IntArg{
								Name:      "conflict-marker-size",
								UsageText: "%L",
							},
							&cli.StringArg{
								Name:      "path",
								UsageText: "%P",
							},
						},
					},
					{
						Name:   "log",
						Usage:  "Merge audit log",
						Action: commands.HandleMergeAuditLog,
						Arguments: []cli.Argument{
							&cli.StringArg{
								Name:      "origin",
								UsageText: "%O",
							},
							&cli.StringArg{
								Name:      "our-path",
								UsageText: "%A",
							},
							&cli.StringArg{
								Name:      "their-path",
								UsageText: "%B",
							},
							&cli.IntArg{
								Name:      "conflict-marker-size",
								UsageText: "%L",
							},
							&cli.StringArg{
								Name:      "path",
								UsageText: "%P",
							},
						},
					},
				},
			},
			{
				Name:     "hook",
				Category: catRepository,
				Usage:    "Util to manage git hooks",
				Commands: []*cli.Command{
					{
						Name:   "pre-commit",
						Usage:  "Execute the pre-commit hook - meant to be run by git!",
						Action: commands.HandleHookPreCommit,
					},
					{
						Name:      "post-checkout",
						Usage:     "Execute the post-checkout hook - meant to be run by git!",
						ArgsUsage: "<previous-head> <new-head> <branch-checkout>",
						Action:    commands.HandleHookPostCheckout,
					},
					{
						Name:   "pre-merge-commit",
						Usage:  "Execute the pre-merge-commit hook - meant to be run by git!",
						Action: commands.HandleHookPreMergeCommit,
					},
					{
						Name:      "post-merge",
						Usage:     "Execute the post-merge hook - meant to be run by git!",
						ArgsUsage: "<squash>",
						Action:    commands.HandleHookPostMerge,
					},
					{
						Name:   "install",
						Usage:  "Make sure the git hooks are installed",
						Action: commands.HandleHookInstall,
					},
					{
						Name:   "uninstall",
						Usage:  "Uninstall any hooks",
						Action: commands.HandleHookUninstall,
					},
				},
			},

			// --- Secrets: manage which files are secrets and their content ---
			{
				Name:          "add",
				Category:      catSecrets,
				Flags:         flagsAdd,
				ArgsUsage:     "<path> [<path>]...",
				Action:        commands.WithRepo(commands.HandleAdd),
				ShellComplete: completeFiles,
				Usage:         "Add a secret file or directory at `PATH`",
			},
			{
				Name:          "rm",
				Category:      catSecrets,
				ArgsUsage:     "<path> [<path>]...",
				Flags:         flagsRm,
				Action:        commands.WithRepo(commands.HandleRemove),
				ShellComplete: completeSecrets,
				Usage:         "Remove a secret file or directory, plaintext included",
			},
			{
				Name:          "mv",
				Category:      catSecrets,
				Flags:         flagsMove,
				ArgsUsage:     "<oldpath> <newpath>",
				Action:        commands.WithRepo(commands.HandleMove),
				ShellComplete: completeSecrets,
				Usage:         "Move a secret file or directory to a new name",
				Arguments: []cli.Argument{
					&cli.StringArg{
						Name:      "oldpath",
						UsageText: "<OLD_PATH>",
					},
					&cli.StringArg{
						Name:      "newpath",
						UsageText: "<NEW_PATH>",
					},
				},
			},
			{
				Name:          "edit",
				Category:      catSecrets,
				Flags:         flagsEdit,
				ArgsUsage:     "<path>",
				ShellComplete: completeSecrets,
				Action:        commands.WithRepo(commands.HandleEditSecret),
				Usage:         "Open secret in $VISUAL or $EDITOR and immediately seal it afterwards",
			},
			{
				Name:          "seal",
				Category:      catSecrets,
				Flags:         flagsSeal,
				ArgsUsage:     "[<path>...]",
				ShellComplete: completeSecrets,
				Action:        commands.WithRepo(commands.HandleSeal),
				Usage:         "Encrypt and sign changed secrets, and the given ones in any case",
			},
			{
				Name:          "open",
				Category:      catSecrets,
				Aliases:       []string{"reveal"},
				Flags:         flagsReveal,
				ArgsUsage:     "[<path>...]",
				Action:        commands.WithRepoAllowNoGit(commands.HandleOpen),
				ShellComplete: completeSecrets,
				Usage:         "Decrypt all secrets available to the current user, and the given ones over your edits",
			},
			{
				Name:      "run",
				Category:  catSecrets,
				Flags:     flagsRun,
				ArgsUsage: "-- <command> [args...]",
				Action: func(ctx context.Context, cmd *cli.Command) error {
					if !hasArgumentSeparator(args, cmd.Args().Slice()) {
						return fmt.Errorf("a command is required after --")
					}
					return commands.HandleRun(ctx, cmd)
				},
				ShellComplete:             completeFiles,
				DisableSliceFlagSeparator: true,
				Usage:                     "Run a command with secret files and dotenv variables",
			},
			{
				Name:          "status",
				Aliases:       []string{"s"},
				Category:      catSecrets,
				Action:        commands.WithRepo(commands.HandleStatus),
				Flags:         flagsStatus,
				ShellComplete: completeFlags,
				ArgsUsage:     "[-- <git diff option>...]",
				Usage:         "Show overview over repo state (revealed, sealed, unmanaged, ...)",
			},
			{
				Name:          "show",
				Category:      catSecrets,
				Flags:         flagsShow,
				Action:        commands.HandleShow,
				ShellComplete: completeSecrets,
				Usage:         "Show objects managed by sesam",
				Arguments: []cli.Argument{
					&cli.StringArg{
						Name:      "object",
						UsageText: "<object>",
					},
				},
			},
			{
				Name:     "unclip",
				Hidden:   true,
				Category: catSecrets,
				Flags:    flagsUnclip,
				Action:   commands.HandleUnclip,
				Usage:    "Clear the clipboard (spawned by »sesam show --clip«)",
			},
			{
				Name:     "ls",
				Category: catSecrets,
				Flags:    flagsListSecrets,
				Action:   commands.WithRepoAllowNoGit(commands.HandleListSecrets),
				Usage:    "List secrets below the current directory and their metadata",
				Arguments: []cli.Argument{
					&cli.StringArgs{
						Name:      "dir",
						UsageText: "[<DIR>...]",
						Max:       255, // apparently we have to set max to something here...
					},
				},
			},
			{
				Name:     "rotate",
				Category: catSecrets,
				Usage:    "Track which secrets need rotation",
				Commands: []*cli.Command{
					{
						Name:          "mark",
						Flags:         flagsRotate,
						ArgsUsage:     "<path> [<path>]...",
						Action:        commands.WithRepo(commands.HandleRotateMark),
						ShellComplete: completeSecrets,
						Usage:         "Mark secrets as needing rotation",
					},
					{
						Name:          "unmark",
						Flags:         flagsRotate,
						ArgsUsage:     "<path> [<path>]...",
						Action:        commands.WithRepo(commands.HandleRotateUnmark),
						ShellComplete: completeSecrets,
						Usage:         "Mark secrets as rotated, or as not needing rotation",
					},
					{
						Name:   "plan",
						Hidden: true,
						Action: commands.HandleStub,
						Usage:  "Show the rotation and exchange plan",
					},
					{
						Name:   "exec",
						Hidden: true,
						Action: commands.HandleStub,
						Usage:  "Execute the planned rotation",
					},
					{
						Name:   "todo",
						Hidden: true,
						Action: commands.HandleStub,
						Usage:  "Show rotation tasks and follow-up status",
					},
				},
			},

			// --- Access: who can read which secrets ---
			{
				Name:          "tell",
				Category:      catAccess,
				Flags:         flagsTell,
				Action:        commands.WithRepo(commands.HandleTell),
				ShellComplete: completeFlags,
				Usage:         "Add or update a user and re-encrypt files",
				Arguments: []cli.Argument{
					&cli.StringArg{
						Name:      "user",
						UsageText: "[<USER>]",
					},
				},
			},
			{
				Name:          "kick",
				Aliases:       []string{"kill"},
				Category:      catAccess,
				Flags:         flagsKill,
				Action:        commands.WithRepo(commands.HandleKill),
				ShellComplete: completeUsers,
				Usage:         "Remove a user from the sesam repo entirely",
				Arguments: []cli.Argument{
					&cli.StringArg{
						Name:      "user",
						UsageText: "<USER>",
					},
				},
			},
			{
				Name:     "user",
				Category: catAccess,
				Aliases:  []string{"u"},
				Usage:    "User management commands",
				Commands: []*cli.Command{
					{
						Name:    "list",
						Aliases: []string{"ls"},
						Flags:   flagsListUsers,
						Action:  commands.WithRepoAllowNoGit(commands.HandleListUsers),
						Usage:   "List users, groups, and access",
					},
					{
						Name:          "remove-recipient",
						Aliases:       []string{"rr"},
						Flags:         flagsUserRemoveRecipient,
						Action:        commands.WithRepo(commands.HandleUserRemoveRecipient),
						ShellComplete: completeUsers,
						Usage:         "Remove a recipient from an existing user (may not be the last one)",
						Arguments: []cli.Argument{
							&cli.StringArg{
								Name:      "user",
								UsageText: "<USER>",
							},
						},
					},
					{
						Name:          "regen-sign-key",
						Aliases:       []string{"rsk"},
						Flags:         flagsUserRegenerateSignKey,
						Action:        commands.WithRepo(commands.HandleUserRegenerateSignKey),
						ShellComplete: completeUsers,
						Usage:         "Regenerate the signing key of a specific user",
						Arguments: []cli.Argument{
							&cli.StringArg{
								Name:      "user",
								UsageText: "<USER>",
							},
						},
					},
					{
						Name:          "rename",
						Flags:         flagsRenameUser,
						Action:        commands.WithRepo(commands.HandleRenameUser),
						ShellComplete: completeRenameUser,
						Usage:         "Give a user a different name",
						Arguments: []cli.Argument{
							&cli.StringArg{
								Name:      "olduser",
								UsageText: "<OLD_NAME>",
							},
							&cli.StringArg{
								Name:      "newuser",
								UsageText: "<NEW_NAME>",
							},
						},
					},
				},
			},

			// --- Config: the declarative sesam.yml workflow ---
			{
				Name:     "config",
				Category: catConfig,
				Usage:    "Config management commands",
				Commands: []*cli.Command{
					{
						Name:   "apply",
						Flags:  flagsConfigApply,
						Usage:  "Apply config differences to audit log and metadata",
						Action: commands.WithRepo(commands.HandleConfigApply),
					},
					{
						Name:      "diff",
						Flags:     flagsConfigDiff,
						ArgsUsage: "[-- <git diff option>...]",
						Usage:     "Show the diff between config and actual state (extra args are passed to git)",
						Action:    commands.WithRepo(commands.HandleConfigDiff),
					},
					{
						Name:   "print",
						Flags:  flagsConfigPrint,
						Usage:  "Print the whole config as one document, sub-configs merged (YAML, or JSON with --json)",
						Action: commands.WithRepoAllowNoGit(commands.HandleConfigPrint),
					},
					{
						Name:   "reset",
						Flags:  flagsConfigReset,
						Usage:  "Derive config from audit log",
						Action: commands.WithRepo(commands.HandleConfigReset),
					},
				},
			},
			{
				Name:     "apply",
				Category: catConfig,
				Flags:    flagsConfigApply,
				Action:   commands.WithRepo(commands.HandleConfigApply),
				Usage:    "alias for »sesam config apply«",
			},

			// --- Meta: identity, audit, and local caches ---
			{
				Name:     "id",
				Category: catMeta,
				Flags:    flagsID,
				Action:   commands.WithRepoAllowNoGit(commands.HandleID),
				Usage:    "Identify the current user by age identity",
			},
			{
				Name:     "keyring",
				Category: catMeta,
				Usage:    "Keyring utils",
				Commands: []*cli.Command{
					{
						Name:   "clear",
						Usage:  "Clear cached passphrases from the keyring",
						Action: commands.HandleKeyringClearCache,
					},
				},
			},
			{
				Name:     "log",
				Category: catMeta,
				Flags:    flagsLog,
				Action:   commands.WithAuditLog(commands.HandleLog),
				Usage:    "Show the audit log of secret changes",
			},
			{
				Name:      "help",
				Aliases:   []string{"h"},
				Category:  catMeta,
				HideHelp:  true,
				Action:    commands.HandleHelp,
				Usage:     "Show the built-in manual, or the help of a command",
				ArgsUsage: "[command]",
			},
		},
	}

	strictArgs(app.Commands)
	app.Commands = append(app.Commands, docgenCommands()...)

	var activeProfile *profileState
	var runInvocation bool
	stopSignals := func() {}
	defer func() { stopSignals() }()

	app.Before = func(ctx context.Context, cmd *cli.Command) (context.Context, error) {
		runInvocation = cmd.Args().First() == "run"
		if !runInvocation {
			ctx, stopSignals = signal.NotifyContext(ctx, syscall.SIGINT, syscall.SIGTERM)
		}
		pinGitWorkTree(ctx)
		if cmd.Bool("no-color") && !runInvocation {
			// hack to make sure color is always ignored without passing it to everywhere we use termenv.
			_ = os.Setenv("NO_COLOR", "1")
		}

		// Each -v/-q moves one slog level (4 apart) from Info, clamped to Debug..Error.
		logLevel := slog.LevelInfo - slog.Level(4*(flagsVerboseCount-flagsQuietCount))
		logLevel = min(max(logLevel, slog.LevelDebug), slog.LevelError)

		slog.SetDefault(slog.New(newPrettyHandler(os.Stderr, logLevel)))

		p, err := startProfiling(cmd.String("cpuprofile"))
		if err != nil {
			return ctx, err
		}
		activeProfile = p
		return ctx, nil
	}

	// After runs like a deferred cleanup (also on a failed action). For run it
	// covers sesam itself, not the command it waits for.
	app.After = func(_ context.Context, cmd *cli.Command) error {
		return activeProfile.stop(cmd.String("memprofile"))
	}

	err := app.Run(ctx, args)
	if errors.Is(err, repo.ErrNoGit) {
		if app.Bool("allow-no-git") {
			return fmt.Errorf("%w (this command needs git)", err)
		}
		return fmt.Errorf("%w (use --allow-no-git if that's ok)", err)
	}
	if errors.Is(err, repo.ErrLocked) {
		return fmt.Errorf("%w - wait for it to finish, or raise --lock-timeout", err)
	}
	if errors.Is(err, repo.ErrNoSesamDir) {
		return fmt.Errorf("%w - did you run »sesam init« or mean to pass --sesam-dir?", err)
	}
	return err
}

// pinGitWorkTree makes the worktree git meant explicit. With GIT_DIR set but no
// GIT_WORK_TREE - git runs hooks in linked worktrees like that - git takes the
// current directory as the worktree root, which goes wrong as soon as sesam
// runs git from inside a nested sesam dir.
func pinGitWorkTree(ctx context.Context) {
	if os.Getenv("GIT_DIR") == "" || os.Getenv("GIT_WORK_TREE") != "" {
		return
	}

	out, err := exec.CommandContext(ctx, "git", "rev-parse", "--show-toplevel").Output()
	if err != nil {
		return // e.g. a bare GIT_DIR: there is no worktree to pin
	}

	_ = os.Setenv("GIT_WORK_TREE", strings.TrimSuffix(string(out), "\n"))
}

func hasArgumentSeparator(args, commandArgs []string) bool {
	for i, arg := range args {
		if arg == "--" && slices.Equal(args[i+1:], commandArgs) {
			return true
		}
	}
	return false
}

// strictArgs makes every command refuse positional arguments beyond its
// declared Arguments, instead of silently ignoring a stray path. A command
// with ArgsUsage reads cmd.Args() itself.
func strictArgs(cmds []*cli.Command) {
	for _, c := range cmds {
		strictArgs(c.Commands)

		action := c.Action
		if action == nil || c.ArgsUsage != "" {
			continue
		}
		c.Action = func(ctx context.Context, cmd *cli.Command) error {
			if cmd.Args().Present() {
				return fmt.Errorf("unexpected argument »%s« (see »%s --help«)", cmd.Args().First(), cmd.FullName())
			}
			return action(ctx, cmd)
		}
	}
}
