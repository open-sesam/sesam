package cli

import (
	"slices"
	"time"

	"github.com/urfave/cli/v3"
	sesamConf "opensesam.org/sesam/repo/config"
)

const flagUser = "user"

var (
	flagsVerboseCount int
	flagsQuietCount   int
)

// Shared flags reused by several commands, defined once and appended to the
// flag sets that need them.

// flagJSON toggles machine-readable JSON output.
var flagJSON = &cli.BoolFlag{
	Name:  "json",
	Usage: "Print output as JSON",
}

// flagNoSeal skips the implicit `sesam seal` that normally follows a mutating
// command - handy when batching several changes into one seal.
var flagNoSeal = &cli.BoolFlag{
	Name:  "no-seal",
	Usage: "Do not run 'sesam seal' afterwards - useful when batching",
}

var flagSeal = &cli.BoolFlag{
	Name:    "seal-all",
	Aliases: []string{"all"},
	Usage:   "Seal every secret from its plaintext as it is, stale and diverged ones included",
}

// userFlag builds init's --user flag.
func userFlag(required bool, usage string) cli.Flag {
	return &cli.StringFlag{
		Name:     flagUser,
		Aliases:  []string{"u"},
		Required: required,
		Usage:    usage,
	}
}

func groupFlag(usage string) cli.Flag {
	return &cli.StringSliceFlag{
		Name:    "group",
		Aliases: []string{"g"},
		Usage:   usage,
	}
}

func groupAddFlag(usage string) cli.Flag {
	return &cli.StringSliceFlag{
		Name:    "group-add",
		Aliases: []string{"G"},
		Usage:   usage,
	}
}

func recipientsFlag(required bool) cli.Flag {
	return &cli.StringSliceFlag{
		Name:     "recipient",
		Aliases:  []string{"k"},
		Required: required,
		Usage:    "Recipient key spec (e.g. github:alice) - can be given several times",
	}
}

// flagsGeneral are shared by most top-level commands.
//
// They describe the operator identity and repository/config roots.
var flagsGeneral = []cli.Flag{
	&cli.StringSliceFlag{
		Name:    "identity",
		Aliases: []string{"i"},
		Usage:   "Path to an age identity; repeat or separate by commas to add more, e.g. old keys for git history",
		Sources: cli.EnvVars("SESAM_ID", "SESAM_IDENTITY"),
	},
	&cli.StringFlag{
		Name:    "sesam-dir",
		Aliases: []string{"r", "repo"},
		Value:   ".",
		Usage:   "Directory where .sesam lives",
		Sources: cli.EnvVars("SESAM_DIR"),
	},
	&cli.BoolFlag{
		Name:    "allow-no-git",
		Usage:   "Allow read-only commands without a git repository, skipping the git based checks",
		Sources: cli.EnvVars("SESAM_ALLOW_NO_GIT"),
	},
	&cli.DurationFlag{
		Name:    "lock-timeout",
		Value:   5 * time.Second,
		Usage:   "Repository lock wait timeout (e.g. 5s, 30s, 2m)",
		Sources: cli.EnvVars("SESAM_LOCK_TIMEOUT"),
	},
	&cli.StringFlag{
		Name:    "reveal-override",
		Usage:   "Reveal mode for every secret, overriding sesam.yml: auto or manual (e.g. on CI machines)",
		Sources: cli.EnvVars("SESAM_REVEAL"),
		Validator: func(s string) error {
			if s == "" {
				return nil // an empty SESAM_REVEAL means no override
			}
			_, err := sesamConf.ParseRevealMode(s)
			return err
		},
	},
	&cli.StringFlag{
		Name:    "askpass",
		Usage:   "Askpass helper for encrypted identities",
		Sources: cli.EnvVars("SESAM_ASKPASS", "GIT_ASKPASS", "SSH_ASKPASS"),
	},
	&cli.StringFlag{
		Name:    "clipboard-copy-cmd",
		Usage:   "Command reading the secret on stdin, instead of the system clipboard",
		Sources: cli.EnvVars("SESAM_CLIPBOARD_COPY_CMD"),
	},
	&cli.StringFlag{
		Name:    "clipboard-paste-cmd",
		Usage:   "Command printing the clipboard, instead of the system clipboard",
		Sources: cli.EnvVars("SESAM_CLIPBOARD_PASTE_CMD"),
	},
	&cli.BoolFlag{
		Name:    "no-color",
		Usage:   "Disable color always (a non-empty $NO_COLOR does the same)",
		Sources: cli.EnvVars("SESAM_NO_COLOR"),
	},
	&cli.BoolFlag{
		Name:    "no-pager",
		Usage:   "Never open a pager, print long output directly",
		Sources: cli.EnvVars("SESAM_NO_PAGER"),
	},
	&cli.BoolFlag{
		Name:    "verbose",
		Aliases: []string{"v"},
		Usage:   "Print more log output",
		Config: cli.BoolConfig{
			Count: &flagsVerboseCount,
		},
	},
	&cli.BoolFlag{
		Name:    "quiet",
		Aliases: []string{"q"},
		Usage:   "Print less log output",
		Config: cli.BoolConfig{
			Count: &flagsQuietCount,
		},
	},
	&cli.StringFlag{
		Name:    "verify-mode",
		Usage:   "Choose whether the disk state is verified against the audit log ('disk' or 'no-disk')",
		Value:   "disk",
		Sources: cli.EnvVars("SESAM_VERIFY_MODE"),
	},
	&cli.StringFlag{
		Name:    "cpuprofile",
		Usage:   "Write a CPU profile of this invocation to `FILE` (pprof format)",
		Sources: cli.EnvVars("SESAM_CPUPROFILE"),
	},
	&cli.StringFlag{
		Name:    "memprofile",
		Usage:   "Write a heap profile at exit to `FILE` (pprof format)",
		Sources: cli.EnvVars("SESAM_MEMPROFILE"),
	},
}

// flagsInit are specific to repository bootstrap.
var flagsInit = []cli.Flag{
	&cli.BoolFlag{
		Name:  "install-hooks",
		Value: true,
		Usage: "Install the pre-commit, post-checkout, pre-merge-commit and post-merge git hooks (needs git >= 2.54.0; on by default, =false to skip)",
	},
	&cli.BoolFlag{
		Name:  "install-merge",
		Value: true,
		Usage: "Install merge support in repo git config (on by default, =false to skip)",
	},
	&cli.BoolFlag{
		Name:  "install-diff",
		Value: true,
		Usage: "Install diff support in repo git config (on by default, =false to skip)",
	},
	&cli.BoolFlag{
		Name:  "install-alias",
		Value: true,
		Usage: "Make it possible to call sesam as »git sesam« (on by default, =false to skip)",
	},
	&cli.BoolFlag{
		Name:  "no-readme",
		Usage: "Do not create the example README.md secret",
	},
	userFlag(false, "Initial admin user name (if not given, git config is used to guess)"),
	recipientsFlag(false),
}

var flagsUninstall = []cli.Flag{
	&cli.BoolFlag{
		Name:  "no-ask",
		Usage: "Do not ask for confirmation for --all",
	},
	&cli.BoolFlag{
		Name:  "all",
		Usage: "Also remove sesam.yml and .sesam/",
	},
}

// flagsSeal contains optional controls for sealing.
var flagsSeal = []cli.Flag{
	&cli.BoolFlag{
		Name:  "clean",
		Usage: "Delete revealed secret files after successful seal",
	},
	&cli.BoolFlag{
		Name:  "force-stale",
		Usage: "Also seal stale secrets, overwriting their newer object with your plaintext",
	},
	&cli.BoolFlag{
		Name:  "force-diverged",
		Usage: "Also seal diverged secrets, keeping your plaintext over the object's changes",
	},
	flagSeal,
}

var flagsClean = []cli.Flag{
	&cli.BoolFlag{
		Name:  "aggressive",
		Usage: "Also delete other untracked files (similar to »git clean -fdx«)",
	},
	&cli.BoolFlag{
		Name:  "unsealed",
		Usage: "Also delete plaintext whose content is not sealed: edited since, or never",
	},
	&cli.BoolFlag{
		Name:  "dry-run",
		Usage: "Do not actually delete, just print what would be deleted",
	},
}

// flagsReveal contains optional controls for reveal.
var flagsReveal = []cli.Flag{
	&cli.BoolFlag{
		Name:    "all",
		Aliases: []string{"a"},
		Usage:   "Reveal every secret, overwriting plaintext you edited (manual secrets only when already revealed)",
	},
	&cli.BoolFlag{
		Name:  "force-diverged",
		Usage: "Also reveal diverged secrets, overwriting your edits with the object's version",
	},
}

// flagsAdd contains controls for adding secrets.
var flagsAdd = []cli.Flag{
	groupFlag("Group assignment for the secret (repeatable) - 'admin' is implicit"),
	groupAddFlag("Add to the secret's existing groups instead of replacing them"),
	&cli.StringFlag{
		Name:  "mode",
		Usage: "File mode the secret is revealed with, in octal with a leading zero (e.g. 0644); defaults to defaults.mode from sesam.yml, else 0600",
	},
	&cli.StringFlag{
		Name:  "reveal",
		Usage: "When the secret is revealed to disk: auto (by every reveal and the git hooks) or manual (only when named); defaults to defaults.reveal from sesam.yml, else auto",
	},
	flagNoSeal,
	flagSeal,
	&cli.BoolFlag{
		Name:  "nested",
		Usage: "When the secret lives in a subdirectory, give that directory its own sesam.yml instead of adding it to the nearest existing one",
	},
}

var flagsRotate = []cli.Flag{
	&cli.StringFlag{
		Name:    "note",
		Aliases: []string{"m"},
		Usage:   "Record why in the audit log",
	},
}

var flagsResolve = append(slices.Clone(flagsRotate), &cli.Uint64SliceFlag{
	Name:  "seq-id",
	Usage: "Resolve all secrets that were marked because of the audit log entry with this seq-id (repeatable; without a path, in the whole repository)",
})

var flagsRm = []cli.Flag{
	&cli.BoolFlag{
		Name:    "force",
		Aliases: []string{"f"},
		Usage:   "Delete the plaintext even when it has unsealed changes",
	},
	// No flagNoSeal: an unsealed remove leaves an object-less secret that
	// fails verification until a no-disk seal.
	flagSeal,
}

var flagsMove = []cli.Flag{
	&cli.BoolFlag{
		Name:  "nested",
		Usage: "When the secret lives in a subdirectory, give that directory its own sesam.yml instead of adding it to the nearest existing one",
	},
	flagSeal,
}

var flagsRun = []cli.Flag{
	&cli.BoolFlag{
		Name:  "all",
		Usage: "Select all managed secrets accessible to the current identity",
	},
	&cli.StringSliceFlag{
		Name:  "secret",
		Usage: "Select path or VARIABLE=path; unnamed dotenv files are parsed, other files use SESAM_PATH names holding /dev/fd paths (repeatable)",
	},
	&cli.StringSliceFlag{
		Name:  "env-file",
		Usage: "Load environment variables from a managed dotenv file (repeatable)",
	},
	&cli.StringSliceFlag{
		Name:    "env-pattern",
		Usage:   "Additional regex matching sesam-relative dotenv paths; .env suffixes are always recognized (repeatable)",
		Sources: cli.EnvVars("SESAM_RUN_ENV_PATTERN"),
	},
}

var flagsEdit = []cli.Flag{
	&cli.StringFlag{
		Name:  "editor",
		Usage: "Editor executable to use instead of $VISUAL or $EDITOR",
	},
	flagSeal,
}

// flagsTell contains controls for adding or updating users.
var flagsTell = []cli.Flag{
	recipientsFlag(false),
	groupFlag("Group assignment (repeatable)"),
	groupAddFlag("Add to the user's existing groups instead of replacing them"),
	flagNoSeal,
	flagSeal,
}

// flagsKill contains controls for removing users.
var flagsKill = []cli.Flag{
	flagNoSeal,
	flagSeal,
}

// flagsListSecrets contains output controls for secret listing.
var flagsListSecrets = []cli.Flag{
	&cli.BoolFlag{
		Name:    "all",
		Aliases: []string{"a"},
		Usage:   "List every secret, not only those below the current directory",
	},
	&cli.BoolFlag{
		Name:    "needs-rotate",
		Aliases: []string{"n"},
		Usage:   "List only secrets that need rotation, including maybe rotated ones",
	},
	flagJSON,
}

// flagsListUsers contains output controls for user listing.
var flagsListUsers = []cli.Flag{flagJSON}

var flagsRenameUser = []cli.Flag{}

var flagsUserRemoveRecipient = []cli.Flag{
	recipientsFlag(true),
	flagNoSeal,
	flagSeal,
	&cli.BoolFlag{
		Name:    "all-except",
		Aliases: []string{"a"},
		Usage:   "Delete all except the recipients named by --recipient",
	},
	&cli.BoolFlag{
		Name:    "needs-rotate",
		Aliases: []string{"n"},
		Usage:   "Mark every secret the user can read as needing rotation, e.g. for a lost key",
	},
}

var flagsUserRegenerateSignKey = []cli.Flag{
	&cli.BoolFlag{
		Name:  "all",
		Usage: "Regenerate the signing keys of all users",
	},
	&cli.BoolFlag{
		Name:  "non-pq",
		Usage: "Regenerate the signing keys of all users that do not have a post-quantum one yet",
	},
	flagSeal,
}

// showFlags are the flags of `sesam show`. They exist twice: once on the
// command, and once on the root so the pass-style `sesam -c <path>` parses
// before the default command is picked.
func showFlags(hidden bool) []cli.Flag {
	return []cli.Flag{
		&cli.BoolFlag{
			Name:    "clip",
			Aliases: []string{"c"},
			Usage:   "Copy to clipboard instead of printing to stdout",
			Hidden:  hidden,
		},
		&cli.BoolFlag{
			Name:    "alsoclip",
			Aliases: []string{"C"},
			Usage:   "Copy to clipboard and print to stdout",
			Hidden:  hidden,
		},
		&cli.BoolFlag{
			Name:    "wait",
			Aliases: []string{"w"},
			Usage:   "Wait for the password to be cleared instead of forking to the background",
			Hidden:  hidden,
		},
		&cli.DurationFlag{
			Name:    "ttl",
			Aliases: []string{"t"},
			Usage:   "How long to wait before clearing the clipboard (0 disables)",
			Value:   45 * time.Second,
			Hidden:  hidden,
		},
		&cli.BoolFlag{
			Name:   "textconv",
			Usage:  "Run as git's textconv: print a placeholder instead of failing on unreadable objects",
			Hidden: true,
		},
	}
}

var (
	flagsShow     = showFlags(false)
	flagsShowRoot = showFlags(true)
)

var flagsUnclip = []cli.Flag{
	&cli.DurationFlag{
		Name:  "ttl",
		Usage: "How long to wait before clearing the clipboard",
		Value: 45 * time.Second,
	},
	&cli.StringFlag{
		Name:     "token",
		Usage:    "Ownership token of the clipboard copy this should clear",
		Required: true,
	},
}

var flagsLog = []cli.Flag{
	&cli.BoolFlag{
		Name:    "full",
		Aliases: []string{"f"},
		Usage:   "Show full timestamps, ids and seq numbers, and every seal as its own entry",
	},
	flagJSON,
}

var flagsID = []cli.Flag{flagJSON}

// flagsConfigDiff contains output controls for the config/audit-log diff.
var flagsConfigDiff = []cli.Flag{
	&cli.BoolFlag{
		Name:  "validate",
		Usage: "Fail if 'sesam config apply --force' would refuse the config (dry run as the current user)",
	},
	flagJSON,
}

// flagsConfigPrint contains output controls for printing the merged config.
var flagsConfigPrint = []cli.Flag{flagJSON}

// flagsConfigReset contains output controls for resetting the config.
var flagsConfigReset = []cli.Flag{
	&cli.BoolFlag{
		Name:    "force",
		Aliases: []string{"f"},
		Usage:   "Rewrite sesam.yml from scratch when it cannot be repaired in place, losing comments and descriptions",
	},
	flagJSON,
}

// flagsConfigApply contains output and sealing controls for applying the config.
var flagsConfigApply = []cli.Flag{
	&cli.BoolFlag{
		Name:    "force",
		Aliases: []string{"f"},
		Usage:   "Also apply changes that arrived already committed (see the docs on modified configs)",
	},
	flagJSON,
	flagNoSeal,
	flagSeal,
}

var flagsStatus = []cli.Flag{
	&cli.BoolFlag{
		Name:    "diff",
		Aliases: []string{"d"},
		Usage:   "Show the actual diff using git (extra args are passed to git)",
	},
	&cli.BoolFlag{
		Name:    "users",
		Aliases: []string{"u"},
		Usage:   "Show users instead of groups",
	},
	&cli.BoolFlag{
		Name:    "all",
		Aliases: []string{"a"},
		Usage:   "Also show in-sync secrets, unmanaged files and secrets you have no access to (hidden by default)",
	},
	&cli.BoolFlag{
		Name:  "no-access",
		Usage: "Also show secrets you have no access to (hidden by default, only counted)",
	},
	flagJSON,
}

var flagsVerify = []cli.Flag{
	&cli.BoolFlag{
		Name:  "all",
		Usage: "Run every check, including --config",
	},
	&cli.BoolFlag{
		Name:  "history",
		Usage: "Verify the audit log only grew over the git history",
	},
	&cli.BoolFlag{
		Name:  "key-sources",
		Usage: "Verify the keys at each user's key source (forge, https, file) did not change since adding users",
	},
	&cli.BoolFlag{
		Name:  "key-reuse",
		Usage: "Double-check that no key is re-used between users",
	},
	&cli.BoolFlag{
		Name:  "integrity",
		Usage: "Check file integrity on disk",
	},
	&cli.BoolFlag{
		Name:  "post-quantum",
		Usage: "Warn about users still holding non-post-quantum keys",
	},
	&cli.BoolFlag{
		Name:  "config",
		Usage: "Check sesam.yml does not declare a change that already arrived committed (not part of a bare verify)",
	},
	flagJSON,
}
