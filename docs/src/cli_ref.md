# NAME

sesam - Manage encrypted secrets in git repositories

# SYNOPSIS

sesam

```
[--allow-no-git]
[--askpass]=[value]
[--clipboard-copy-cmd]=[value]
[--clipboard-paste-cmd]=[value]
[--cpuprofile]=[value]
[--help|-h]
[--identity|-i]=[value]
[--lock-timeout]=[value]
[--memprofile]=[value]
[--no-color]
[--no-pager]
[--quiet|-q]
[--reveal-override]=[value]
[--sesam-dir|-r|--repo]=[value]
[--verbose|-v]
[--verify-mode]=[value]
[--version]
```

# DESCRIPTION


See https://opensesam.org or "sesam help" for the documentation.

If no sub-command is given, but the first argument is a path,
we assume 'sesam show path/to/secret' as convenience.

**Usage**:

```
sesam [GLOBAL OPTIONS] [command [COMMAND OPTIONS]] [ARGUMENTS...]
```

# GLOBAL OPTIONS

**--allow-no-git**: Allow read-only commands without a git repository, skipping the git based checks \[$SESAM_ALLOW_NO_GIT\]

**--askpass**="": Askpass helper for encrypted identities \[$SESAM_ASKPASS, $GIT_ASKPASS, $SSH_ASKPASS\]

**--clipboard-copy-cmd**="": Command reading the secret on stdin, instead of the system clipboard \[$SESAM_CLIPBOARD_COPY_CMD\]

**--clipboard-paste-cmd**="": Command printing the clipboard, instead of the system clipboard \[$SESAM_CLIPBOARD_PASTE_CMD\]

**--cpuprofile**="": Write a CPU profile of this invocation to `FILE` (pprof format) \[$SESAM_CPUPROFILE\]

**--help, -h**: show help

**--identity, -i**="": Path to an age identity; repeat or separate by commas to add more, e.g. old keys for git history \[$SESAM_ID, $SESAM_IDENTITY\]

**--lock-timeout**="": Repository lock wait timeout (e.g. 5s, 30s, 2m) \[$SESAM_LOCK_TIMEOUT\] (default: 5s)

**--memprofile**="": Write a heap profile at exit to `FILE` (pprof format) \[$SESAM_MEMPROFILE\]

**--no-color**: Disable color always (a non-empty $NO_COLOR does the same) \[$SESAM_NO_COLOR\]

**--no-pager**: Never open a pager, print long output directly \[$SESAM_NO_PAGER\]

**--quiet, -q**: Print less log output

**--reveal-override**="": Reveal mode for every secret, overriding sesam.yml: auto or manual (e.g. on CI machines) \[$SESAM_REVEAL\]

**--sesam-dir, -r, --repo**="": Directory where .sesam lives \[$SESAM_DIR\] (default: ".")

**--verbose, -v**: Print more log output

**--verify-mode**="": Choose whether the disk state is verified against the audit log ('disk' or 'no-disk') \[$SESAM_VERIFY_MODE\] (default: "disk")

**--version**: Print the version and exit


# COMMANDS

## init

Initialize sesam in the current repository

**--help, -h**: show help

**--install-alias**: Make it possible to call sesam as »git sesam« (on by default, =false to skip)

**--install-diff**: Install diff support in repo git config (on by default, =false to skip)

**--install-hooks**: Install the pre-commit, post-checkout, pre-merge-commit and post-merge git hooks (needs git >= 2.54.0; on by default, =false to skip)

**--install-merge**: Install merge support in repo git config (on by default, =false to skip)

**--no-readme**: Do not create the example README.md secret

**--recipient, -k**="": Recipient key spec (e.g. github:alice) - can be given several times

**--user, -u**="": Initial admin user name (if not given, git config is used to guess)

## uninstall

Removes git integration and optionally all of the sesam repo

**--all**: Also remove sesam.yml and .sesam/

**--help, -h**: show help

**--no-ask**: Do not ask for confirmation for --all

## verify

Verify sesam signatures and encryption state

**--all**: Run every check, including --config

**--config**: Check sesam.yml does not declare a change that already arrived committed (not part of a bare verify)

**--help, -h**: show help

**--history**: Verify the audit log only grew over the git history

**--integrity**: Check file integrity on disk

**--json**: Print output as JSON

**--key-reuse**: Double-check that no key is re-used between users

**--key-sources**: Verify the keys at each user's key source (forge, https, file) did not change since adding users

**--post-quantum**: Warn about users still holding non-post-quantum keys

## clean

Remove revealed plaintext and other untracked files from the sesam directory

**--aggressive**: Also delete other untracked files (similar to »git clean -fdx«)

**--dry-run**: Do not actually delete, just print what would be deleted

**--help, -h**: show help

**--unsealed**: Also delete plaintext whose content is not sealed: edited since, or never

## doctor

Check sesam installation for possible problems

**--help, -h**: show help

## hook

Util to manage git hooks

**--help, -h**: show help

### pre-commit

Execute the pre-commit hook - meant to be run by git!

**--help, -h**: show help

### post-checkout

Execute the post-checkout hook - meant to be run by git!

**--help, -h**: show help

### pre-merge-commit

Execute the pre-merge-commit hook - meant to be run by git!

**--help, -h**: show help

### post-merge

Execute the post-merge hook - meant to be run by git!

**--help, -h**: show help

### install

Make sure the git hooks are installed

**--help, -h**: show help

### uninstall

Uninstall any hooks

**--help, -h**: show help

## add

Add a secret file or directory at `PATH`

**--group, -g**="": Group assignment for the secret (repeatable) - 'admin' is implicit

**--group-add, -G**="": Add to the secret's existing groups instead of replacing them

**--help, -h**: show help

**--mode**="": File mode the secret is revealed with, in octal with a leading zero (e.g. 0644); defaults to defaults.mode from sesam.yml, else 0600

**--nested**: When the secret lives in a subdirectory, give that directory its own sesam.yml instead of adding it to the nearest existing one

**--no-seal**: Do not run 'sesam seal' afterwards - useful when batching

**--reveal**="": When the secret is revealed to disk: auto (by every reveal and the git hooks) or manual (only when named); defaults to defaults.reveal from sesam.yml, else auto

**--seal-all, --all**: Seal every secret from its plaintext as it is, stale and diverged ones included

## rm

Remove a secret file or directory, plaintext included

**--force, -f**: Delete the plaintext even when it has unsealed changes

**--help, -h**: show help

**--seal-all, --all**: Seal every secret from its plaintext as it is, stale and diverged ones included

## mv

Move a secret file or directory to a new name

**--help, -h**: show help

**--nested**: When the secret lives in a subdirectory, give that directory its own sesam.yml instead of adding it to the nearest existing one

**--seal-all, --all**: Seal every secret from its plaintext as it is, stale and diverged ones included

## edit

Open secret in $VISUAL or $EDITOR and immediately seal it afterwards

**--editor**="": Editor executable to use instead of $VISUAL or $EDITOR

**--help, -h**: show help

**--seal-all, --all**: Seal every secret from its plaintext as it is, stale and diverged ones included

## seal

Encrypt and sign changed secrets, and the given ones in any case

**--clean**: Delete revealed secret files after successful seal

**--force-diverged**: Also seal diverged secrets, keeping your plaintext over the object's changes

**--force-stale**: Also seal stale secrets, overwriting their newer object with your plaintext

**--help, -h**: show help

**--seal-all, --all**: Seal every secret from its plaintext as it is, stale and diverged ones included

## open, reveal

Decrypt all secrets available to the current user, and the given ones over your edits

**--all, -a**: Reveal every secret, overwriting plaintext you edited (manual secrets only when already revealed)

**--force-diverged**: Also reveal diverged secrets, overwriting your edits with the object's version

**--help, -h**: show help

## run

Run a command with secret files and dotenv variables

**--all**: Select all managed secrets accessible to the current identity

**--env-file**="": Load environment variables from a managed dotenv file (repeatable)

**--env-pattern**="": Additional regex matching sesam-relative dotenv paths; .env suffixes are always recognized (repeatable) \[$SESAM_RUN_ENV_PATTERN\]

**--help, -h**: show help

**--secret**="": Select path or VARIABLE=path; unnamed dotenv files are parsed, other files use SESAM_PATH names holding /dev/fd paths (repeatable)

## status, s

Show overview over repo state (revealed, sealed, unmanaged, ...)

**--all, -a**: Also show in-sync secrets, unmanaged files and secrets you have no access to (hidden by default)

**--diff, -d**: Show the actual diff using git (extra args are passed to git)

**--help, -h**: show help

**--json**: Print output as JSON

**--no-access**: Also show secrets you have no access to (hidden by default, only counted)

**--users, -u**: Show users instead of groups

## show

Show objects managed by sesam

**--alsoclip, -C**: Copy to clipboard and print to stdout

**--clip, -c**: Copy to clipboard instead of printing to stdout

**--help, -h**: show help

**--ttl, -t**="": How long to wait before clearing the clipboard (0 disables) (default: 45s)

**--wait, -w**: Wait for the password to be cleared instead of forking to the background

## ls

List secrets below the current directory and their metadata

**--all, -a**: List every secret, not only those below the current directory

**--help, -h**: show help

**--json**: Print output as JSON

**--needs-rotate, -n**: List only secrets that need rotation, including maybe rotated ones

## rotate, r

Track which secrets need rotation

**--help, -h**: show help

### mark, m

Mark secrets as needing rotation

**--help, -h**: show help

**--note, -m**="": Record why in the audit log

### resolve, r

Mark secrets as rotated, or as not needing rotation

**--help, -h**: show help

**--note, -m**="": Record why in the audit log

**--seq-id**="": Resolve all secrets that were marked because of the audit log entry with this seq-id (repeatable; without a path, in the whole repository)

## tell

Add or update a user and re-encrypt files

**--group, -g**="": Group assignment (repeatable)

**--group-add, -G**="": Add to the user's existing groups instead of replacing them

**--help, -h**: show help

**--no-seal**: Do not run 'sesam seal' afterwards - useful when batching

**--recipient, -k**="": Recipient key spec (e.g. github:alice) - can be given several times

**--seal-all, --all**: Seal every secret from its plaintext as it is, stale and diverged ones included

## kick, kill

Remove a user from the sesam repo entirely

**--help, -h**: show help

**--no-seal**: Do not run 'sesam seal' afterwards - useful when batching

**--seal-all, --all**: Seal every secret from its plaintext as it is, stale and diverged ones included

## user, u

User management commands

**--help, -h**: show help

### list, ls

List users, groups, and access

**--help, -h**: show help

**--json**: Print output as JSON

### remove-recipient, rr

Remove a recipient from an existing user (may not be the last one)

**--all-except, -a**: Delete all except the recipients named by --recipient

**--help, -h**: show help

**--needs-rotate, -n**: Mark every secret the user can read as needing rotation, e.g. for a lost key

**--no-seal**: Do not run 'sesam seal' afterwards - useful when batching

**--recipient, -k**="": Recipient key spec (e.g. github:alice) - can be given several times

**--seal-all, --all**: Seal every secret from its plaintext as it is, stale and diverged ones included

### regen-sign-key, rsk

Regenerate the signing key of a specific user

**--all**: Regenerate the signing keys of all users

**--help, -h**: show help

**--non-pq**: Regenerate the signing keys of all users that do not have a post-quantum one yet

**--seal-all, --all**: Seal every secret from its plaintext as it is, stale and diverged ones included

### rename

Give a user a different name

**--help, -h**: show help

## config

Config management commands

**--help, -h**: show help

### apply

Apply config differences to audit log and metadata

**--force, -f**: Also apply changes that arrived already committed (see the docs on modified configs)

**--help, -h**: show help

**--json**: Print output as JSON

**--no-seal**: Do not run 'sesam seal' afterwards - useful when batching

**--seal-all, --all**: Seal every secret from its plaintext as it is, stale and diverged ones included

### diff

Show the diff between config and actual state (extra args are passed to git)

**--help, -h**: show help

**--json**: Print output as JSON

**--validate**: Fail if 'sesam config apply --force' would refuse the config (dry run as the current user)

### print

Print the whole config as one document, sub-configs merged (YAML, or JSON with --json)

**--help, -h**: show help

**--json**: Print output as JSON

### reset

Derive config from audit log

**--force, -f**: Rewrite sesam.yml from scratch when it cannot be repaired in place, losing comments and descriptions

**--help, -h**: show help

**--json**: Print output as JSON

## apply

alias for »sesam config apply«

**--force, -f**: Also apply changes that arrived already committed (see the docs on modified configs)

**--help, -h**: show help

**--json**: Print output as JSON

**--no-seal**: Do not run 'sesam seal' afterwards - useful when batching

**--seal-all, --all**: Seal every secret from its plaintext as it is, stale and diverged ones included

## id

Identify the current user by age identity

**--help, -h**: show help

**--json**: Print output as JSON

## keyring

Keyring utils

**--help, -h**: show help

### clear

Clear cached passphrases from the keyring

**--help, -h**: show help

## log

Show the audit log of secret changes

**--full, -f**: Show full timestamps, ids and seq numbers, and every seal as its own entry

**--help, -h**: show help

**--json**: Print output as JSON

## help, h

Show the built-in manual, or the help of a command

