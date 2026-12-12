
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

**`sesam` is a tool for managing secrets in git.**

This deserves some more explanation:

- `secrets`: Are just regular files that contain something precious to you. They live in the worktree *revealed* (decrypted) and in git storage *sealed* (encrypted).
- `managing`: Making sure *sealed* and *revealed* are in sync and allow the user to define who has access to what secret.
- `in git`: Developers are naturally used to `git` and `sesam` integrates well with it.

### Intro

Software projects often need to store and load several secrets such as
database passwords, certificates, API keys or other credentials. Those secrets
should be stored encrypted and only be accessible to the users that actually
need them.

`sesam` allows leveled access with multiple users to those encrypted secrets
and gives you a simple interface to manage both users and secrets.

In short, `sesam` fits well the [GitOps model](https://about.gitlab.com/topics/gitops/) of infrastructure.

> **Note**
>
> The term *user* does not necessarily refer to a person. A user can also be a machine, like a server where `sesam` is installed.

### What is a secret manager?

You might think of a password manager now, which is not too far off - `sesam`
can indeed also be used as a password manager. A password manager is usually
targeted at managing individual secrets, while a secret manager is focused on
sharing selected secrets with other users in a team and machines. If you
already know what a secret manager is then you might be interested in Why we
built another tool.

### Features

### Security

- Every write is recorded, signed and verified by an audit log.
- Support for SSH keys, age keys and age plugin identities.
- Post-quantum keys are fully supported.
- Different access levels through user groups.
- Encrypted at rest; only secret paths and group membership are visible in the repo.
- Safe to use (hard to accidentally push unencrypted secrets)
- Per-secret integrity checks with root-hash verification.

### Convenience

- Forge recipient shortcuts for GitHub, GitLab and Codeberg.
- Both declarative (config) and imperative (CLI) workflows possible.
- Familiarity to `git` users.
- Decentralized & offline ready.
- Scriptable via CLI interface.
- Somewhat fast encryption and decryption.¹
- Almost zero dependencies.


### Git Integration

- Secrets are naturally versioned.
- Allows viewing local diffs of secrets and the audit log.
- Hooks keep revealed files in sync on checkout, pull and merge.
- Merging of secrets is supported.

### Planned features

- Support for rotation and swapping of secrets ([Plan](https://github.com/open-sesam/sesam/issues/40))
- More tooling so that `sesam` can be well used as password manager.
- Deeper support for `env` files.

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

### init

Initialize sesam in the current repository

**--help, -h**: show help

**--install-alias**: Make it possible to call sesam as »git sesam« (on by default, =false to skip)

**--install-diff**: Install diff support in repo git config (on by default, =false to skip)

**--install-hooks**: Install the pre-commit, post-checkout, pre-merge-commit and post-merge git hooks (needs git >= 2.54.0; on by default, =false to skip)

**--install-merge**: Install merge support in repo git config (on by default, =false to skip)

**--no-readme**: Do not create the example README.md secret

**--recipient**="": Recipient key spec (e.g. github:alice) - can be given several times

**--user, -u**="": Initial admin user name (if not given, git config is used to guess)

### uninstall

Removes git integration and optionally all of the sesam repo

**--all**: Also remove sesam.yml and .sesam/

**--help, -h**: show help

**--no-ask**: Do not ask for confirmation for --all

### verify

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

### clean

Remove revealed plaintext and other untracked files from the sesam directory

**--aggressive**: Also delete other untracked files (similar to »git clean -fdx«)

**--dry-run**: Do not actually delete, just print what would be deleted

**--help, -h**: show help

**--unsealed**: Also delete plaintext whose content is not sealed: edited since, or never

### doctor

Check sesam installation for possible problems

**--help, -h**: show help

### hook

Util to manage git hooks

**--help, -h**: show help

### hook pre-commit

Execute the pre-commit hook - meant to be run by git!

**--help, -h**: show help

### hook post-checkout

Execute the post-checkout hook - meant to be run by git!

**--help, -h**: show help

### hook pre-merge-commit

Execute the pre-merge-commit hook - meant to be run by git!

**--help, -h**: show help

### hook post-merge

Execute the post-merge hook - meant to be run by git!

**--help, -h**: show help

### hook install

Make sure the git hooks are installed

**--help, -h**: show help

### hook uninstall

Uninstall any hooks

**--help, -h**: show help

### add

Add a secret file or directory at `PATH`

**--group, -g**="": Group assignment for the secret (repeatable) - 'admin' is implicit

**--group-add, -G**="": Add to the secret's existing groups instead of replacing them

**--help, -h**: show help

**--mode**="": File mode the secret is revealed with, in octal with a leading zero (e.g. 0644); defaults to defaults.mode from sesam.yml, else 0600

**--nested**: When the secret lives in a subdirectory, give that directory its own sesam.yml instead of adding it to the nearest existing one

**--no-seal**: Do not run 'sesam seal' afterwards - useful when batching

**--reveal**="": When the secret is revealed to disk: auto (by every reveal and the git hooks) or manual (only when named); defaults to defaults.reveal from sesam.yml, else auto

**--seal-all, --all**: Seal every secret from its plaintext as it is, stale and diverged ones included

### rm

Remove a secret file or directory, plaintext included

**--force, -f**: Delete the plaintext even when it has unsealed changes

**--help, -h**: show help

**--seal-all, --all**: Seal every secret from its plaintext as it is, stale and diverged ones included

### mv

Move a secret file or directory to a new name

**--help, -h**: show help

**--nested**: When the secret lives in a subdirectory, give that directory its own sesam.yml instead of adding it to the nearest existing one

**--seal-all, --all**: Seal every secret from its plaintext as it is, stale and diverged ones included

### edit

Open secret in $VISUAL or $EDITOR and immediately seal it afterwards

**--editor**="": Editor executable to use instead of $VISUAL or $EDITOR

**--help, -h**: show help

**--seal-all, --all**: Seal every secret from its plaintext as it is, stale and diverged ones included

### seal

Encrypt and sign changed secrets, and the given ones in any case

**--clean**: Delete revealed secret files after successful seal

**--force-diverged**: Also seal diverged secrets, keeping your plaintext over the object's changes

**--force-stale**: Also seal stale secrets, overwriting their newer object with your plaintext

**--help, -h**: show help

**--seal-all, --all**: Seal every secret from its plaintext as it is, stale and diverged ones included

### open, reveal

Decrypt all secrets available to the current user, and the given ones over your edits

**--all, -a**: Reveal every secret, overwriting plaintext you edited (manual secrets only when already revealed)

**--force-diverged**: Also reveal diverged secrets, overwriting your edits with the object's version

**--help, -h**: show help

### run

Run a command with secret files and dotenv variables

**--all**: Select all managed secrets accessible to the current identity

**--env-file**="": Load environment variables from a managed dotenv file (repeatable)

**--env-pattern**="": Additional regex matching sesam-relative dotenv paths; .env suffixes are always recognized (repeatable) \[$SESAM_RUN_ENV_PATTERN\]

**--help, -h**: show help

**--secret**="": Select path or VARIABLE=path; unnamed dotenv files are parsed, other files use SESAM_PATH names holding /dev/fd paths (repeatable)

### status, s

Show overview over repo state (revealed, sealed, unmanaged, ...)

**--all, -a**: Also show in-sync secrets, unmanaged files and secrets you have no access to (hidden by default)

**--diff, -d**: Show the actual diff using git (extra args are passed to git)

**--help, -h**: show help

**--json**: Print output as JSON

**--no-access**: Also show secrets you have no access to (hidden by default, only counted)

**--users, -u**: Show users instead of groups

### show

Show objects managed by sesam

**--alsoclip, -C**: Copy to clipboard and print to stdout

**--clip, -c**: Copy to clipboard instead of printing to stdout

**--help, -h**: show help

**--ttl, -t**="": How long to wait before clearing the clipboard (0 disables) (default: 45s)

**--wait, -w**: Wait for the password to be cleared instead of forking to the background

### ls

List known secrets and metadata

**--help, -h**: show help

**--json**: Print output as JSON

### tell

Add or update a user and re-encrypt files

**--group, -g**="": Group assignment (repeatable)

**--group-add, -G**="": Add to the user's existing groups instead of replacing them

**--help, -h**: show help

**--no-seal**: Do not run 'sesam seal' afterwards - useful when batching

**--recipient**="": Recipient key spec (e.g. github:alice) - can be given several times

**--seal-all, --all**: Seal every secret from its plaintext as it is, stale and diverged ones included

### kick, kill

Remove a user from the sesam repo entirely

**--help, -h**: show help

**--no-seal**: Do not run 'sesam seal' afterwards - useful when batching

**--seal-all, --all**: Seal every secret from its plaintext as it is, stale and diverged ones included

### user, u

User management commands

**--help, -h**: show help

### user list, ls

List users, groups, and access

**--help, -h**: show help

**--json**: Print output as JSON

### user remove-recipient, rr

Remove a recipient from an existing user (may not be the last one)

**--all-except, -a**: Delete all except the recipients named by --recipient

**--help, -h**: show help

**--no-seal**: Do not run 'sesam seal' afterwards - useful when batching

**--recipient**="": Recipient key spec (e.g. github:alice) - can be given several times

**--seal-all, --all**: Seal every secret from its plaintext as it is, stale and diverged ones included

### user regen-sign-key, rsk

Regenerate the signing key of a specific user

**--all**: Regenerate the signing keys of all users

**--help, -h**: show help

**--non-pq**: Regenerate the signing keys of all users that do not have a post-quantum one yet

**--seal-all, --all**: Seal every secret from its plaintext as it is, stale and diverged ones included

### user rename

Give a user a different name

**--help, -h**: show help

### config

Config management commands

**--help, -h**: show help

### config apply

Apply config differences to audit log and metadata

**--force, -f**: Also apply changes that arrived already committed (see the docs on modified configs)

**--help, -h**: show help

**--json**: Print output as JSON

**--no-seal**: Do not run 'sesam seal' afterwards - useful when batching

**--seal-all, --all**: Seal every secret from its plaintext as it is, stale and diverged ones included

### config diff

Show the diff between config and actual state (extra args are passed to git)

**--help, -h**: show help

**--json**: Print output as JSON

**--validate**: Fail if 'sesam config apply --force' would refuse the config (dry run as the current user)

### config print

Print the whole config as one document, sub-configs merged (YAML, or JSON with --json)

**--help, -h**: show help

**--json**: Print output as JSON

### config reset

Derive config from audit log

**--force, -f**: Rewrite sesam.yml from scratch when it cannot be repaired in place, losing comments and descriptions

**--help, -h**: show help

**--json**: Print output as JSON

### apply

alias for »sesam config apply«

**--force, -f**: Also apply changes that arrived already committed (see the docs on modified configs)

**--help, -h**: show help

**--json**: Print output as JSON

**--no-seal**: Do not run 'sesam seal' afterwards - useful when batching

**--seal-all, --all**: Seal every secret from its plaintext as it is, stale and diverged ones included

### id

Identify the current user by age identity

**--help, -h**: show help

**--json**: Print output as JSON

### keyring

Keyring utils

**--help, -h**: show help

### keyring clear

Clear cached passphrases from the keyring

**--help, -h**: show help

### log

Show the audit log of secret changes

**--full, -f**: Show full timestamps, ids and seq numbers, and every seal as its own entry

**--help, -h**: show help

**--json**: Print output as JSON

### help, h

Show the built-in manual, or the help of a command

# GETTING STARTED

### Prerequisites

`sesam` relies a lot on `git` for some functionality. You can either **use an existing repository** to manage your secrets in
or you can create a whole new one. If you use an existing repository we recommend an empty sub-directory to manage
your secret files in. The `.sesam` directory does not need to be on the same level as the `.git` folder.

> **Warning**
>
> Nested `sesam` repositories are not supported: do not run `sesam init` inside a
> directory that already belongs to another `sesam` repository. Secrets are always
> managed relative to the one main `sesam.yml`.

### Creating a new repository

In the folder you've selected run:

```bash
sesam init --identity ~/.ssh/whatever-key-you-want
```

This command will do the following:

- Create `.sesam/` in the current directory.
- Create a default config file in `sesam.yml`. It is a declarative config describing the state we want in our repo.
- Create or append `.gitignore` to ignore everything, but `.sesam/` and `sesam.yml`. This is to protect revealed secret so they **never get accidentally added to git**.
- Create or append `.gitattributes` that tells `git` what to do with the encrypted files.
- It will also setup hooks for you by default (see here for more info).
- It will also create a first secret: `README.md`. Read it for a very condensed version of this tutorial.
  If a `README.md` exists already it is left alone, and `--no-readme` skips it entirely.
- We will guess the initial user's name from your `git config`. If you want a different name then use the `--user` parameter or rename later.
- The initial user will automatically be an `admin` user. `sesam` has the concept of users with different access levels.
- Every user needs an **identity** and a **recipient** - which are fancy names for a private and a public key. In the example above we used a ssh key.

> **Note**
>
> Hi! In those notes we're trying to give you some background information on why things are the way they are.
> You probably won't lose too much required information if you don't read those boxes, but we recommend to do so.
> You may remember that using `git` got easier when you understood how it works under the hood? Anyway, let's continue:
>
> The `--identity` option has to be passed to most `sesam` commands. Typing this out is tedious, but luckily we support
> specifying almost all command line flags as environment variable. If you place this in your `.bashrc` (or whatever you use),
> then you never need to specify the identity path again:
>
> `export SESAM_ID=~/.ssh/whatever-key-you-want`
>
> If you ever replace your key, keep the old one in the list, separated by a comma:
>
> `export SESAM_ID=~/.ssh/new-key,~/.ssh/old-key`
>
> Old versions of the secrets in git history stay encrypted to the old key, so
> without it `git log -p` shows a placeholder instead of their content.
>
> The rest of this guide assumes that you've exported this environment variable.

### Calling the doctor

If you are unsure if there's something wrong with your installation of `sesam`, then run this:

```bash
sesam doctor
```

This will check the installation and print any issue along with tips on how to fix them.

### Identities

An *identity* is just a fancy name for a private key that is attached to a specific user.
`sesam` supports the following keys as identity:

- SSH Keys (RSA and ed25519, may be passphrase protected)
- [Age Keys](https://github.com/FiloSottile/age) (generated by `age-keygen`, also maybe be passphrase protected).
  Prefer post-quantum keys (`age-keygen -pq`) for new repositories, see post-quantum keys.
- Age plugin identities (beta support). Their recipients are either plugin-specific
  (`age1yubikey1…`, needs the plugin installed to encrypt) or native tagged P-256
  keys (`age1tag1…`, `age1tagpq1…`), which anyone can encrypt to without the plugin.

If you want to use several of them you can also pass `--identity` (or short
`-i`) several times. Then `sesam` will use all of them for encryption and
decryption.

> **Warning**
>
> **You are responsible for storing your identity in a safe place.** You should
> not store it as part of the sesam repository.

If you want to know as what user you identify as, just type:

```bash
sesam id
bob
```

With the `--json` option you also get the public keys you are using:

```bash
sesam id --json
{
  "name": "bob",
  "groups": [
    "admin"
  ],
  "sign_pub_key": "7QEg5yp1mHH3sy/3AOhBIaNNbZPh7cVlifod+04wzutudko=",
  "recipients": [
    {
      "key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIN5VzGK/HxjYdIjBnRi6Nq7/0ydsKpX3uk1gu/ywUDJj",
      "source": "manual"
    }
  ],
  "config": {
    "name": "bob",
    "desc": "default admin user",
    "key": [
      "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIN5VzGK/HxjYdIjBnRi6Nq7/0ydsKpX3uk1gu/ywUDJj"
    ]
  }
}
```

> **Note**
>
> We try to be very script-friendly - you will find that most commands support a
> `--json` switch that can then be piped to helpers like `jq` easily.

### Passphrase protected identities

Both `ssh` and `age` support encrypting keys at rest with a passphrase. To
unlock them before use we have to ask the user what the passphrase is. This can
be done either by:

1. Asking the user directly on terminal when we detect such a key.
2. Reading the passphrase from the OS keyring (e.g. where it was stored from last time)
3. Using an `askpass` program like `ssh-askpass`, `systemd-askpass` or similar that may ask the user via alternative UI.

The OS keyring is only used as a convenience cache. On Linux this means a
Secret Service provider such as GNOME Keyring, KWallet, or another compatible
daemon must be running. If no compatible keyring is available, `sesam` still
works; it will just ask for the passphrase again next time.

For option 3 you need a compatible program installed and have set any of those variables to the name of the program, so `sesam` knows what to call:

- `SESAM_ASKPASS` (or `--askpass` global option)
- `GIT_ASKPASS` - used in `git` context.
- `SSH_ASKPASS` - used in `git` and `ssh` context.

This is especially important if you want to use the git integration from an IDE - here `sesam` won't have a terminal it can use.
We also honor the related `*_ASKPASS_REQUIRED` variable (i.e. `SESAM_ASKPASS_REQUIRED`, `GIT_ASKPASS_REQUIRED`, `SSH_ASKPASS_REQUIRED`) which can be set to the one those values:

- `never`: Never ask via `askpass`. Disables it effectively.
- `prefer`:  If possible, use the graphical interface.
- `force`: Use it even if have a terminal available that we could ask from.

You don't need to set it though, we will use a sensible default.

Your desktop environment might already set these environment variables.
If it does not, install a program like `ksshaskpass` and set `SESAM_ASKPASS=ksshaskpass`.

### Recipients

Every user of `sesam` has at least one **recipient**. Think of it as the public part to the identity. While only you possess your **identity**, everyone has access to all **recipients**. With **recipients** we can control which secrets are accessible for which users: a secret that should be accessible by Alice and Bob simply gets encrypted with the set of recipients of both users.

### Shell completion

We have support for shell completion for most popular shells thanks to the [urfave/cli package](https://cli.urfave.org/v3/examples/completions/shell-completions/).

```bash
# Choose your shell:
source <(sesam completion bash)
source <(sesam completion zsh)
sesam completion fish | source
```

This will enable it only for the current shell. Put it in your shell config (`.bashrc`, `.zshrc`, ...) to make it permanent.
Some day this might be pre-installed for you. When this day comes, we document it here.

### `git push --force` and `sesam`

The tamper detection of `sesam` assumes **linear, append-only history**. The
audit log is verified by walking git history and checking that the log at each
commit is a strict prefix of the log at the next - it may grow, but never
shrink or be modified in place. The `init` UUID in the first commit is the base
of that chain (see Audit Log truncation check).

A force-push can break this assumption. By rewriting history it can drop or
replace commits, so a truncated or substituted audit log can be made to look
legitimate. `sesam` can still *detect* this if it has an older copy to
compare against (a local clone, a CI checkout, another collaborator's repo),
but it cannot detect it from the rewritten remote alone. In real projects
force-pushes are usually used in feature branches (e.g. to rebase on develop),
so it's fine to limit force pushes on important branches.

> **Warning**
>
> Treat force-push as out of scope for sesam's guarantees. Disable it at the forge (GitHub, GitLab, ...)
> for the important branches (i.e. usually `main`, `master`, `develop` etc.):
>
> - **GitHub/Gitea:** enable branch protection and forbid force-push.
> - **GitLab:** mark the branch protected with "Allowed to force push" off.
> - **Self-hosted:** `receive.denyNonFastForwards = true`, or a pre-receive hook.
>
> If a force-push does happen, do not trust the remote state. Compare against a
> known-good clone and run `sesam verify` before relying on any secret.
>
> The linear-history requirement is usually the better default anyway, and most
> forges make it a one-click setting.
>
> If the force pushed did only affect files out of sesam, then we should be fine.
>
> `--force-with-lease` makes no difference here by the way.

### `sesam init` in a fresh clone

It is valid to run `sesam init` again at any point. In this case it will notice that the repository is already setup
and will make sure that any missing configuration is being cleared up:

- Re-install hooks.
- Make sure all `.gitignore` entries are present.
- Make sure all `.gitattributes` entries are present.

This is especially useful to run in a new clone of a repository, as the git config is not being pushed to remotes.
Don't worry if you forgot this, `sesam` will print a hint to remind you.

### Uninstalling `sesam`

If you want to get rid of `sesam` then you can just run `sesam uninstall`.
This will by default remove all git integration that was previously installed
(i.e. remove our `.gitignore` changes, `.gitattributes` and `.git/config`).

If you also want to get rid of all the `sesam.yml` files and `.sesam/` directory
then run `sesam uninstall --all`. That will ask you though.

# MANAGING SECRETS

### Adding a secret via CLI (imperative)

> **Note**
>
> All secrets must be in the same folder as `sesam.yml` or below it.
> We do not support adding secrets outside of the sesam repository.
> Attempts to do so will error out.

If you have a secret at `path/to/secret`, then having it managed by `sesam` is only a matter of this command:

```bash
sesam add path/to/secret --group deploy
```

This will:

1. Record that this file is now managed by `sesam` by adding it to the audit log.
2. Encrypt the file and place it in `.sesam/objects`. This is what is being pushed in the end.

If you omit the `--group` parameter then only the `admin` group will have access to the file.
You can change this at any point by just re-running the `add` command with any groups you want to set.

Overall the workflow looks like this:

```
      ┌─────────────────┐   git add   ┌─────────────────┐    seal     ┌─────────────────┐
      │  git objects    │◄────────────┤  sesam objects  │◄────────────┤ revealed files  │
      │  .git/objects   ├────────────►│ .sesam/objects  ├────────────►│ in worktree     │
      └─────────────────┘   checkout  └─────────────────┘   reveal    └─────────────────┘
```

What this means for you:

- The revealed files are ignored by git.
- Commands like `git log` will print paths like `.sesam/objects/secret.txt` but not `secret.txt`. This is because
  the actual revealed file is of course not tracked by `git`.
- If you want to run `git` commands explicitly on secrets, you have to run e.g. `git log -- .sesam/objects/secret.txt.sesam` not `git log -- secret.txt` therefore.

### Adding a secret via config (declarative)

Adding secrets via CLI is nice for scripts. `sesam` also supports describing
the desired state in a declarative way via `sesam.yml`. If you executed the
above command you will notice the secret was added already to the config:

```yaml
secrets:
  - path: path/to/secret
    access: [deploy]
    desc: Where it used, who owns it, Contact...
```

If you did not run the `add` command above, then you can also add the entry manually and then run:

```bash
sesam apply
```

This will automatically check what the state is in the repo and how it differs
from the state in the config. The changes are then resolved by adding/removing
secrets or adding/removing users. Either all of them are recorded or none is,
so a step that cannot be carried out leaves the repository as it was.

To see the difference before applying it, use `sesam config diff`. It renders
`sesam.yml` against the state the audit log describes, using whatever diff
tooling your git is configured with.

> **Warning**
>
> `sesam apply` only carries out changes that are still uncommitted in your
> working tree. A config change that arrived with a `git pull` is refused - see
> Applying a changed config.

### Adding multiple secrets

You can also add whole directories, if you need to:

```bash
tree dir/of/secrets
.
├── some_file
└── sub
    └── another_file
sesam add --nested dir/of/secrets
tree dir/of/secrets
.
├── sesam.yml
├── some_file
└── sub
    ├── another_file
    └── sesam.yml
```

This will create a hierarchy of `sesam.yml` files, each declaring the secrets
of its own directory:

```yaml
# dir/of/secrets/sesam.yml:
secrets:
  - path: some_file
```

```yaml
# dir/of/secrets/sub/sesam.yml:
secrets:
  - path: another_file
```

There is no need to reference them from the main `sesam.yml`: every
`sesam.yml` below it is picked up automatically. Only directories that hold
their own `.sesam` (a separate sesam repository) are skipped. Without
`--nested`, a secret is added to the nearest existing `sesam.yml` above it.

Once done you can also add descriptions to the files in the config or do more fine-tuning with the available config keys.

> **Note**
>
> If you ever create new files in the sub directories they do not automatically get added.
> Instead you need to run `sesam add` again. In that sense, it works a bit like `git add`.
> Secrets whose files you deleted stay tracked; remove them with `sesam rm`.

### Modifying secrets

Running `sesam add` will work here too, similar to `git add`. By default this will also re-seal the secrets,
except if you pass `--no-seal`. However, you don't need to do this explicitly if the pre-commit hook is installed:

```bash
# This will re-seal any secrets that were modified automatically:
git commit -am 'secrets changed'
```

If you want to change the access groups of a user, then just pass a different set of `--group / -g` flags.
Note that this will overwrite the existing groups. If you would rather like to append, then use `--group-add / -G`.

### Getting an overview

If you need to see which files were modified but not yet sealed you can use `sesam status`:

```bash
# without --all you will only see the files that changed in some way,
# with it the in-sync ones as well.
sesam status --all
.
├─ M README.md (admin)
├─ ✓ bg.png (admin)
╰─ services/
   ├─ ✓ gateway.env (admin)
   ╰─ ✓ registry.env (admin)
  M 1 modified · ✓ 3 in sync

```

This will show you files you edited directly without calling `sesam add` on them.

The letter says what happened to a secret since its plaintext and its sealed
object were last written together. `sesam` works that out from the object
versions `git` holds:

- `✓`: Sealed and revealed state are in sync.
- `x`: We don't have access to this secret.
- `A`: This revealed secret was not yet sealed (can happen with `--no-seal`).
- `∅`: This sealed secret was not revealed yet (can happen without hooks).
- `M` modified: you edited the revealed secret, but it was not sealed yet.
- `S` stale: the object moved on (a pull, checkout or merge) and the revealed file is the old version. `sesam reveal` takes it; `sesam seal` leaves it alone unless it is explicitly specified (`sesam seal <path>`) or `--force-stale` is given.
- `!` diverged: both at once, seen during a merge or by the hooks. Pick a side with `sesam reveal --force-diverged` or `sesam seal --force-diverged`, or per secret with `sesam reveal <path>` / `sesam seal <path>`.
- `R` recipients changed: the content is the same, but who may read it changed, needs a seal.
- `P` mode changed: the content is the same, but the file's permissions differ from its mode. `sesam reveal` sets them back.
- `U` conflicted: a merge left conflict markers in the plaintext. You need to clear them up.
- `?` unmanaged: a file in the sesam directory that is not a secret (only shown with `--all`).

### Removing secrets

To stop managing secrets and delete their plaintext:

```bash
sesam rm files/ dir/
```

`rm` refuses plaintext with changes that were never sealed, since it is the
only copy of them. Seal first to keep them in history, or pass `--force` to
delete them anyway. To keep the content outside sesam, copy it with
`sesam show path > elsewhere` before removing.

> **Warning**
>
> Please do not delete secrets just with `rm`. This will just remove the revealed file, but the
> sealed file in `.sesam/` will still exist. On the next `sesam open` it will suddenly be back.

### Moving secrets

Probably not very surprising by now, but we have a `mv` command as well:

```bash
sesam mv old_name new_name
```

> **Warning**
>
> The same warning as with `sesam rm` applies: Please do not just move the file
> with `mv`. This will just move  the revealed file to a new name, but the sealed
> file in `.sesam/` will still exist. On the next `sesam open` it will suddenly
> be back with the old path.

### Listing secrets

```bash
sesam ls
╭────────────────────────────────────────────────────────────────────────────────────╮
│                                       Secrets                                      │
├─────────────────────────────────┬───────────────┬───────────┬────────┬─────────────┤
│ Path                            │ Access Groups │ File mode │ Reveal │ Description │
├─────────────────────────────────┼───────────────┼───────────┼────────┼─────────────┤
│ README.md                       │ admin         │ 0600      │ auto   │ —           │
├─────────────────────────────────┼───────────────┼───────────┼────────┼─────────────┤
│ dir/of/secrets/some_file        │ admin         │ 0600      │ auto   │ —           │
├─────────────────────────────────┼───────────────┼───────────┼────────┼─────────────┤
│ dir/of/secrets/sub/another_file │ admin         │ 0600      │ auto   │ —           │
├─────────────────────────────────┼───────────────┼───────────┼────────┼─────────────┤
│                                 │               │           │        │ 3 secrets   │
╰─────────────────────────────────┴───────────────┴───────────┴────────┴─────────────╯
```

You can also use the ``--json`` switch to print it in a more scriptable way.
The description comes from the config, if filled.

### Running a command with secrets

Use `sesam run` to give a command access to selected secrets without revealing
them in your worktree:

```bash
sesam run \
  --secret TLS_CERT=certs/client.pem \
  --env-file deploy/production.env \
  -- ./deploy
```

- `--secret TLS_CERT=certs/client.pem` gives the command a read-only file and sets
  `TLS_CERT` to its descriptor path, such as `/dev/fd/3`. Your program reads the
  secret from that path.
- `--env-file deploy/production.env` adds the variables declared in that dotenv
  file to the command's environment. Sesam parses the file without shell expansion.
  Duplicate assignments within or across dotenv files produce a warning; the
  last value wins. Cross-file warnings name both files without printing values.

Dotenv files support `NAME=value` and `export NAME=value` assignments, blank
lines, and comments starting with `#`. They are parsed as data, not executed as
shell scripts. Shell commands such as `set -euo pipefail` and malformed
assignments cause an error rather than being silently skipped.

Both options select managed files and can be repeated. Sesam verifies the secrets
and your access before starting the command. It rejects variable collisions
with file-secret variables or the inherited environment, and releases the
repository lock before the command starts.


Sesam starts the command as a direct child, forwards `SIGHUP` and `SIGTERM`,
and waits for it. `SIGINT` and `SIGQUIT` are not forwarded: the terminal
delivers them to the command directly, so sesam only keeps waiting. It
returns the command's exit code, or
`128 + signal` if a signal terminates it. If sesam is killed with `SIGKILL` or
crashes, the command may keep running and retain access to its inherited secret
descriptors.

On Linux, each secret lives in an anonymous memory file (`memfd`) that never
touches a filesystem and is sealed read-only before the command starts. On
macOS, sesam removes each temporary file's name before writing secret bytes.
Either way the open file works through `/dev/fd`, and the OS releases it when
the last reference closes.

### Automatic selection and names

Without an explicit variable name, sesam recognizes paths ending in `.env` as
dotenv files. Other files get a `SESAM_` variable derived from their
sesam-relative path: ASCII letters are uppercased and characters other than
ASCII letters and digits become underscores. The variable still contains a
descriptor path, not the file's contents:

```bash
sesam run --secret postgres/backup/password.txt -- ./my-service
# SESAM_POSTGRES_BACKUP_PASSWORD_TXT=/dev/fd/3

sesam run --secret deploy/production.env -- ./my-service
# Variables declared in deploy/production.env are injected directly.
```

Use `--all` to select every managed secret accessible to your current identity.
Automatically selected paths are processed in sorted order. Additional dotenv
filename regexes can be supplied with repeatable `--env-pattern` flags or the
`SESAM_RUN_ENV_PATTERN` environment variable. Regexes match sesam-relative paths
with `/` separators; the `.env` suffix is always recognized.

Dotenv files selected with `--secret` (including automatic `--all` selections)
are processed first. Explicit `--env-file` files follow in flag order, so their
values override earlier dotenv assignments with the same name.

```bash
sesam run --all --env-pattern '(^|/)\.env\.' -- ./my-service
```

Explicit selectors take precedence over `--all`. For example,
`--secret CONFIG=production.env` forces file-descriptor delivery even for a
dotenv filename. `--env-file` forces literal dotenv parsing regardless of the
filename. Generated names that collide with each other, dotenv variables, or
the inherited environment are rejected rather than overwritten. File secrets
are streamed into their descriptors; dotenv values remain subject to the
operating system's process-environment limits.

# MANAGING USERS

### Managing users via config

As mentioned during Initialisation there is always at least one admin user.
At the time you created your repo, you would see something like this in your config:

```yaml
users:
  - name: bob
    desc: Bob the Builder
    key:
      - ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIN6VzKY/HxjYdIjBnRi6Nq7/0ydsKpX3uk1gu/ywUDJj
groups:
  admin:
    - bob
```

As you can see, `bob` is an admin. Let's assume we are building a cloud backend
in a team and want to give some users access to the required secrets for
deployment. We can do so by adding some more users and a new group:

```diff
   users:
     - name: bob
       desc: Bob the Builder
       key:
         - ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIN6VzKY/HxjYdIjBnRi6Nq7/0ydsKpX3uk1gu/ywUDJj
+    - name: alice
+      desc: Mrs. Wonderland
+      key:
+        - github:alice
+    - name: peter
+      desc: Peter Lustig
+      key:
+        - file://keys/peter.pub
   groups:
     admin:
       - bob
+    deployment:
+      - alice
+      - peter
```

We've used two new ways to fetch the keys:

* `github:alice` will use all configured public keys of the GitHub user
`alice` (actually it's just the `https://github.com/alice.keys`, unless alice
published an `age.pub`, see Post-quantum keys). Many forges support an API to fetch this information. You can also use
`gitlab:` or `codeberg:`. This makes adding new users really easy, as you most
likely already know the user name of your peer on your favorite forge.
The public key will be fetched only once initially and the result is cached. Apart from the first time there is no online access required therefore.
* Peter on the other hand might not have an forge account. Maybe he also has an awful long RSA key that you don't want to put in the config verbatim. In this case you can just create a file in the repo and add it there. We recommend adding an exception to `.gitignore` if you want to push those public keys.
* The key of `bob` was derived from the identity used during init. If you use the same public key for (e.g.) your GitHub account you can also write something like `github:bob` there.

### Post-quantum keys

SSH keys and non-post-quantum age keys (`age1…`) could be broken by a future quantum
computer, and anything encrypted to them today could be decrypted then.
Post-quantum age keys (`age1pq1…`) are not affected:

```bash
age-keygen -pq -o ~/.config/sesam/identity.age
```

A repository can switch user by user. Add a post-quantum key for a user (with
`sesam tell <user> --recipient <key>`, or in `sesam.yml` and `sesam config apply`) and
remove the old one. Note that we allow this for migration purposes, while the
`age` CLI does not allow it. Keep the old key in your `SESAM_ID`
(`SESAM_ID=new-key,old-key`), since older versions in git history are encrypted
to it only.

> **Warning**
>
> Until the last non-pq key is gone, every secret is still only as safe as that
> key, so the repository does not count as post-quantum yet.
>
> `sesam verify` and `sesam doctor` list who is left. Once every key is
> post-quantum, non-pq keys are refused. Older versions of the secrets in git
> history stay encrypted to the non-pq keys, so rotate the secret values
> afterwards.

### Forge ids and post-quantum keys

Forge ids like `github:alice` are limited for post-quantum repositories. forges
only host SSH keys, and there is no post-quantum SSH key type that age can
encrypt to. As a workaround for now, we also support fetching the public age
key from the profile repository that most forges offer (which is just a git
repo with the same name as your user name). Place a `age.pub` file inside that
repo and `sesam` will find it.


| Forge id         | Profile repository            | Documentation link |
|------------------|-------------------------------|----------------------------------------------|
| `github:alice`   | `github.com/alice/alice`      | [Docs](https://docs.github.com/en/account-and-profile/how-tos/profile-customization/managing-your-profile-readme) |
| `gitlab:alice`   | `gitlab.com/alice/alice`      | [Docs](https://docs.gitlab.com/user/profile/#add-details-to-your-profile-with-a-readmeF)           |
| `codeberg:alice` | `codeberg.org/alice/.profile` | [Docs](https://claytonerrington.com/blog/codeberg-profile/) |


The forge id uses that file when it exists and falls back to her SSH keys
otherwise. To tell her into a non-pq repository anyway, use the SSH keys link
directly, e.g. `https://github.com/alice.keys`.

This is a sesam convention, but maybe it becomes a little [unofficial
standard](https://xkcd.com/927/). We are watching for forges to offer a proper
way to register post-quantum keys and will switch to it once one exists.

### Keyserver

`keyserver:alice@example.com` looks up the age key alice registered for her
email address at [keyserver.geomys.org](https://keyserver.geomys.org).
Post-quantum keys are accepted there.

Unlike a forge, the keyserver cannot quietly hand out a different key: every
key comes with a proof that it is part of a public, append-only
[transparency log](https://words.filippo.io/keyserver-tlog/) that independent
witnesses co-sign, and `sesam` refuses keys without a valid proof. What the
proof cannot show is that the key is alice's *current* one, or that alice and
not someone with access to her mailbox registered it. Alice can watch the log
for keys she did not register with `age-keylookup -all alice@example.com`.

As with forge ids, `sesam verify --key-sources` re-fetches the key and
reports changes.

### Applying a changed config

Once we've changed the config we can use this command, which should be familiar by now. This will then adjust the repository state accordingly:

```bash
sesam apply
+ told alice into deployment
+ told peter into deployment
ℹ applied 2 changes
```

Every step is recorded in the audit log.
If one cannot be carried out, nothing is written and the reason is printed.
`sesam.yml` itself is never rewritten by `apply`, so your comments and descriptions
stay. To see what would happen first, run `sesam config diff`.

> **Changes have to come from your working tree**
>
>
> A config you `git pull`ed should not be applied without manual approval.
> Read through it and make sure any changes made are fine (`git log -p -- sesam.yml`).
> If the changes are looking good, use `sesam apply --force`.

Went too far while editing? `sesam config reset` rewrites `sesam.yml` from the
audit log, throwing your edits away.
It edits the file in place, so your comments and descriptions survive, but a config
too broken to read can only be replaced from scratch, so reset asks for `--force`
before doing that.

Changing groups later works the same way.

> **Note**
>
> Only admins may add/change other user and groups. If you're not an admin (determined by your identity) you will get an error.

----

Adding users and groups does not automatically give them access to secrets.
We have to specify for each secret which groups have access to them (Reminder: the `admin` group has access always). Let's add them:

```diff
secrets:
  - path: some_password.txt
+   access:
+   - deployment
```

If you run `sesam apply` again, other users will have access. You have to commit and push it via git, of course. Then the others can pull the changes:

```bash
# on the laptop of alice:
git pull
sesam open
```

### Managing users via CLI

You can have the same effect without editing configs:

```bash
# Add users like above:
sesam tell alice --recipient "github:alice" --group deployment
sesam tell peter --recipient "file://keys/peter.txt" --group deployment
# --group  can be given several times:
sesam add some_password.txt --group deploy --group ops
```

`sesam tell` also works on a user that already exists: it changes their groups
(`--group` replaces the set, `--group-add`/`-G` adds to it) and adds any
`--recipient` you pass. For an existing user groups and recipients are optional;
passing neither is a no-op. Creating a brand-new user requires a `--recipient`
and at least one group.

```bash
# alice already exists: set her groups to just "ops"
sesam tell alice --group ops
# ...and additionally put her in "deploy" without dropping "ops"
sesam tell alice --group-add deploy
# register a second device key for her without touching her groups
sesam tell alice --recipient "file://keys/alice-laptop.txt"
```

Files automatically get re-encrypted ("sealed") after each operation.
If you want to work in batches then add `--no-seal` and seal explicitly once at the end.

### Removing users

Removing users is also something only admins can do:

```bash
sesam kick alice
```

This will remove `alice` from all the access, delete any group that is now empty and then re-encrypt all files.

> **Note**
>
> You can not remove the last admin. There has to be always at least one user.

### Auxiliary operations

There are a couple of operations that are worth knowing they exist,
but since they are not daily drivers we only briefly mentioned them.
By now you should be able to guess what they do:

```bash
# List all users
sesam user list
```

```bash
# Remove one or more recipients from an existing user.
sesam user remove-recipient alice --recipient "..."

# Alternatively, invert it and delete all but the specified:
sesam user remove-recipient alice --all-except --recipient "..."
```

```bash
# Regenerate the signing key of a user (seldomly useful)
sesam user regen-sign-key alice

# Give everyone still on an Ed25519 signing key a post-quantum (hybrid) one
sesam user regen-sign-key --non-pq

# Regenerate the signing keys of all users
sesam user regen-sign-key --all
```

```bash
# Rename an existing user.
sesam user rename ellisch alice
```

# GIT INTEGRATION

`sesam` integrates tightly with `git`.
This page gives you an overview what is being set-up for you by default.

### Diffing

On `init`, we setup [diff filters](https://git-scm.com/book/en/v2/Customizing-Git-Git-Attributes) via the `.gitattributes` file.
This means that `git` will pipe every change through `sesam show` before showing as diff.

Try for example committing your secrets and then run `git log -p` to see how secrets evolved over time.
Beside the changed plaintext, it will also show you a JSON representation of how the audit log changed.

Remember that `git` sees only the files in `.sesam/objects`, so that path will
appear in `git` output instead of the actual revealed path. A secret you cannot
decrypt shows a placeholder like `<sesam: not a recipient of this secret>`.

That includes old versions encrypted to a key you have replaced since, so keep
your old keys in `SESAM_ID`, separated by commas:
`SESAM_ID=~/.ssh/new-key,~/.ssh/old-key`.

### Hooks

`git >= 2.54.0` [supports setting multiple hooks for a single
event](https://github.blog/open-source/git/highlights-from-git-2-54/#h-config-based-hooks)
in its config without requiring an external hook manager. We make use out if it
by registering the following hooks by default on `sesam init`. If you do not
wish to install them, then please pass `--install-hooks=false` to the `init`
command. You can also call `sesam hook install` or `sesam hook uninstall` at
any point later.

If you have an older version of `git` you can still hook up those by calling
`sesam hook pre-commit`, `sesam hook post-checkout`, `sesam hook pre-merge-commit`
and `sesam hook post-merge` from the equally named hook, passing on git's arguments.
Use either a hook manager of your choice or directly work with `.git/hooks`.

Keep in mind that hooks are always per-repo! They need to be set up freshly for
every new clone.

### `post-checkout`

When you check out an older state you likely want also the revealed files to have the content committed at this time.
This hook does the following:

- If we're checking out a branch, tag or other ref: revealed secrets that no longer exist on the new state are removed, and the ones the checkout replaced are revealed freshly.
- If we're checking out a single file or directory: the checked-out secrets are revealed and re-sealed, so they get added to the audit log.

Plaintext you edited but did not seal is never touched by either. `git` cannot
warn about it (revealed files are gitignored), so the hook tells you what it kept:
`sesam seal` keeps your version, `sesam reveal <path>` takes the checked-out one.

> **Note**
>
> This is not being called when running `git reset`. If you do this, you should probably run `sesam open` explicitly.

### `post-merge`

This does more or less the same as `post-checkout`, but is run after a merge to make sure that all
revealed files are up-to-date (and do not have their pre-merge content).

### `pre-commit`

When you commit you most likely want to make sure that all files you've edited in the worktree are sealed (i.e. `sesam status` shows nothing)
and no accidental tampering was done. This is done by this hook before every commit:

- Reveal secrets whose object changed while their plaintext did not (might happen on merge or single-file checkout)
- Seal all files you edited.
- Refuse when a secret changed on both sides - you edited it and `git` replaced its object - and name both ways out.
- Run the history, key reuse and integrity checks of `sesam verify` and refuse if any fails.

If errors happen the commit will be aborted and you can check if there is indeed something wrong.
If you decide that all is good you can still continue with `git commit --no-verify` (this skips running the hook temporarily).

### Merging branches

> **Note**
>
> The merge driver is only used when both sides changed. If you never modified the sesam state in your branch,
> but pull in a branch that has, then git just will do the right thing, by replacing all changed files.

> **Warning**
>
> As the other hooks, git >= 2.54 is required!
> Merging without will inevtiably cause a broken repo state.

Encrypted files appear as random bytes to `git`. Even the very same content can
result in totally different ciphertext. That's not something that `git merge`
can handle - it needs to see the revealed files. Of course, only authorized
users have access to it.

Luckily, we have the audit log. This log has been modified in both branches and
can be traced to a common root. Assuming a user has sufficient privileges (i.e.
an admin) then those changes be replayed on top of each other and the merged
state can be revealed. If there are actual conflicts, then `sesam` will leave
the conflict markers in the revealed secrets - you can then continue to work
out the conflicts like you are used from `git`. The next commit will again
trigger the `pre-commit` hook that will in turn make sure that all secrets are
conflict marker free and sealed.

To merge two branches you go mostly the normal git flow:

1. `git merge <branch>`
2. Check the output of the `sesam` merge driver, clear conflicts if necessary.
3. `git commit`

One notable difference from the normal flow: There will be never an automatic
merge commit. To give you a chance to review the automated decision making done
by the merge driver we will always tell `git` that there were conflicts, so
don't be afraid of those messages.

What happens on the technical level:

- For every sealed secret we do a three-way merge of the revealed contents and write the merged content to the revealed path.
  If there are conflicts, the revealed path will contain conflict markers.
- The changes of the incoming audit log will be "rebased" (in the sense of re-done) onto our existing audit log.
  Conflicts are automatically resolved by heuristics, which are supposed to capture what a sensible user would usually do.
  (e.g. if a user was removed on our side, but updated on the other then the remove will win).
- The audit log will get a `merge` entry that will explain any conflicting decisions.
  If you want to see what secrets conflicted, then run `sesam status`.
- Added/changed/removed signing keys might still be present after the `git merge`. Those will be cleaned up by the `pre-commit` hook.
- The state on the disk might not fully reflect yet what the audit log says. An explicit seal is required, which is done automatically
  for you by the `pre-commit-hook` fired by `git commit`.
- If you forgot to clean a secret up (i.e. it still contains merge markers), the `pre-commit-hook` will stop you.

To understand better we should look at an example (slightly contrived) session:

```shell
$ mkdir merge-example && cd merge-example
# Create git & sesam & initial commit:
$ git init
$ sesam init
$ git add . && git commit -am 'base'

# on feature branch:
$ git checkout -b feature
$ echo hello > secret.txt
$ sesam add secret.txt --group admin
$ sesam tell --recipient github:Johnny2210 --group admin
$ git add . && git commit -am 'add secret.txt and Johnny'

# on main branch (derived from base):
$ git checkout main
$ echo world > secret.txt
$ sesam add secret.txt --group admin
$ sesam tell --recipient github:adelbables --group admin
$ git add . && git commit -am 'add secret.txt and Adel'

# Actual merge action:
$ git merge feature
sesam: automatically merging revealed file secret.txt; 1 conflict - please fix manually.
sesam: automatically merging revealed file README.md; no conflicts, but access to it changed on both sides
sesam: it will be sealed with the merged recipients when you commit
sesam: both sides changed the audit log.
sesam: the audit log was therefore semantically merged.
sesam:
sesam:
sesam: NOTE: git may tell you the operation failed below.
sesam:       this is only to give you a chance to review the repo state before continuing.
sesam:
sesam: resolve any conflicts mentioned above (if any), then check with »sesam status«.
sesam: finish this merge with »git commit«.
sesam: in case you don't have the git integration installed run »sesam hook pre-commit« directly.
sesam: if you're unsure what any of this means, you can also start over with »git merge --abort« and then »sesam reveal --all«
Auto-merging .sesam/audit/log.jsonl
Auto-merging .sesam/objects/README.md.sesam
Auto-merging .sesam/objects/secret.txt.sesam
CONFLICT (add/add): Merge conflict in .sesam/objects/secret.txt.sesam
Auto-merging sesam.yml
Automatic merge failed; fix conflicts and then commit the result.


# You will see merge 
$ cat secret.txt
<<<<<<< ours/secret.txt
world
||||||| origin/secret.txt
=======
hello
>>>>>>> theirs/secret.txt

$ sesam status
.
├─ M README.md (admin)
╰─ U secret.txt (admin)
  U 1 conflicted · M 1 modified

a merge is in progress.
  resolve the conflicted (U) secrets above
  and finish with »git commit«
  or start over with »git merge --abort« followed by »sesam reveal --all«

# Do a content merge:
$ echo 'hello world' > secret.txt

$ sesam status
.
├─ M README.md (admin)
╰─ M secret.txt (admin)
  M 2 modified

a merge is in progress.
  nothing left to resolve - review the merged secrets
  and finish with »git commit«
  or start over with »git merge --abort« followed by »sesam reveal --all«

# Audit log was automatically merged:
$ sesam log
Sun Aug 16 · sahib
    ⋈  12:46  merged audit log (1 applied, 3 dropped)
    +  12:44  told Johnny2210 into admin
    +  12:45  told adelbables into admin ✓
    +  12:45  added secret.txt (admin) ✓
    +  12:44  added README.md (admin) ✓
    ★  12:44  initialized repo e98f1db4-afb

# finish the merge, this will seal all files:
$ git commit -am 'merge'
[main f7136ed] merge
```


### Caveats

- `git merge` can only be done locally. You will not be able to merge things on GitHub or any other forge (as the server has no access to secrets).
- If secrets have conflicts, the conflicts will be shown in the revealed paths with conflict markers.
- To merge, you need to be an admin user. This is required because any attempt of merging user changes needs admin access.
- `git` will always say the merge had conflicts - this is normal as the text printed by `sesam` explains.
- The `sesam.yml` files will always be resetted to the merged state. Any additional change will be lost.
- Merging without the git integration is not possible. Doing so will likely result in a repository state that does not survive `sesam verify`.
- If you have a secret that is binary in nature, we can't merge it with conflict markers. In this case we'll add a TODO `.theirs` version next to it and inform you.
- Secrets only the other side changed keep your plaintext until you finish: `sesam status` lists them as stale (S) and the finalize takes the incoming version. Edit one of them before finishing and it is diverged (!) - the finalize refuses, and you pick per secret: `sesam reveal <path>` takes the incoming version, `sesam seal <path>` keeps yours (`--force-diverged` for all of them).
- A rebase or cherry-pick uses the same machinery, but `git` runs no hook when they finish. Check `sesam status` afterwards: it names the operation and what is left to do. Secrets that lag behind show as stale there; `sesam reveal` refreshes them and `sesam seal` leaves them alone until you do.

### Reverting commits

`git revert <commit>` undoes a commit by applying its diff in reverse. For the
audit log that would mean removing the entries the commit appended, which an
append-only log must never do. A sesam change is undone with *new* entries that
do the opposite instead: a kill for a tell, a `sesam rm` for an added secret, and
so on. `git` cannot write those, so `sesam` does not stop you from running
`git revert`, but it tells you what to do afterwards:

- **Reverting the latest vault commit** takes its parent's audit log. The revert
  commits fine (`git revert` runs no `pre-commit` hook), but `sesam verify`, and
  with it the `pre-commit` hook of every later commit, reports a truncated log.
  It lists the entries the revert removed and the commands that undo them.
- **Reverting an older vault commit** runs the audit log merge driver. It keeps
  the log as it is and prints the same recipe. The rest of the vault, signing
  keys for instance, is still reverted by `git`, so the change stays in effect
  until you undo it with `sesam`. The driver cannot tell whether `git` will
  commit the revert, so it prints one recipe for each case.

The recipe is printed as a block of commands set off by blank lines, ready to
paste into a shell from any directory of the worktree. For a revert that is
already committed, it redoes the revert on the vault from before it:

```shell
# Keep the revert's other changes staged:
git reset --soft HEAD^
# Run from the vault (here at the worktree root):
cd "$(git rev-parse --show-toplevel)"
# The vault as it was before the revert:
git checkout HEAD -- :/.sesam ':(top,glob)**/sesam.yml'
# The inverse of what the reverted commit recorded:
sesam kick bob
# Commit again, with the revert's message:
git add :/.sesam ':(top,glob)**/sesam.yml'
git commit -C ORIG_HEAD
```

`git revert --no-commit <commit>` is the easier way, since nothing has to be
redone. Take the vault back from `HEAD`, record the inverse with `sesam` and finish
with `git revert --continue`.

What each entry needs to be undone:

| Entry                       | Undo with                                                                  |
|-----------------------------|----------------------------------------------------------------------------|
| told a user                 | `sesam kick <user>`                                                        |
| removed a user              | `sesam tell <user> --recipient <key> --group <groups>` as before           |
| renamed a user              | `sesam user rename <new> <old>`                                            |
| changed a user's groups     | `sesam tell <user> --group <groups>` as before                             |
| added / removed recipients  | `sesam user remove-recipient <user>` / `sesam tell <user> --recipient`     |
| added a secret              | `sesam rm <path>`                                                          |
| removed a secret            | restore the plaintext (see below), then `sesam add <path> --group <groups>` |
| moved a secret              | `sesam mv <new> <old>`                                                     |
| changed a secret's access   | `sesam add <path> --group <groups>` as before                              |
| sealed content              | restore the plaintext (see below), then `sesam seal <path>`                |
| regenerated a signing key   | nothing - a signing key is never rolled back                               |
| a merge                     | undo the changes it brought in one by one                                  |

The recipe fills in the groups and keys that were in place before from the
audit log. Where it cannot, the step is left as a comment to fill in by hand;
`sesam log` shows the old values. The plaintext a secret had before a commit is
in git:

```shell
git show --textconv '<commit>^:.sesam/objects/<path>.sesam' > <path>
```

A seal entry does not name its secrets, so `sesam verify` takes them from git:
every secret whose object the commit changed. That includes secrets it only
re-encrypted - restoring those is harmless, it seals the same content again.
For a revert of an older commit, later commits may have changed those secrets
again, so the driver prints these steps as comments to pick from.

> **Warning**
>
> Fixing a committed revert rewrites history. If it was pushed already, you will
> have to force-push - which a protected branch does not allow. There the
> truncated log stays in the history for good, so prefer `git revert --no-commit`.

# VERIFYING

Since `sesam` is a tool focused on security, we need to constantly check whether we have been compromised
and warn the user. There are several checks that are being run on commits, which will be explained in this chapter.

> **Warning**
>
> TL;DR:
>
> We recommend running `sesam verify` as part of your CI/CD pipeline.
> If it fails, you should fail the pipeline and let a human look over it.

### Audit Log

`sesam` is based on an audit log that keeps track of all
modifications made in the repository. It can be useful to view it, if you're
unsure on what happened:

```bash
sesam log
# [...]
Sun Jun 21 · sahib@online.de
    →  12:37  renamed bg.png → background.png ✓
    +  12:35  added bg.png (admin) ✓
    +  12:34  added README.md (admin) ✓
    ★  12:34  initialized repo 4e0d7eb1
```

The newest entry comes first, grouped by day and author. A ✓ at the end of a
line means the change was sealed right away; `--full` lists those seals as
entries of their own, with their numbers and full timestamps. Entries a merge
brought in keep their original time: they are listed under the day they
arrived, with their own date next to the time. Piped into
another program, the log prints one line per entry instead, with its number
and author, so `grep` still sees both.

On a terminal a long log opens in your `$PAGER`,
or in `less` when that is not set. `sesam status`, `sesam ls` and
`sesam user ls` do the same. `--json` and piped output are never paged, and
`sesam --no-pager` (or `SESAM_NO_PAGER=1`) turns the pager off.

The audit log is a list of entries, each describing a change to the repository.
It is stored in encrypted fashion in `.sesam/audit/log.jsonl` (every user has
full access to it). Each entry is linked to the previous one via a hash and
protected by a signature of the user that made the change.

Additionally, we store the hash of the first entry as a trust anchor and can
check over git history that it was not modified. This makes truncating the log harder.

On almost every `sesam` command we will verify the integrity of the log and
rebuild the expected state from it. Failure to do so is fatal and requires
investigation on why the state could not be verified.

On every seal we will also compute a *root hash*, i.e. a hash that is built
from the signed footer of every sealed secret. We attach this *root hash* to each
seal entry (shown by `sesam log --full`) and verify by default that the latest root
hash is still valid. If it is not, it means you have a mismatch between what the
audit log says should be stored and what is actually on disk.

There are only a few valid cases where this might happen (e.g. when running a
`git checkout` without the hooks provided by `sesam`), but if it happens you
can work around it by running this:

```bash
# re-seal and write correct root hash:
sesam --verify-mode no-disk seal
```

The default mode is `disk`. The environment variable `SESAM_VERIFY_MODE` sets
the mode as well; the option wins over it.

If it happened on a multi-user system, you should be wary - maybe somebody tried to sneak in some changes.

### Extended checks

Apart from this default verification we have the `sesam verify` command. It
will do some slightly more costly checks to see if anything malicious might be
going on.

### Audit log history check

Check git history from the working tree's audit log over the staged one
through `HEAD` back to the init commit to see if each older audit log is a
prefix of the newer one. The log is
completely linear, so this catches malicious truncation events. If an older
audit log cannot be decrypted by the current identity, verification stops at
that point without treating it as a failure.

Including the staged log means a rewritten log is refused by the pre-commit hook
instead of surfacing later in CI. The hook stages `.sesam` before it checks and
leaves out the working tree, since only the staged log gets committed.

This will be run on `sesam verify --history` and by the pre-commit hook.

### File integrity check

The `age` encryption format cannot give us a way to detect if a file was
silently swapped with another one. One could still try to replace it with
another file. Luckily, `sesam` writes a signed footer with hashes for each file
and thus allows catching deviations from the expected state, including missing
sealed files, unexpected extra sealed files, invalid footer signatures, unauthorized
sealers, and root-hash mismatches.

This will be run on `sesam verify --integrity`

### Key source check

When a user's keys come from a key source - a forge ID like `github:sahib`, an
https link or a file - `sesam verify --key-sources`
re-fetches the live keys and checks them against the values recorded in the
audit log when the user was added. A mismatch is not a security issue per-se -
it can also mean a user has rotated their keys upstream and might have locked
themselves out - but it is something an admin should investigate.

This will be run on `sesam verify --key-sources`

It does not give `sesam verify` a non-zero exit code if keys are not in sync.

### Key reuse check

Each user should have their own keys. `sesam` already refuses to add a
recipient that another user already holds, but a hand-edited or tampered audit
log could still smuggle in a shared key. This check re-scans the resulting
keyring and flags any public key that maps to more than one user.

This will be run on `sesam verify --key-reuse`

### Post-quantum check

Lists the users that still hold non-post-quantum signing keys or
recipients, with the command that migrates them. See
Post-quantum keys.

This will be run on `sesam verify --post-quantum`

It only warns, but does not fail the verify for now. This may change in future
versions, depending on the state of cryptography at that point in time.

### Config check

Check that `sesam.yml` does not declare a change that already arrived committed
(see Invalid modified config). Right after an ordinary merge the
config and the audit log can differ for honest reasons, so this check only runs
when you ask for it.

This will be run on `sesam verify --config`

### Running everything

`sesam verify` without a check selected runs all of the above at once, except
the config check. `sesam verify --all` runs the config check too. Both exit
non-zero if any check other than the key source and post-quantum checks fails.

# TEMPLATE SECRETS

> **Warning**
>
> This feature is not yet implemented.

So far we did not really talk about how *Secrets* actually look like. We just
assumed it was a file with a password in it or some x509 certificate. It is
rather common though that secrets are embedded in a larger structure.

On the other hand, quite often we have files that contain several secrets.
Let's assume we're building some service that is being fed environment variables from a file like this:

```bash
# SMTP variables:
export SMTP_USER=schorsch
export SMTP_PASSWORD="horsebatterystaple"

# Postgres variables:
export POSTGRES_USER=schorsch
export POSTGRES_PASSWORD="nevergonnagiveyouup"

# ...
```

> **Note**
>
> Just adding the whole file as secret is fine too. However, if you want to use
> features like Rotation then you need to split them up. Also,
> we believe splitting them up is a tidier since you can generate the output file
> via a template easily.

We can model such a case using **template secrets**:

```yaml
  - type: template
    path: secrets.env
    access: [deploy]
    template: |
      | # SMTP variables:
      | export SMTP_USER=schorsch
      | export SMTP_PASSWORD="<<smtp_password>>"
      |
      | # Postgres variables:
      | export POSTGRES_USER=schorsch
      | export POSTGRES_PASSWORD="<<postgres_password>>"
    secrets:
      # The keys are the same as for regular secrets, except:
      # - `path` is optional. If you leave it out, the password string is only stored in the rendered template.
      # - Each secret needs a "name" that is used for replacement above.
      # - They don't need to be on disk. Each secret can be read back by using the placeholder.
      # - The special "encoding" allows using secrets with all kind of characters in env files, json, ...
      - type: password
        name: smtp_password
        encoding: shell # json, url, ...
```

# KEY ROTATION

> **Warning**
>
> This feature is not yet implemented.
>
> If you like, you can have a look at the plan to implement it [here](https://github.com/open-sesam/sesam/issues/40).


From our experience, the biggest security threat are not holes in the software
itself, but social factors. Colleagues leaving the company for example could
still have a local copy of all secrets. While you will 99% of the time leave
always on good terms you still have to consider those secrets as lost for the
other 1%.

> **Note**
>
> We use those terms:
>
> **rotate:** Replace a secret with a new secret of the same format.
> For example, an old password is replaced with a new one.
>
> **swap:** Replace a rotated secret at the place where it was used.
> For example, an ssh key that was rotated needs to be changed in *authorized_keys*.

In reality there is therefore no way to not rotate and swap secrets from time to time. We gave `sesam` therefore features that help with automating this tedious process.

# FREQUENTLY ASKED QUESTIONS

This page collects expected problems and questions that might arise.

### I cloned the repo but my secrets aren't there

A fresh clone does **not** reveal secrets on its own. The git integration lives
in the local git config and hooks, which are never part of a clone. After
cloning you have to install them once:

```bash
# Reveal the secrets explicitly:
sesam open
# Make sure it gets done automatically on the next checkout.
# If the repo already exists, this just re-installs the git-integration.
sesam init
```

> **Note**
>
> Config-based hooks need **git ≥ 2.54**. On older git the hooks are skipped and
> you have to run `sesam open` / `sesam seal` yourself. `sesam doctor` tells you
> what is and isn't wired up.

Only secrets you can actually decrypt are written out. The rest stay sealed
with no plaintext pendant. That is expected, not an error (see
Managing users).

### `sesam` keeps telling me "git-integration is not installed"

You are in a checkout where `sesam init` was never run - most often a fresh clone,
since the hooks and merge/diff drivers live in local git config, which is not part
of a clone. Run `sesam init` once to wire everything up (`sesam doctor` shows what
is missing).

If you deliberately want to work without the integration, silence the nudge for
this checkout:

```bash
touch .sesam/no-git-integration-warning
```

The marker is local and git-ignored, so it stays a per-checkout decision.

### `git diff` shows my secret in plaintext - is that a leak?

No. On `init`, `sesam` registers a `diff` textconv (`sesam show`) in
`.gitattributes`. When you run `git diff`, git pipes the encrypted object
through it so you see a **readable, local-only** diff. Nothing plaintext is
written to git - the committed blob under `.sesam/objects/` stays encrypted.

### `sesam` says the repository is locked

`sesam` takes a lock file (`.sesam.lock`, next to `.sesam`) so two processes
never write the state at once. If you see a lock error, another `sesam` command - or a git hook that calls one - is still running.
Wait for it, or raise the timeout:

```bash
sesam --lock-timeout 30s open
```

There is nothing to clean up after a crash. The lock is held by the running
process and the operating system releases it when that process exits, even
after `kill -9`. There is no need to delete `.sesam.lock`.

### I removed a user with `kick` but they can still read secrets

This is expected and it is sadly just a fact of life.
You have to consider all secrets they had access to as lost (see rotation).

`sesam kick` (alias: `sesam kill`) removes the user from the current state so they can no longer be
added as a recipient of *future* seals. It does **not** revoke access to what
they could already read:

1. Ciphertext they already pulled stays decryptable with their identity key,
   forever.
2. Past commits still contain those secrets encrypted to their old key.

> **kick is not revocation**
>
> To actually revoke access, follow `kick` with a rotation of every secret the
> user was able to read. Then re-deploy the secrets.

### `sesam verify` fails after a pull or merge

Don't deploy off it yet, but also don't panic just yet. A failure means the
verified state and what's on disk disagree; the cause is usually one of:

- **A broken push (DoS).** A collaborator committed inconsistent state (bad
  signature, stale root hash, malformed log). Annoying, not an attack. Revert
  to a good commit and have them re-run the operation correctly.
- **A stale on-disk root hash.** A partial checkout can restore an object
  without its audit log. `sesam open` followed by `sesam seal` reconciles it;
  the hooks normally do this for you on checkout.
- **An older `.sesam` brought back by git.** `git checkout <rev> -- .sesam`, a
  `git revert` of a vault commit or an audit log merge conflict resolved by
  taking one side, followed by a sesam command that writes on top of it. The
  pre-commit hook refuses such a commit; `git checkout HEAD -- .sesam` and
  redoing the change with sesam fixes it. For a `git revert`, verify lists the
  sesam commands that undo the reverted commit (see
  Reverting commits).
- **Genuine tampering.** Truncation or substitution of the audit log (see below).

If verify reports the **audit log was truncated** or the **init file changed**,
that points at a rewritten history (typically a force-push). `sesam` can only
detect this by comparing against an older copy — a local clone, a CI checkout, a
colleague's repo. Compare against a known-good copy before trusting anything, and
disable force-push at your forge (see Initialisation).

### Truncation error

`sesam verify` complains with a error similar to this one:

```
● Audit Log History: truncated - audit log at commit 4220c197a1dfbf0b8f206666919b54bd2556e097 is not a prefix of commit f9c28cf41a9c4ac6dbbb6c038606848832f2677a: audit log entries differ at index 86 (seq_id 87)
```

This can happen if you used `git` commands that reset the audit log to a previous, shorter state. Two typical cases would be:

- `git checkout -- .sesam`: This might checkout an older version of the audit log.
- `git revert`: If the previous commit has changed the audit log, then the revert commit will truncate the log.

Remember: The rule is that the audit log may only grow. To fix this, you have several options (assuming you're on a feature branch):

- Squash the commits in questions, so there is no ordering anymore and the audit log state wins.
- Rebase your branch and drop the commits that are causing problems.
- Checkout the last good state and redo your changes.

### `git merge` said "Automatic merge failed" but nothing looks broken

That is by design. When both branches changed the vault, `sesam` merges the audit
log for you and then stops the automatic merge commit so you can review the result
before it is written. If there are no leftover conflict markers, just finish the
merge the normal git way:

```bash
git commit
```

Please see the git integration page for more info.

### Do I have to resolve the encrypted files during a merge?

No. Encrypted objects and the audit log are merged by `sesam` in the background;
you never hand-resolve ciphertext. What you may have to resolve are the **revealed**
(plaintext) secrets: if both sides edited the same region of a file, `sesam` writes
normal git conflict markers into the revealed copy. Fix them like any other
conflict, then `git commit`.

git cannot see these markers (the tracked object is ciphertext, the plaintext is
git-ignored), so `sesam status` lists any file still carrying them - shown as `U`
/ `conflicted` - and the commit is refused until they are resolved.

### Can I merge several branches at once (`git merge A B`)?

No. `git`'s octopus strategy bypasses custom merge drivers, so `sesam` cannot merge
the vault that way. Merge one branch at a time.

### Who is allowed to merge branches?

Only admins. A merge re-signs the audit log and needs access to every affected
secret - both of which admins have. A non-admin merge aborts with `not an admin`;
ask an admin to run it for you.

Alternatively, if you're on a feature branch you can also resort to rebasing your branch
on the state you want to merge with.

### I ran `sesam uninstall` and now re-`init` fails with "init file check: .sesam/audit/init on disk differs from its committed content"

This is because the verification logic of `sesam` asserts that
`.sesam/audit/init` always contains the very same content for the life-time of
a `git` repository. This is designed in that way to avoid history rewrites.

In practice, you cannot re-init the same repository at the same place. If this
proves to be a problem in actual use we'd like to hear from you. There might be
ways to relax the conditions here.

For now, you can do the following:

- Init the new `sesam` repo in a different (sub-)directory.
- Rewrite the git history so that the `sesam` repo never "existed".
- Revert to a state before you've deleted the repo.

None of them is a perfect solution of course.

### How do I reveal secrets in CI/CD without a human?

Give the pipeline a dedicated machine identity (its own `age`/SSH key, told into
the groups it needs) and point `sesam` at it explicitly so nothing prompts on a
missing TTY:

```bash
sesam --identity /secure/ci-key.age verify
sesam --identity /secure/ci-key.age open
```

Run `sesam verify` **before** you deploy and let a non-zero exit stop the
pipeline. This is the integrity-vs-availability trade-off: a stronger check
means a broken or tampered repo fails the build instead of shipping stale or
malicious secrets. A scheduled verify job that alerts you before deploy time is
the best of both worlds.

> **Note**
>
> If `sesam` hangs or errors asking for a key in CI, it is running without a TTY
> and without a usable identity. Pass `--identity` (and, for a non-root `.sesam`,
> `--sesam-dir`) explicitly.

### I get an error about a root hash check

You might encounter one of these errors:

```text
● failed to verify audit log: reading signatures for root hash check: unexpected end of JSON input
● failed to verify audit log: root hash mismatch: log says abc, disk says xyz (try --verify-mode no-disk)
```

This means the audit log remembers a different state than what is on disk.

If you are sure that everything is fine (i.e. nobody swapped secrets when you were not on your watch)
then you can run:

```bash
sesam --verify-mode no-disk seal
```

This will re-seal existing revealed paths and add a new root hash to the audit log.
If it still is not fixed, an admin might have to run the same command (as you can only seal files that you have access to).

### I have entered my identity passphrase, but it's outdated

You can clear the cached passphrase in the system keyring:

```bash
sesam keyring clear
```

Next run will query the password again.

### `sesam` says the keyring is unavailable

On Linux, cached passphrases use the desktop Secret Service API. If no provider
is running, you may see errors from the system keyring such as `The name is not
activatable`. This does not mean the identity failed to unlock; it only means
`sesam` could not cache the passphrase for later.

Install or start a Secret Service provider such as GNOME Keyring, KWallet, or
another compatible daemon if you want passphrase caching. Otherwise you can
ignore it and enter the passphrase when asked.

### My shell wants to correct `sesam` to `.sesam`

i.e. you get something like this:

```bash
sesam ls
 zsh: correct 'sesam' to '.sesam' [nyae]?
```

Not something we can fix on our end, but it's a buggy correction setup.
There are a couple workarounds:

**zsh**

- `unsetopt correct` - disables all command corrections.
- `export CORRECT_IGNORE_FILE='.*'`  - disable correction for all dot-files.
- `export CORRECT_IGNORE_FILE='.sesam'`  - disable correction for `.sesam` only.

All of them need to be added to your `.zshrc` to stick.

If you have other shells here that act up, feel free to write us.

### Can I use `sesam` as password manager?

Yes! In fact I use it myself as an alternative to `pass`.
The `show` sub-command supports copying a secret to the clipboard. 

To get a list of selectable secrets, using [rofi](https://github.com/davatorium/rofi), would work like this:

```bash
export SESAM_ID=/path/to/your/id-key
export SESAM_DIR=/path/to/your/repo

# 1. List all secrets paths
# 2. Pipe them through rofi
# 3. rofi prints the selected one to stdout
# 4. copy it to clipboard via show

sesam ls --json | \
  jq -r  '.[].revealed_path' | \
  rofi -dmenu -p 'Secret name' | \
  xargs -n1 sesam show -c

```

Instead of `rofi` you could of course just use any other launcher or filter (e.g. `fzf`) of your choice.

# SEE ALSO

Handbook: <https://opensesam.org>

Source, issues and discussions: <https://github.com/open-sesam/sesam>
