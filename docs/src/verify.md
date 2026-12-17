# Verify

Since `sesam` is a tool focused on security, we need to constantly check whether we have been compromised
and warn the user. There are several checks that are being run on commits, which will be explained in this chapter.

```admonish warning
TL;DR:

We recommend running `sesam verify` as part of your CI/CD pipeline.
If it fails, you should fail the pipeline and let a human look over it.
```

## Audit Log

`sesam` is [based on an audit log](./design.md) that keeps track of all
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

The default mode is `disk`, except for `sesam log`, which only reads the audit
log and defaults to `no-disk`. The environment variable `SESAM_VERIFY_MODE` sets
the mode as well; the option wins over it.

If it happened on a multi-user system, you should be wary - maybe somebody tried to sneak in some changes.

## Extended checks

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
[Post-quantum keys](users.md#post-quantum-keys).

This will be run on `sesam verify --post-quantum`

It only warns, but does not fail the verify for now. This may change in future
versions, depending on the state of cryptography at that point in time.

### Config check

Check that `sesam.yml` does not declare a change that already arrived committed
(see [Invalid modified config](./design.md)). Right after an ordinary merge the
config and the audit log can differ for honest reasons, so this check only runs
when you ask for it.

This will be run on `sesam verify --config`

### Running everything

`sesam verify` without a check selected runs all of the above at once, except
the config check. `sesam verify --all` runs the config check too. Both exit
non-zero if any check other than the key source and post-quantum checks fails.
