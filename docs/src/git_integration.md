# Git integration

`sesam` integrates tightly with `git`.
This page gives you an overview what is being set-up for you by default.

## Diffing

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

## Hooks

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

```admonish note
This is not being called when running `git reset`. If you do this, you should probably run `sesam open` explicitly.
```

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

## Merging branches

```admonish info
The merge driver is only used when both sides changed. If you never modified the sesam state in your branch,
but pull in a branch that has, then git just will do the right thing, by replacing all changed files.
```

```admonish warn
As the other hooks, git >= 2.54 is required!
Merging without will inevtiably cause a broken repo state.
```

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

### Internal flow

<!-- man:skip -->

This is purely informal, for normal usage you do not need to understand this.
This is the set-up for you via `.gitattributes` and the `sesam-merge-*` entries in your repo's `.git/config`:

```
                                ┌────────────────────────┐   write conflict                                                                                                 
                           ┌────► sesam merge secret     ├──►if required   ─────┐                                                                                           
                           │    └────────────────────────┘                      │                                                                                           
                           │                                                    │                                                                                           
 ┌─────────────────────┐   │    ┌────────────────────────┐   semantic merge     │ ┌──────────────────┐                     ┌────────────────┐      ┌────────────────┐       
 │ git merge <theirs>  ┼───┼────► sesam merge log        ├──►without user   ────┼►│pre-merge-commit  ├───►merge review────►│ git commit[...]├─────►│ pre-commit-hook│       
 └─────────────────────┘   │    └────────────────────────┘                      │ └──────────────────┘    by user          └────────────────┘      └────────────────┘       
                           │                                                    │  (fail on purpose)                                                                        
                           │    ┌────────────────────────┐                      │                                                                                           
                           └────► (take <ours> signkeys) ├──►signkeys are ──────┘                                                                                           
                                └────────────────────────┘   merged later                                                                                                   
```

## Reverting commits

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

```admonish warn
Fixing a committed revert rewrites history. If it was pushed already, you will
have to force-push - which a protected branch does not allow. There the
truncated log stays in the history for good, so prefer `git revert --no-commit`.
```
