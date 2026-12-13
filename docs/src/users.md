# Managing users

## Managing users via config

As mentioned during [Initialisation](./init.md) there is always at least one admin user.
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
published an `age.pub`, see [Post-quantum keys](#post-quantum-keys)). Many forges support an API to fetch this information. You can also use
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

```admonish warning
Until the last non-pq key is gone, every secret is still only as safe as that
key, so the repository does not count as post-quantum yet.

`sesam verify` and `sesam doctor` list who is left. Once every key is
post-quantum, non-pq keys are refused. Older versions of the secrets in git
history stay encrypted to the non-pq keys, so rotate the secret values
afterwards.
```

#### Forge ids and post-quantum keys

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

#### Keyserver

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

## Applying a changed config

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

```admonish warning title="Changes have to come from your working tree"

A config you `git pull`ed should not be applied without manual approval.
Read through it and make sure any changes made are fine (`git log -p -- sesam.yml`).
If the changes are looking good, use `sesam apply --force`.
```

Went too far while editing? `sesam config reset` rewrites `sesam.yml` from the
audit log, throwing your edits away.
It edits the file in place, so your comments and descriptions survive, but a config
too broken to read can only be replaced from scratch, so reset asks for `--force`
before doing that.

Changing groups later works the same way.

```admonish note
Only admins may add/change other user and groups. If you're not an admin (determined by your identity) you will get an error.
```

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

## Managing users via CLI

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

## Removing users

Removing users is also something only admins can do:

```bash
sesam kick alice
```

This will remove `alice` from all the access, delete any group that is now empty and then re-encrypt all files.

```admonish note
You can not remove the last admin. There has to be always at least one user.
```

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
