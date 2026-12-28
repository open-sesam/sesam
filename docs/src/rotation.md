# Rotation

```admonish warning
Automated rotation is not yet implemented; sesam only tracks which secrets need it.

If you like, you can have a look at the plan to implement it [here](https://github.com/open-sesam/sesam/issues/40).
```


From our experience, the biggest security threat are not holes in the software
itself, but social factors. Colleagues leaving the company for example could
still have a local copy of all secrets. While you will 99% of the time leave
always on good terms you still have to consider those secrets as lost for the
other 1%.

```admonish note
We use those terms:

**rotate:** Replace a secret with a new secret of the same format.
For example, an old password is replaced with a new one.

**swap:** Replace a rotated secret at the place where it was used.
For example, an ssh key that was rotated needs to be changed in *authorized_keys*.
```

In reality there is therefore no way to not rotate and swap secrets from time to time. We gave `sesam` therefore features that help with automating this tedious process.

## Tracking what needs rotation

sesam flags a secret for rotation when someone who could read it in the past loses access:

- `sesam kick bob` flags every secret bob could read.
- `sesam tell bob --group ops` flags all secrets of the groups he was in before.
- Reducing the access list of a secret flags it for every user it leaves out.

Any command that flags a secret, and `sesam status`, tells how many need
rotation. `sesam ls` shows a *Rotation* column and lists the audit entries
behind it; `sesam ls --all --needs-rotate` lists only the flagged secrets.
To flag a secret by hand, e.g. because it was pasted into a chat, or all
secrets of a user that lost a key:

```bash
$ sesam rotate mark --note 'pasted into chat' conf/api.key
$ sesam user remove-recipient --needs-rotate bob --recipient age1...
```

Once a flagged secret gets new content, `sesam ls` shows it as *maybe done*.
sesam cannot know whether every value in the file was replaced, so the flag
stays until you confirm it:

```bash
$ sesam rotate resolve --note 'rotated after offboarding' conf/api.key
```

`resolve` also accepts a directory and then clears every flagged secret below it.

If one entry flagged secrets that need no rotation, e.g. a user who was kicked
and then told again, resolve them by that entry's seq id as `sesam ls` shows it:

```bash
$ sesam rotate resolve --seq-id 14
↻ Kept 1 secret that other entries flag too:
  conf/dev.env #16
```

This resolves only secrets that no other entry flags; the rest stay flagged and
are listed. Repeat `--seq-id` to resolve several entries at once, and add paths
to limit where it looks.
