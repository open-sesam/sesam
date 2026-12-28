# Rotation

```admonish warning
Automated rotation is not yet implemented; sesam only tracks which secrets need it.

If you like, you can have a look at the plan to implement it [here](https://github.com/open-sesam/sesam/issues/40).
```


From our experience, the biggest security threat is not holes in the software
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

Any command that flags a secret (plus `sesam status`) tells how many need
rotation after it ran. `sesam ls` shows a *Rotation* column and lists the audit entries
behind it; `sesam ls --all --needs-rotate` lists only the flagged secrets.
To flag a secret by hand, e.g. because it was pasted into a chat, or all
secrets of a user that lost a key:

```bash
$ sesam rotate mark --note 'pasted into chat' conf/api.key
$ sesam user remove-recipient --needs-rotate bob --recipient age1...
```

Once a flagged secret gets new content, `sesam ls` shows it as *maybe done*.
`sesam` cannot know whether every value in the file was replaced, so the flag
stays until you confirm it:

```bash
$ sesam rotate resolve --note 'rotated after offboarding' conf/api.key
```

`resolve` also accepts a directory and then clears every flagged secret below it.

If you prefer to not resolve secret by secret, you can also resolve by the audit log entry that
caused the mark to happen (which is listed in `sesam ls`): 

```bash
$ sesam rotate resolve --seq-id 14
↻ Kept 1 secret that other entries flag too:
  conf/dev.env #16
```


This will resolve all secrets that were caused *exclusively* by this audit
log entry. If a secret was marked by more than one audit log entry, then it is
left alone. You have to specify all entries it is affected by (in the example
above: `--seq-id 14 --seq-id 16`). If you specify a path additionally, then
only the directory or secret you specified is affected.
