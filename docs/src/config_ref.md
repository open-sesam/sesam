# Config Reference

`sesam.yml` is the *declared* state of the repository: it describes who the
users are, how they are grouped, and which secrets exist. `sesam apply` diffs
this file against the verified audit log and proposes the changes needed to
bring both in sync.

## Key concepts

**The `admin` group is always implicit.** Every secret automatically includes
`admin` in its access list, regardless of what is written in `sesam.yml`. Listing
`admin` explicitly under a secret's `access:` is valid but redundant.

**An absent or empty `access` list means admin-only.** If you do not specify
`access:` on a secret, only members of the `admin` group can reveal it.

**Public key formats.** A user's `key` field accepts four forms:

- A literal SSH or age public key (e.g. `ssh-ed25519 AAAA…`)
- A forge identity shorthand (e.g. `github:alice`)
- An HTTPS URL pointing to a public key (treated the same as a forge-id)
- A local file path (useful for larger or machine-generated keys)

Forge-ids and URLs are resolved by the admin on first use. Any subsequent
change to the remote content is flagged as a warning when running `sesam
verify`.

## Sub-configs

Every `sesam.yml` below the main one is part of the config; there is nothing
to reference. A sub-config only declares `secrets:`, with paths relative to its
own directory; `users:`, `groups:` and `defaults:` are only read from the main file.
Directories that hold their own `.sesam` - a separate sesam repository - are
skipped, along with everything beneath them.

## File modes

Revealed secrets are written with mode `0600` unless configured otherwise.
`defaults.mode` in the main `sesam.yml` changes that for every secret, and a
secret's own `mode` takes priority over it:

```yaml
defaults:
  mode: 0640

secrets:
  - path: docker/registry.env
    mode: 0644          # readable by the container user
  - path: deploy.key    # gets 0640 from defaults
```

Modes are written in octal with a leading zero (`0644` or `0o644`), quoted or
not. Only the permission bits are allowed, and the owner must be able to\
read the file.

The mode is part of the audit log like the access list: `sesam apply` records a
change to it, and a reveal (as well as the git hooks) applies the recorded mode
to plaintext already on disk. Directories sesam creates for a secret stay
`0700`. A scratch copy, e.g. the one `sesam edit` hands to your editor, is
always `0600`. Neither `umask` nor the platform's defaults are applied on top
of the configured mode.

`defaults:` is only allowed in the main `sesam.yml`.

## Reveal modes

`reveal` decides when a secret's plaintext is written to disk. `defaults.reveal`
sets it for every secret, and a secret's own `reveal` takes priority over it:

```yaml
defaults:
  reveal: explicit

secrets:
  - path: prod/signing.key
    reveal: never       # only ever read through show, run or edit
  - path: .env          # gets explicit from defaults
    reveal: always
```

| Mode       | `sesam reveal`, hooks       | `sesam reveal <path>`, `--all` |
|------------|-----------------------------|--------------------------------|
| `always`   | reveals                     | reveals                        |
| `explicit` | refreshes only if revealed  | reveals                        |
| `never`    | removes existing plaintext  | refused / skipped              |

`always` is the default. `sesam show`, `sesam run` and `sesam edit` work in
every mode; `edit` leaves no plaintext behind where the mode would not have
revealed it. Plaintext that holds unsealed changes is never removed: it is kept
and named until you seal or discard it.

Unlike the file mode, the reveal mode is not signed. It is hygiene, not access
control: anyone who can decrypt a secret can always write it to disk, and a
changed `reveal` only takes effect for them. It applies on the next reveal,
without `sesam apply`.

`SESAM_REVEAL` (or `--reveal-override`) replaces the reveal mode of every
secret on one machine, whatever `sesam.yml` says. On a CI runner,
`SESAM_REVEAL=explicit` keeps hooks and a bare `sesam reveal` from writing
anything, while `sesam reveal <path>` still fetches the file a step needs.

## Validation

Beyond the schema, which checks the shape of each file, `sesam` checks the
config for consistency whenever it loads it. A config that fails these checks is
refused outright rather than partially applied, and every problem found is
reported at once so a hand-edited file can be fixed in one pass.

**Group members must be declared users.** Every name listed under `groups:` must
have a matching entry in `users:`. An undeclared member contributes no keys when
access is resolved, so a typo would otherwise quietly shrink a secret's set of
recipients instead of failing:

```yaml
users:
  - name: alice
    key:
      - ssh-ed25519 AAAA…

groups:
  admin:
    - alice
    - alicce   # error: group "admin" lists unknown user "alicce"
```

## YAML anchors

If you want to re-use a part of your configuration, you can create a snippet:

```yaml
# Everything starting with "x-" on toplevel will be ignored.
x-default-access: &default-access
  access:
    - group1
    - group2
    - group3

# Use it: 
secrets:
  - path: foo.txt
    <<: *default-access
  - path: bar.txt
    <<: *default-access
```
  
For less often-used snippets it is sometimes useful to just reference another part directly:

```yaml
secrets:
  - path: foo.txt
    access: &default-access
      - group1
      - group2
      - group3
  - path: bar.txt
    access: *default-access
```

Read up on [YAML anchors](https://en.wikipedia.org/wiki/YAML#Advanced_components) for more background.

---

<!-- Generated from config/sesam_schema.json via `task docgen:cfg`. Do not edit below this line. -->

## `version`

The version of this config file format.

| | |
| --- | --- |
| **Type** | `integer` |
| **Required** | no |
| **Default** | `1` |
| **Constraint** | must be `1` |

---

## `defaults`

Defaults for every secret not declaring its own setting. Only allowed in the main sesam.yml.

| | |
| --- | --- |
| **Type** | `object` |
| **Required** | no |

---

## `users[]`

List of users known to this repository.

| Field | Type | Required | Description |
|---|---|---|---|
| `name` | `string (non-empty)` | yes | Name of a user |
| `key` | `array of string` | yes | Public key(s) of this user. Can be given multiple times. |
| `desc` | `string (non-empty)` | no | Description or full name of this user |

---

## `groups`

Named groups of users. Each key is a group name mapped to a list of user names from the users list.

Each value is `array of string (non-empty)`.

---

## `secrets[]`

List of secret definitions. Paths are relative to the directory of the sesam.yml declaring them.

| Field | Type | Required | Description |
|---|---|---|---|
| `path` | `string (non-empty)` | yes | Path to the decrypted secret |
| `name` | `string (non-empty)` | no | Name of the secret. Defaults to the path when omitted. |
| `desc` | `string (non-empty)` | no | Description of the secret |
| `access` | `array of string (non-empty)` | no | Groups or users allowed to reveal this secret. Defaults to admin only when omitted. |
| `mode` | `integer or string` | no | File mode this secret is revealed with. Takes priority over defaults.mode. |
| `reveal` | `string` | no | When this secret is revealed to disk. Takes priority over defaults.reveal. |
| `rotate` | `array` | no | Rotation steps replacing this secret with a fresh one. Not implemented yet, see the Rotation page. |
| `swap` | `array of object` | no | Commands propagating a rotated secret to where it is used. Not implemented yet, see the Rotation page. |

---

## Complete example

```yaml
version: 1

users:
  - name: alice@example.com
    desc: Alice, team lead
    key:
      - ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyMaterial
  - name: bob@example.com
    desc: Bob, developer
    key:
      - ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAnotherKeyMaterial
      - github:bob

groups:
  admin:
    - alice@example.com
  dev:
    - alice@example.com
    - bob@example.com

secrets:
  - path: README.md
  - path: secrets/api_key
    desc: Production API key for the payment service
    access:
      - dev
```

`services/sesam.yml`, declaring the secrets of the `services/` directory -
paths are relative to the file's own directory:

```yaml
secrets:
  - path: db_password
    access:
      - dev
```
