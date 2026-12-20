# Secret Management Alternatives

## Why another tool?

There are five reasons why we've set out to build our own tool.

### 1. We like to have a decentralized tool that works well together with git

Existing tools only have minor or inconsequential integration in `git`. From
our perspective, building on top of `git` makes a lot of sense. It's everywhere
where developers are, it gives us versioning, transport to remotes and a huge
ecosystem for free. Also, it offers plenty of integrations for tools to extend
it. From what we know, existing tools have not fully explored those integration
points yet. In particular, we have not found a tool with per-user keys that can
merge secrets, reveal them automatically when checking out old versions and seal
them before committing.

### 2. None of the existing decentralized tools support leveled access

In professional software development, there will always be different access levels.
For example: An intern should not have access to all secrets required to deploy prod.
One could create several repositories, but that is obviously tedious.

There are centralized tools like `Infisical` that support that. In decentralized
tools it is harder to implement a secure user management system. Even harder
when it should not completely duplicate the user management of other existing tools.

Instead we support users that are easy to add if you are using one of the
popular git forges. We can even warn you, if a user is not there anymore or
changed their public keys. Later versions might even extend that (e.g. adding
constraints that a user has to be part of a org).

### 3. Central tools are targeting large organisations

While centralized tools will work fine overall, they require some setup, need
to be constantly running and in some cases cannot be self-hosted - in the
latter case the trust model becomes "trust me, bro".

We consider this to be a matter of preference, there is nothing wrong with them
if you prefer this model. The same goes for keeping secrets out of git
altogether, even though git only ever sees ciphertext and its history can be
rewritten if needed. However, we want to add an alternative for small to
middle-sized teams and individuals.

### 4. Modern cryptography and security concept

Most existing decentralized tools use PGP/OpenPGP (correction: newer ones use
age). While this certainly works, it is a standard that has a lot of pitfalls
and is honestly a bit dusty. It also has little overlap with the typical
developer tooling, where everyone already has an SSH key. That's why we've
chosen `age` as the main ingredient.

We wanted to also build a more rounded version, security wise. Existing tools
encrypt secrets at rest, but don't really detect if secrets were just exchanged
by other encrypted files or if even the integrity was altered. They might
protect against leaking secrets, but not against a person having access to the
repo exchanging the content with something evil.

Our audit-log based design can build trust and detect issues easily.
If your secrets still get leaked we are aiming at supporting rotation natively.

Of course, post-quantum support has become an requirement during development too.

### 5. We need a modern, ergonomic & easy-to-understand tool

In general, our background is with [git-secret](https://git-secret.io). It
carried our secrets for several years fine and we are thankful it exists.
However, it has many pitfalls and some trivial operations require weird
invocations that will certainly confuse new developers.

Modern CLI tools have leveled up a bit and we take inspiration from them by
offering a friction-less usage experience. We tried to reduce interaction with
the tool where possible and try to make the rest as easy and discoverable as
possible. As far as we know, we are also the only git-native tool supporting
declarative workflows (i.e. secrets and users are configured and then applied
similar in concept to docker-compose or terraform).


## Decentralized / Git-native tools

```admonish warning
The data below might not be up-to-date or contain errors. 
There are so many tools that do roughly the same thing on first glance, it's hard to keep track of them all.
Let us know of any and we'll fix them.

Generally soken, we are of course biased, since we picked the categories
ourselves. Take it with a grain of salt, your needs might differ from ours.
```


The table below compares sesam with the most similar tools, along the five
reasons above. 


|                                             | [git-crypt](https://github.com/AGWA/git-crypt) | [git-agecrypt](https://github.com/vlaci/git-agecrypt) | [git-age](https://github.com/prskr/git-age) | [git-secret](https://git-secret.io) | [sops](https://github.com/getsops/sops) | [agebox](https://github.com/slok/agebox) | [Sealed Secrets](https://github.com/bitnami-labs/sealed-secrets) | sesam              |
|---------------------------------------------|------------------------------------------------|-------------------------------------------------------|---------------------------------------------|-------------------------------------|-----------------------------------------|------------------------------------------|------------------------------------------------------------------|--------------------|
| **1. Works natively with git**              |                                                |                                                       |                                             |                                     |                                         |                                          |                                                                  |                    |
| Transparent git UX                          | ✓                                              | ✓                                                     | ✓                                           | ✗                                   | ✗                                       | ✗                                        | ✗                                                                | ✓                  |
| **2. Leveled, per-user access**             |                                                |                                                       |                                             |                                     |                                         |                                          |                                                                  |                    |
| Own key per user                            | ✓¹                                             | ✓                                                     | ✓                                           | ✓¹                                  | ✓                                       | ✓                                        | ✗²                                                               | ✓                  |
| Users with names (add / remove)             | add only                                       | ✗                                                     | add only                                    | ✓                                   | ✗                                       | ✗                                        | ✗                                                                | ✓                  |
| Access per file                             | ✓ (per key)                                    | ✓                                                     | ✗                                           | ✗                                   | ✓                                       | ✗                                        | ✗                                                                | ✓                  |
| Access levels (admin / user)                | ✗                                              | ✗                                                     | ✗                                           | ✗                                   | ✗                                       | ✗                                        | ✓²                                                               | ✓                  |
| **3. Decentralized, no service to run**     |                                                |                                                       |                                             |                                     |                                         |                                          |                                                                  |                    |
| Works offline, no server                    | ✓                                              | ✓                                                     | ✓                                           | ✓                                   | ✓                                       | ✓                                        | ✗²                                                               | ✓                  |
| **4. Modern crypto & verifiable security**  |                                                |                                                       |                                             |                                     |                                         |                                          |                                                                  |                    |
| Modern crypto (no GPG)                      | ✗¹                                             | ✓                                                     | ✓                                           | ✗                                   | ✓ (age, KMS)                            | ✓                                        | ✓                                                                | ✓                  |
| Signed, hash-chained audit log              | ✗                                              | ✗                                                     | ✗                                           | ✗                                   | ✗                                       | ✗                                        | ✗                                                                | ✓                  |
| Detects swapped secrets or tampered history | ✗                                              | ✗                                                     | ✗                                           | ✗                                   | ✗                                       | ✗                                        | ✗                                                                | ✓                  |
| Re-encrypts when a user is removed          | ✗                                              | manual                                                | manual                                      | manual                              | manual³                                 | manual                                   | ✗                                                                | ✓ (automatic)      |
| **5. Modern, declarative UX**               |                                                |                                                       |                                             |                                     |                                         |                                          |                                                                  |                    |
| Declarative config + `apply`                | ✗                                              | ✗                                                     | ✗                                           | ✗                                   | partial⁴                                | ✗                                        | partial²                                                         | ✓                  |
| Production-ready                            | ✓                                              | ✗ (dormant)                                           | ✓                                           | ✓                                   | ✓                                       | ✓                                        | ✓                                                                | ✗ (pretty new) |

¹ Users are GPG keys. git-crypt can also share one key with everyone instead.  
² Only a controller inside the Kubernetes cluster can decrypt. It applies the
committed secrets to the cluster. Users and access levels come from the
cluster's RBAC.  
³ Run `sops updatekeys` and then `sops rotate`, by hand, for every file.  
⁴ Rules in `.sops.yaml` only apply to new files. Existing files need a
`sops updatekeys`.

### Overview

| Tool                                                                 | Lang | Since | Maintenance    | Git integration                   | Encryption                     |
|----------------------------------------------------------------------|------|-------|----------------|-----------------------------------|--------------------------------|
| [**git-crypt**](https://github.com/AGWA/git-crypt)                   | C++  | 2013  | slow           | transparent (clean/smudge)        | AES-256-CTR                    |
| [**Transcrypt**](https://github.com/elasticdog/transcrypt)           | Bash | 2014  | active         | transparent (clean/smudge, merge) | AES-256-CBC¹                   |
| [**git-secret**](https://git-secret.io)                              | Bash | 2015  | active         | explicit hide/reveal              | GPG                            |
| [**keyringer**](https://keyringer.pw)                                | Bash | 2012  | active         | explicit encrypt/decrypt          | GPG                            |
| [**BlackBox**](https://github.com/StackExchange/blackbox)            | Go   | 2013  | abandoned      | explicit encrypt/decrypt          | GPG                            |
| [**gopass**](https://www.gopass.pw)                                  | Go   | 2017  | active         | git backend (pass-compatible)     | GPG / age                      |
| [**sops**](https://github.com/getsops/sops)                          | Go   | 2015  | very active    | explicit encrypt/decrypt          | age / PGP / KMS                |
| [**agebox**](https://github.com/slok/agebox)                         | Go   | 2021  | slow           | explicit encrypt/decrypt          | age (X25519 / SSH)             |
| [**git-agecrypt**](https://github.com/vlaci/git-agecrypt)            | Rust | 2021  | dormant        | transparent (clean/smudge)        | age (X25519 / SSH)             |
| [**git-age**](https://github.com/prskr/git-age)                      | Go   | 2024  | active         | transparent (clean/smudge)        | age (X25519)                   |
| [**Sealed Secrets**](https://github.com/bitnami-labs/sealed-secrets) | Go   | 2017  | active         | commit sealed YAML                | RSA-OAEP + AES-GCM             |
| [**cottage**](https://github.com/sayanarijit/cottage)                | Rust | 2026  | new            | explicit encrypt/decrypt          | age (X25519 / SSH)             |
| **sesam**                                                            | Go   | 2025  | in development | transparent (hooks, diff, merge)  | age / XChaCha20-Poly1305 / SSH |

¹ Via OpenSSL. CBC is considered weaker than GCM or ChaCha20.

### More details

```admonish info collapsible=true title="Access control"
| Tool                                                             | Users                                    | Declarative config | Access per file      | Access levels    |
|------------------------------------------------------------------|------------------------------------------|--------------------|----------------------|------------------|
| [git-crypt](https://github.com/AGWA/git-crypt)                   | GPG keys, or one shared key              | ✗                  | ✓ (per key)          | ✗                |
| [Transcrypt](https://github.com/elasticdog/transcrypt)           | ✗ (one shared password)                  | ✗                  | ✗                    | ✗                |
| [git-secret](https://git-secret.io)                              | GPG keys                                 | ✗                  | ✗                    | ✗                |
| [keyringer](https://keyringer.pw)                                | GPG keys                                 | ✗                  | ✗                    | ✗                |
| [BlackBox](https://github.com/StackExchange/blackbox)            | GPG keys                                 | ✗                  | ✗                    | ✗                |
| [gopass](https://www.gopass.pw)                                  | GPG or age keys                          | ✗                  | ✓ (per folder)       | ✗                |
| [sops](https://github.com/getsops/sops)                          | keys in `.sops.yaml`, no user concept    | partial            | ✓                    | ✗                |
| [agebox](https://github.com/slok/agebox)                         | age keys                                 | ✗                  | ✗                    | ✗                |
| [git-agecrypt](https://github.com/vlaci/git-agecrypt)            | age keys                                 | ✗                  | ✓                    | ✗                |
| [git-age](https://github.com/prskr/git-age)                      | age keys                                 | ✗                  | ✗                    | ✗                |
| [Sealed Secrets](https://github.com/bitnami-labs/sealed-secrets) | cluster RBAC                             | partial            | ✗                    | ✓ (cluster RBAC) |
| [cottage](https://github.com/sayanarijit/cottage)                | age keys                                 | ✗                  | ✓ (allow/deny globs) | ✗                |
| sesam                                                            | named users, keys fetched from the forge | ✓                  | ✓                    | ✓                |
```

```admonish info collapsible=true title="Security"
| Tool                                                             | No GPG  | Signed changes | Audit log                           | Key rotation   | Re-encrypts on removal |
|------------------------------------------------------------------|---------|----------------|-------------------------------------|----------------|------------------------|
| [git-crypt](https://github.com/AGWA/git-crypt)                   | ✗       | ✗              | ✗                                   | poor (manual)  | ✗                      |
| [Transcrypt](https://github.com/elasticdog/transcrypt)           | ✓       | ✗              | ✗                                   | poor           | ✗                      |
| [git-secret](https://git-secret.io)                              | ✗       | ✗              | ✗                                   | manual         | manual                 |
| [keyringer](https://keyringer.pw)                                | ✗       | ✗              | ✗                                   | manual         | ✗                      |
| [BlackBox](https://github.com/StackExchange/blackbox)            | ✗       | ✗              | ✗                                   | manual         | ✗                      |
| [gopass](https://www.gopass.pw)                                  | partial | ✗              | ✗                                   | manual         | ✓¹                     |
| [sops](https://github.com/getsops/sops)                          | ✓       | ✗              | ✗                                   | `sops rotate`  | manual                 |
| [agebox](https://github.com/slok/agebox)                         | ✓       | ✗              | ✗                                   | partial        | manual                 |
| [git-agecrypt](https://github.com/vlaci/git-agecrypt)            | ✓       | ✗              | ✗                                   | manual         | manual                 |
| [git-age](https://github.com/prskr/git-age)                      | ✓       | ✗              | ✗                                   | manual         | manual                 |
| [Sealed Secrets](https://github.com/bitnami-labs/sealed-secrets) | ✓       | ✗              | k8s audit                           | key renewal    | ✗                      |
| [cottage](https://github.com/sayanarijit/cottage)                | ✓       | ✗              | ✗ (checksum only)                   | not documented | ✗                      |
| sesam                                                            | ✓       | ✓              | ✓ (encrypted, signed, hash-chained) | manual         | ✓ (automatic)          |

¹ `gopass recipients remove` re-encrypts all secrets for the people left. You
have to remember to run it. `sesam kick` does it for you and also rotates the
key. Neither tool can take back what the removed person already saw. Old
versions in the git history stay readable for them, too. gopass says so in its
docs, and the same goes for sesam.
```

---

## Env-file / app-config focused tools

These tools mostly manage `.env` files or app config. Their smallest unit is a single
value, like an environment variable. In sesam the unit is a whole file (templates are planned though).

They fit well if your app takes its config from environment only and you don't
have many whole files to protect. `sops` sits somewhere in between. It encrypts values
inside YAML or JSON files, but can also encrypt whole files.

| Tool                                                                      | Lang       | Since | Encryption                          | Manages                                           | Users                                      | Rotation / audit                       |
|---------------------------------------------------------------------------|------------|-------|-------------------------------------|---------------------------------------------------|--------------------------------------------|----------------------------------------|
| [**dotenvx**](https://dotenvx.com)                                        | JavaScript | 2023  | ECIES (secp256k1) + AES-256-GCM     | values in `.env`                                  | ✗ (one shared private key)                 | `dotenvx rotate`, no audit log         |
| [**fnox**](https://github.com/jdx/fnox)                                   | Rust       | 2025  | age / SSH or cloud KMS¹             | values in `fnox.toml`                             | age keys or KMS IAM                        | rotation not documented, no audit log  |
| [**sops**](https://github.com/getsops/sops)                               | Go         | 2015  | age / PGP / cloud KMS / Vault       | values in YAML / JSON / ENV / INI, or whole files | keys in `.sops.yaml`, no user concept      | `sops rotate` per file, no audit log   |
| [**dugout**](https://github.com/usemantle/dugout)                         | Rust       | 2026  | age, optionally plus AWS / GCP KMS² | values in `.dugout.toml`                          | one list of age keys per vault             | re-encrypts on `team rm`, no audit log |
| [**varlock**](https://varlock.dev)                                        | TypeScript | 2025  | via plugins³                        | `.env.schema` + values                            | via plugins (1Password, AWS, …)            | via plugins                            |
| [**secretspec**](https://secretspec.dev)                                  | Rust       | 2025  | none, uses a backend                | list of secrets an app needs                      | via backend (keyring, 1Password, Vault, …) | local access log, more via backend     |
| [**Ansible Vault**](https://docs.ansible.com/ansible/latest/vault_guide/) | Python     | 2014  | AES-256-CTR + HMAC-SHA256           | whole files or single values in YAML              | ✗ (one shared password per vault ID)       | `ansible-vault rekey`, no audit log    |

¹ fnox can also read secrets from Vault, 1Password, Infisical or cloud secret
managers.  
² In KMS mode each value is stored twice: once for developers (age) and once for
servers (KMS).  
³ varlock focuses on preventing leaks, with schema checks, scanning and redacted
logs. Its docs say little about encryption.

### Why not just use `sops`?

If you have a few `.env` files and everyone with push access may read and change
all of them, `sops` is a perfectly fine choice. It makes things easy in reviews,
as one can clearly see what changed. Also the support for cloud KMS out of the
box is nice and `sesam` can't do that easily (yet).

There are some weaker spots though:

- No users. `.sops.yaml` only lists keys. To add or remove someone, you edit
  every rule that lists their key. Then you run `sops updatekeys` on every file.
- Removing a user needs an extra `sops rotate` per file, otherwise they keep
  access to the data key.
- Whole files (think x509 certs) are encrypted as one blob. That makes merging
  and git conflicts [cumbersome](https://getsops.io/docs/security/).
- No audit log of changes. SOPS can log who decrypted a file, if you set it up.
  There's the git history, but nothing verifies who changed what and when.
- No authorship check. Anyone who knows the right recipients can create or
  replace a secret, and it will decrypt just fine.

---

## Centralized / service-based tools

These tools make the most sense when you are operating a large organization,
need dynamic secrets or have compliance requirements.


| Tool                                                               | Model               | Encryption               | Server can read secrets | Audit log        | Access levels         | Declarative config | Git workflow              |
|--------------------------------------------------------------------|---------------------|--------------------------|-------------------------|------------------|-----------------------|--------------------|---------------------------|
| [**HashiCorp Vault**](https://www.vaultproject.io)                 | self-hosted server  | AES-256-GCM              | ✓                       | ✓ (detailed)     | ✓ (policies + roles)  | ✓ (HCL)            | env vars or agent         |
| [**Infisical**](https://infisical.com)                             | SaaS / self-hosted  | AES-256-GCM              | ✓ (by default)          | ✓                | ✓ (roles)             | ✓                  | env vars, SDKs            |
| [**Doppler**](https://www.doppler.com)                             | SaaS                | AES-256                  | ✓                       | ✓                | ✓ (roles)             | ✓                  | env vars, CLI sync        |
| [**1Password CLI**](https://developer.1password.com/docs/cli/)     | SaaS (op)           | AES-256-GCM              | ✗ (end-to-end)          | ✓                | ✓ (vault permissions) | partial            | env vars (`op run`), SDKs |
| [**AWS Secrets Manager**](https://aws.amazon.com/secrets-manager/) | AWS managed         | AES-256 (KMS)            | ✓                       | ✓ (CloudTrail)   | ✓ (IAM policies)      | ✓ (IaC/CDK)        | SDK / env vars            |
| [**GCP Secret Manager**](https://cloud.google.com/secret-manager)  | GCP managed         | AES-256 (CMEK opt.)      | ✓                       | ✓ (Cloud Audit)  | ✓ (IAM roles)         | ✓ (IaC/Terraform)  | SDK / env vars            |
| **sesam**                                                          | git repo, no server | age / XChaCha20-Poly1305 | ✗ (no server)           | ✓ (changes only) | ✓ (groups)            | ✓                  | native                    |

### Why not just use Infisical or Vault?

If you already run Vault, or your company pays for a central tool, use it. These
tools can do a lot that sesam can't. For a small team they come with plenty costs though:

- Something has to run. Infisical needs Postgres and Redis. Vault needs a
  storage backend and must be unsealed after a restart, unless you set up
  auto-unseal. Someone has to take care of backups, upgrades and monitoring. If
  the server is down, nobody can deploy or onboard. `sesam` re-uses existing `git` related infrastructure.
- Most servers can read your secrets. They decrypt them to hand them out.
  Whoever runs the server, or breaks into it, can see them all. With SaaS,
  that's the vendor. 1Password is an exception, as it encrypts end to end.
  `sesam` only decrypts on machines that are allowed to read a secret.
- Secrets live apart from the code. A changed secret doesn't go through the pull
  request that needs it, so nobody reviews it. Code and secrets can drift apart
  and rolling back your deployment means to roll it back in Infisical as well.
  In sesam, both can change in the same commit.
- Open core. Self-hosted versions often lock features like SSO behind a paid
  license. [OpenBao](https://openbao.org) is an open fork though.

### When a central tool is the better choice

- You need dynamic secrets, like database passwords that are created per deploy
  and expire.
- Many services fetch secrets at runtime, using their cloud identity (IAM, OIDC)
  instead of a key file.
- You need to know who *read* a secret. sesam's audit log records changes.
  Reading happens offline, so sesam never sees it.
- Compliance asks for central access logs, SSO and automatic offboarding.
- You have people whose job is to run such a service.

### Using both

It doesn't have to be one or the other. Keep the source of truth in git with
sesam, where changes get reviewed. Your CI pipeline can be a sesam user of its
own (see [the FAQ](faq.md#how-do-i-reveal-secrets-in-cicd-without-a-human)).

From there it can copy secrets into your cloud secret store, or start the app
with `sesam run`. We are also thinking about an age plugin for cloud KMS. A KMS
key could then be one of the recipients, next to your users.
