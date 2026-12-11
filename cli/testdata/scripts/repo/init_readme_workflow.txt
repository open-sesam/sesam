# init creates an example README.md secret, but never adopts an existing
# README.md (it belongs to the user) and skips it with --no-readme.

exec git init
exec git config user.email test@sesam.dev
exec git config user.name 'Sesam Test'

# An existing README.md is left alone and is not turned into a secret.
mkdir own
cp own-readme.md own/README.md
exec sesam init --user admin --sesam-dir own
! stdout 'README.md as first secret'
cmp own/README.md own-readme.md
! exists own/.sesam/objects/README.md.sesam
! grep 'README.md' own/sesam.yml

# --no-readme creates none, and the empty repo is usable.
mkdir bare
exec sesam init --user admin --sesam-dir bare --no-readme
! stdout 'README.md as first secret'
! exists bare/README.md
! exists bare/.sesam/objects/README.md.sesam
cp own-readme.md bare/s
cd bare
exec sesam add s --group admin
grep '^  - path: s$' sesam.yml
exec git add -A
exec git commit -m 'add s'
exec sesam verify
cd ..

# Without either, the example secret is created as before.
mkdir fresh
exec sesam init --user admin --sesam-dir fresh
stdout 'README.md as first secret'
exists fresh/.sesam/objects/README.md.sesam
grep '^  - path: README.md$' fresh/sesam.yml

-- own-readme.md --
# My project
