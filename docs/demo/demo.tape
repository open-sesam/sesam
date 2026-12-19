# The sesam demo: shared settings, hidden setup and all scenes. Not rendered
# on its own - dark.tape and light.tape add outputs and colours and »Source«
# this file. Render from the repository root with »task demo«, see its tasks
# for picking one theme or the landing page variant (plain »$« prompt).
#
# Needs: vhs, ffmpeg, go, git >= 2.54, starship, vim, ssh-keygen
# and the font "JetBrainsMono Nerd Font". »sesam tell -k github:bob« fetches the
# keys of the real GitHub user bob, so rendering needs network access.

Require go
Require git
Require starship
Require vim
Require ssh-keygen

Set Shell "bash"
Set FontFamily "JetBrainsMono Nerd Font"
# 108 columns, so the merge notes mostly fit on one line each.
Set FontSize 22
Set Width 1500
Set Height 760
Set Padding 28
Set TypingSpeed 45ms
# The starship prompt or the landing page's plain one.
Set WaitPattern /[❯$]\s*$/
Set WaitTimeout 3m

Hide
Type "source docs/demo/setup.sh"
Enter
Wait
Show
Sleep 500ms

# Onboarding: bob's keys come from his GitHub account.
Type "sesam tell -k github:bob --group dev"
Sleep 300ms
Enter
Wait
Sleep 1.5s

# Two access levels: .env for the dev group (bob), prod.env for admins only.
Type "sesam add .env --group dev"
Enter
Wait
Type "sesam add prod.env --group admin"
Enter
Wait
Sleep 500ms
Type "sesam ls"
Enter
Wait
Sleep 3s

Type 'git add -A && git commit -qm "onboard bob"'
Enter
Wait
Sleep 1.5s
Ctrl+L

# Declarative: give dev access to prod.env in sesam.yml, check and apply.
Type "# or declaratively: edit sesam.yml, review, apply"
Sleep 500ms
Enter
Wait
Type "vim sesam.yml"
Enter
Sleep 1.2s
Type "/prod.env"
Enter
Sleep 600ms
Type "o"
Type "    access:"
Enter
Type "      - dev"
Sleep 800ms
Escape
Type ":x"
Sleep 300ms
Enter
Wait
Type "sesam config diff"
Enter
Wait
Sleep 3s
Type "sesam apply"
Enter
Wait
Sleep 1.5s
Ctrl+L

# A plain edit: status shows it, the pre-commit hook seals it.
Type "# secrets are plain files here, the commit hook encrypts them"
Sleep 500ms
Enter
Wait
Type 'echo "REDIS_PASSWORD=0pen-s3sam" >> .env'
Enter
Wait
Type "sesam status"
Enter
Wait
Sleep 2s
Type 'git commit -qam "prod access for dev, redis password"'
Enter
Wait
Sleep 1s
Ctrl+L

# git shows the decrypted change of the encrypted object.
Type "# git stores them encrypted but diffs them in plain text"
Sleep 500ms
Enter
Wait
Type "git show -- .sesam/objects"
Enter
Wait
Sleep 3.5s
Ctrl+L

# The branch predates bob, so both sides changed the audit log.
Type "# both branches changed the audit log, sesam can merge it with a hook"
Sleep 500ms
Enter
Wait
Type "git merge feature/stripe"
Enter
Wait
Sleep 3s
Type "git commit --no-edit"
Enter
Wait
Sleep 1s
Ctrl+L

Type "sesam log"
Enter
Wait
Sleep 4s

Type "# opensesam.org - give it a try!" 
Sleep 3s

# Not recorded: drop setup.sh's temp dir (a sesam build and the demo vault).
# Ctrl+C first, the comment above is still on the prompt line.
Hide
Ctrl+C
Type 'cd / && rm -rf "$demo_dir"'
Enter
Wait
