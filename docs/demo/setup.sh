# Sourced by the tapes while hidden, from the repository root. Builds sesam
# from this checkout and leaves the shell in alice's vault: initialized and
# committed, with a feature branch for the merge at the end and two plaintext
# files for »sesam add«. Everything lives in a temp dir with its own $HOME.
# DEMO_THEME=light (set by light.tape) colours prompt and vim for a light theme,
# DEMO_PROMPT=simple (set by »task demo:landing«) swaps starship for a plain »$«.

if [ ! -f docs/demo/demo.tape ]; then
	echo "run from the repository root: task demo" >&2
	return 1
fi

demo_dir=$(mktemp -d)
# Build before $HOME moves, so the usual go caches are used.
go build -o "$demo_dir/bin/sesam" . || return 1

# Keep the user's own git, editor and sesam settings out of the recording.
unset XDG_CONFIG_HOME XDG_DATA_HOME XDG_STATE_HOME XDG_CACHE_HOME
unset $(compgen -e | grep '^SESAM_')
export GIT_CONFIG_NOSYSTEM=1

export STARSHIP_CONFIG="$PWD/docs/demo/starship.toml"
demo_bg=dark
if [ "${DEMO_THEME:-}" = light ]; then
	demo_bg=light
	sed 's/^palette = .*/palette = "catppuccin_latte"/' "$STARSHIP_CONFIG" >"$demo_dir/starship.toml"
	export STARSHIP_CONFIG="$demo_dir/starship.toml"
fi

export PATH="$demo_dir/bin:$PATH"
export HOME="$demo_dir/home" USER=alice
export GIT_PAGER=cat SESAM_NO_PAGER=1
export SESAM_ID="$HOME/.ssh/id_ed25519"

mkdir -p "$HOME/.ssh" "$HOME/.config/nvim"
ssh-keygen -q -t ed25519 -N '' -C alice -f "$SESAM_ID"
git config --global user.name alice
git config --global user.email alice@example.com
git config --global init.defaultBranch main

# The tape types the indentation itself, so vim (or nvim as vim) must not add
# any: nvim indents yaml by default and ignores ~/.vimrc.
cat >"$HOME/.vimrc" <<EOF
set nocompatible
syntax on
set background=$demo_bg
filetype indent off
set noautoindent nosmartindent indentexpr=
EOF
cp "$HOME/.vimrc" "$HOME/.config/nvim/init.vim"

mkdir "$HOME/sesam-demo" && cd "$HOME/sesam-demo" || return 1
git init -q
sesam init --user alice >/dev/null 2>&1
git add -A && git commit -qm 'init sesam'

# Branched off before bob joins, so both sides change the audit log.
git switch -qc feature/stripe
printf 'STRIPE_KEY=sk_live_51Hx\n' >stripe.env
sesam add stripe.env --group dev
git add -A && git commit -qm 'add stripe key'
git switch -q main

printf 'DB_PASSWORD=hunter2\nAPI_URL=https://api.example.com\n' >.env
printf 'DB_PASSWORD=pr0d-s3cr3t\n' >prod.env

if [ "${DEMO_PROMPT:-}" = simple ]; then
	# The landing page's --emerald.
	emerald='111;192;136'
	[ "$demo_bg" = light ] && emerald='45;110;63'
	PS1="\[\e[1;38;2;${emerald}m\]\$\[\e[0m\] "
else
	eval "$(starship init bash)"
fi
clear
