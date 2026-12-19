# Night theme: a darkened opensesam.org night sky (--sky-b) with Catppuccin
# Mocha; overlay1 as bright black, so dimmed output stays readable. GIF for the
# README, MP4 for social posts. »task demo:landing« replaces both outputs.

Output docs/demo/demo-dark.gif
Output docs/demo/demo-dark.mp4

Set Theme { "name": "sesam night", "black": "#45475a", "red": "#f38ba8", "green": "#a6e3a1", "yellow": "#f9e2af", "blue": "#89b4fa", "magenta": "#f5c2e7", "cyan": "#94e2d5", "white": "#bac2de", "brightBlack": "#7f849c", "brightRed": "#f38ba8", "brightGreen": "#a6e3a1", "brightYellow": "#f9e2af", "brightBlue": "#89b4fa", "brightMagenta": "#f5c2e7", "brightCyan": "#94e2d5", "brightWhite": "#a6adc8", "background": "#231c35", "foreground": "#cdd6f4", "selection": "#585b70", "cursor": "#f5e0dc" }

Source docs/demo/demo.tape

# Last on purpose: an Env line ends the settings VHS applies up front. VHS
# still hands it to the shell; setup.sh picks the prompt colours from it.
Env DEMO_THEME "dark"
