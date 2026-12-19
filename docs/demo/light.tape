# Day theme: a whitened opensesam.org day sky (--sky-a) with Catppuccin Latte,
# darkened where needed for 4.5:1 contrast; green is the page's emerald. GIF
# for the README, MP4 for social posts. »task demo:landing« replaces both outputs.

Output docs/demo/demo-light.gif
Output docs/demo/demo-light.mp4

Set Theme { "name": "sesam day", "black": "#5c5f77", "red": "#d20f39", "green": "#2d6e3f", "yellow": "#9a6700", "blue": "#1e66f5", "magenta": "#8839ef", "cyan": "#147f85", "white": "#acb0be", "brightBlack": "#6c6f85", "brightRed": "#d20f39", "brightGreen": "#2d6e3f", "brightYellow": "#9a6700", "brightBlue": "#1e66f5", "brightMagenta": "#8839ef", "brightCyan": "#147f85", "brightWhite": "#bcc0cc", "background": "#f6f9fa", "foreground": "#4c4f69", "selection": "#acb0be", "cursor": "#dc8a78" }

Source docs/demo/demo.tape

# Last on purpose: an Env line ends the settings VHS applies up front. VHS
# still hands it to the shell; setup.sh picks the prompt colours from it.
Env DEMO_THEME "light"
