package commands

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/urfave/cli/v3"
	"golang.org/x/term"
	"opensesam.org/sesam/cli/manual"
)

// HandleHelp implements `sesam help [command]`.
//
// Without an argument it opens the manual the binary carries, which is the
// same page the release archives ship as sesam.1. With one it prints that
// command's help. The command overview stays at `sesam --help`.
func HandleHelp(ctx context.Context, cmd *cli.Command) error {
	if arg := cmd.Args().First(); arg != "" {
		return cli.ShowCommandHelp(ctx, cmd.Root(), arg)
	}

	return showManual(ctx, usePager(cmd))
}

// usePager reports whether output may go through a pager: only on a terminal
// and only without --no-pager.
func usePager(cmd *cli.Command) bool {
	return term.IsTerminal(int(os.Stdout.Fd())) && !cmd.Bool("no-pager")
}

// showManual hands the embedded man page to man(1), falling back to markdown
// through the pager and finally to plain stdout when interactive is false or
// there is no man.
func showManual(ctx context.Context, interactive bool) error {
	// A man that refuses the file (or is not there at all) falls through to the
	// markdown below rather than leaving the user without the manual. One the
	// user interrupted does not.
	if manPath, err := exec.LookPath("man"); err == nil && interactive {
		err := runMan(ctx, manPath, manual.Page())
		if err == nil || interrupted(ctx, err) {
			return nil
		}
	}

	return page(ctx, os.Stdout, manual.PageMarkdown(), interactive)
}

// runMan hands the rendered page to man(1). It goes through a file because man
// formats by file name and will not read roff from stdin.
func runMan(ctx context.Context, manPath string, roff []byte) error {
	dir, err := os.MkdirTemp("", "sesam-man-")
	if err != nil {
		return fmt.Errorf("create temp dir: %w", err)
	}
	defer func() { _ = os.RemoveAll(dir) }()

	path := filepath.Join(dir, "sesam.1")
	if err := os.WriteFile(path, roff, 0o600); err != nil {
		return fmt.Errorf("write man page: %w", err)
	}

	// manPath comes from LookPath and the file is one we just wrote.
	cmd := exec.CommandContext(ctx, manPath, path) //nolint:gosec
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr

	return cmd.Run()
}

// page writes text through $PAGER, or less when there is none, or straight to
// out when there is no terminal or the pager cannot be started. A pager that
// ran is left alone however it exited.
func page(ctx context.Context, out io.Writer, text string, interactive bool) error {
	if !interactive {
		_, err := io.WriteString(out, text)
		return err
	}

	fields := strings.Fields(os.Getenv("PAGER"))
	if len(fields) == 0 {
		fields = []string{"less"}
	}

	// $PAGER is the user's own setting, same as git and man treat it.
	cmd := exec.CommandContext(ctx, fields[0], fields[1:]...) //nolint:gosec
	cmd.Stdin = strings.NewReader(text)
	cmd.Stdout, cmd.Stderr = out, os.Stderr

	// Same default as git: less exits when the text fits on one screen, shows
	// colors and leaves the text on the terminal.
	if _, ok := os.LookupEnv("LESS"); !ok {
		cmd.Env = append(os.Environ(), "LESS=FRX")
	}

	err := cmd.Run()
	var exitErr *exec.ExitError
	if err == nil || ctx.Err() != nil || errors.As(err, &exitErr) {
		return nil //nolint:nilerr
	}

	_, err = io.WriteString(out, text)
	return err
}

// interrupted reports whether a child failed because the user stopped it,
// either through sesam's own signal handling or by signalling the child.
func interrupted(ctx context.Context, err error) bool {
	var exitErr *exec.ExitError
	return ctx.Err() != nil || (errors.As(err, &exitErr) && exitErr.ExitCode() == -1)
}
