package commands

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"filippo.io/age"
	"github.com/urfave/cli/v3"
	"opensesam.org/sesam/core"
	"opensesam.org/sesam/repo"
)

// HandleShow decrypts an object (audit log, secret, or user) and writes a
// human-readable form to stdout.
//
// Show deliberately does NOT go through WithRepo. It is invoked by git as a
// textconv during `git diff`, once per blob, so loading the audit log and
// building managers for every invocation is unacceptable overhead. The
// dispatch tries the cheap paths first (audit log, then secret) and only
// loads a full Repo for the last-resort user lookup.
func HandleShow(ctx context.Context, cmd *cli.Command) error {
	identityPaths := cmd.StringSlice("identity")
	object := cmd.StringArg("object")

	// Nothing to show. That is either a bare `sesam`, which the root hands to
	// show as its default command, or an explicit `sesam show`. The root's own
	// arguments tell the two apart, so each gets the help it actually asked
	// for instead of an error.
	if object == "" {
		if cmd.Root().Args().Len() == 0 {
			return cli.ShowRootCommandHelp(cmd.Root())
		}

		return cli.ShowSubcommandHelp(cmd)
	}

	ids, err := repo.LoadIdentities(ctx, identityPaths, repo.RepoOpts{
		AskpassProgram:  cmd.String("askpass"),
		AskpassRequired: askpassRequired(),
	})
	if err != nil {
		// As git's textconv (a temp file or an in-repo object), an error would
		// abort the whole git diff/log -p, e.g. in an IDE without SESAM_ID.
		if filepath.IsAbs(object) || strings.HasSuffix(object, ".sesam") || filepath.Base(object) == "log.jsonl" {
			_, err := fmt.Fprintf(os.Stdout, "<sesam: cannot decrypt: %v>\n", err)
			return err
		}
		return err
	}

	clipOpts := clipboardOptsFrom(cmd)
	clip := clipOpts.clip || clipOpts.alsoClip
	if !clip && (flagGiven(cmd, "wait") || flagGiven(cmd, "ttl")) {
		return fmt.Errorf("--wait and --ttl require --clip or --alsoclip")
	}

	var clipBuf bytes.Buffer
	var out io.Writer = os.Stdout
	switch {
	case clipOpts.alsoClip:
		out = io.MultiWriter(os.Stdout, &clipBuf)
	case clipOpts.clip:
		out = &clipBuf
	}

	// Arms the clipboard once an object was shown successfully. Without a
	// clip flag this is a no-op: `show` also runs as git's textconv driver,
	// once per blob, and must not touch the clipboard there.
	onShown := func() error {
		if !clip {
			return nil
		}
		return copyToClipboard(ctx, clipBuf.Bytes(), clipOpts)
	}

	sesamDir, err := repo.ResolveSesamDir(ctx, cmd.String("sesam-dir"), cmd.Bool("allow-no-git"))
	if err != nil {
		return err
	}

	cwd, _ := os.Getwd()
	showPath, err := toShowPath(sesamDir, cwd, object)
	if err != nil {
		if !filepath.IsAbs(object) {
			return err
		}
		// An absolute path outside the repo is git's textconv temp file.
		showPath = object
	}

	root, rootErr := os.OpenRoot(sesamDir)
	if rootErr != nil {
		return rootErr
	}
	defer func() { _ = root.Close() }()

	// Both the audit log and secrets are read through root, so an in-repo
	// path is sandbox-confined regardless of which branch handles it.
	if filepath.Base(object) == "log.jsonl" {
		ok, err := core.ShowAuditLog(root, ids, showPath, out)
		if ok {
			if err != nil {
				return err
			}
			return onShown()
		}
		return fmt.Errorf("cannot open audit log: %s", object)
	}

	ok, showErr := core.ShowSecret(root, ids, showPath, out)
	if ok {
		var noMatch *age.NoIdentityMatchError
		// Objects are what git's textconv hands over: a temp copy for one side,
		// the in-repo object for the worktree side of `git diff`.
		textconv := filepath.IsAbs(showPath) || strings.HasSuffix(showPath, ".sesam")
		if textconv && errors.As(showErr, &noMatch) {
			// textconv: an error would abort the whole git diff/log -p.
			_, err := fmt.Fprintln(out, "<sesam: not a recipient of this secret>")
			return err
		}
		if errors.As(showErr, &noMatch) {
			return fmt.Errorf("no access to %s - you are not a recipient (see »sesam status --no-access«)", object)
		}
		if showErr != nil {
			return showErr
		}
		return onShown()
	}

	// Last resort: the object might be a user name. This needs the audit
	// log + managers, so we accept the load cost only on this branch.
	return WithRepo(func(ctx context.Context, cmd *cli.Command, r *repo.Repo) error {
		ok, err := r.ShowUser(object, out)
		if ok {
			if err != nil {
				return err
			}
			return onShown()
		}

		// Unknown commands land here too, as show is the default command.
		return fmt.Errorf("»%s« is neither a command nor a secret, object or user - did you mean »sesam %s«?",
			object, cli.SuggestCommand(cmd.Root().Commands, object))
	})(ctx, cmd)
}
