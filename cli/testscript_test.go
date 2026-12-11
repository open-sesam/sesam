package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"filippo.io/age"
	"filippo.io/age/armor"
	"github.com/rogpeppe/go-internal/testscript"
	"opensesam.org/sesam/cli/commands"
	"opensesam.org/sesam/cli/docgen"
	"opensesam.org/sesam/repo"
)

const askpassTestPassphrase = "askpass-test-passphrase"

func TestMain(m *testing.M) {
	testscript.Main(m, map[string]func(){
		"sesam": func() {
			err := Main(context.Background(), os.Args)
			if err == nil {
				return
			}

			var runExitErr *repo.ExitError
			if errors.As(err, &runExitErr) {
				os.Exit(runExitErr.ExitCode())
			}

			// Mirror main.go: the merge drivers talk to git through exit codes,
			// so a harness that collapses them to 1 would not be testing them.
			exitErr := new(commands.ExitCodeError)
			if errors.As(err, &exitErr) {
				if exitErr.Print() {
					fmt.Fprintln(os.Stderr, exitErr.Message())
				}

				os.Exit(exitErr.Code())
			}

			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		},
		"age-plugin-sesamtest": RunMockPlugin,
	})
}

func TestWorkflows(t *testing.T) {
	t.Parallel()
	// Scripts are grouped into per-topic subdirectories under testdata/scripts;
	// each subdirectory runs as its own subtest (testscript reads a Dir
	// non-recursively) so `-run TestWorkflows/<category>` targets one group.
	setup := func(e *testscript.Env) error {
		// All auxiliary files (identities, TMPDIR) live outside the git
		// worktree ($WORK) so that sesam's worktree cleanup never touches
		// them. git uses TMPDIR for textconv temp files; if TMPDIR were
		// inside $WORK, Cleanup would delete those files mid-diff.
		idDir := e.WorkDir + ".ids"
		if err := os.MkdirAll(idDir, 0o700); err != nil {
			return err
		}
		tmpDir := e.WorkDir + ".tmp"
		if err := os.MkdirAll(tmpDir, 0o700); err != nil {
			return err
		}
		e.Setenv("TMPDIR", tmpDir)

		writeIdentity := func(name string, pq bool) (string, error) {
			var id, pub string
			if pq {
				hid, err := age.GenerateHybridIdentity()
				if err != nil {
					return "", fmt.Errorf("generate age identity: %w", err)
				}
				id, pub = hid.String(), hid.Recipient().String()
			} else {
				xid, err := age.GenerateX25519Identity()
				if err != nil {
					return "", fmt.Errorf("generate age identity: %w", err)
				}
				id, pub = xid.String(), xid.Recipient().String()
			}

			keyPath := filepath.Join(idDir, name+".age")
			if err := os.WriteFile(keyPath, []byte(id+"\n"), 0o600); err != nil {
				return "", err
			}
			e.Setenv(name+"_KEY", keyPath)
			e.Setenv(name+"_PUBKEY", pub)
			return keyPath, nil
		}

		adminKeyPath, err := writeIdentity("ADMIN", false)
		if err != nil {
			return err
		}
		if _, err := writeIdentity("BOB", false); err != nil {
			return err
		}
		// A second non-admin identity, used as an extra recipient/device
		// key in the add/remove-recipient and regen workflows.
		if _, err := writeIdentity("CAROL", false); err != nil {
			return err
		}
		// Post-quantum identities for the classic -> post-quantum switch.
		if _, err := writeIdentity("ADMIN_PQ", true); err != nil {
			return err
		}
		if _, err := writeIdentity("BOB_PQ", true); err != nil {
			return err
		}

		adminKey, err := os.ReadFile(adminKeyPath)
		if err != nil {
			return err
		}
		adminEncryptedKeyPath := filepath.Join(idDir, "ADMIN.encrypted.age")
		if err := writeEncryptedIdentity(adminEncryptedKeyPath, adminKey, askpassTestPassphrase); err != nil {
			return err
		}
		e.Setenv("ADMIN_ENCRYPTED_KEY", adminEncryptedKeyPath)

		askpassPath := filepath.Join(idDir, "askpass")
		askpassScript := fmt.Sprintf("#!/bin/sh\nprintf %%s %q\n", askpassTestPassphrase)
		if err := os.WriteFile(askpassPath, []byte(askpassScript), 0o700); err != nil {
			return err
		}
		e.Setenv("ASKPASS_HELPER", askpassPath)

		recordAskpassPath := filepath.Join(idDir, "record-askpass")
		recordAskpassScript := fmt.Sprintf("#!/bin/sh\nprintf %%s \"$1\" >\"$ASKPASS_PROMPT\"\nprintf %%s %q\n", askpassTestPassphrase)
		if err := os.WriteFile(recordAskpassPath, []byte(recordAskpassScript), 0o700); err != nil {
			return err
		}
		e.Setenv("ASKPASS_RECORD_HELPER", recordAskpassPath)

		// Plugin identity for the mock age-plugin-sesamtest binary
		// registered via TestMain. Used by plugin_workflow.txt to
		// exercise the full age plugin protocol against a fake plugin
		// instead of a real YubiKey.
		pluginKeyPath := filepath.Join(idDir, "PLUGIN.age")
		if err := os.WriteFile(pluginKeyPath, []byte(MockPluginIdentityFile()), 0o600); err != nil {
			return err
		}
		e.Setenv("PLUGIN_KEY", pluginKeyPath)
		e.Setenv("PLUGIN_PUBKEY", MockPluginRecipient())

		// Scripts run in a temp dir, so the doc generator cannot find the
		// handbook by its repo-relative default.
		handbook, err := filepath.Abs(filepath.Join("..", docgen.DefaultHandbook))
		if err != nil {
			return err
		}
		e.Setenv("HANDBOOK", handbook)

		// SESAM_ID points to admin's key so all commands run as admin by default.
		e.Setenv("SESAM_ID", filepath.Join(idDir, "ADMIN.age"))
		return nil
	}

	const root = "testdata/scripts"
	entries, err := os.ReadDir(root)
	if err != nil {
		t.Fatal(err)
	}

	ran := false
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		ran = true
		category := entry.Name()
		t.Run(category, func(t *testing.T) {
			t.Parallel()
			testscript.Run(t, testscript.Params{
				Dir:   filepath.Join(root, category),
				Setup: setup,
				Cmds: map[string]func(ts *testscript.TestScript, neg bool, args []string){
					"sesam-repo": sesamRepoCmd,
					"envsubst":   cmdEnvsubst,
					"hide-git":   cmdHideGit,
					"filemode":   cmdFileMode,
				},
				Condition: func(cond string) (bool, error) {
					if cond == "docgen" {
						return docgenEnabled, nil
					}
					return false, fmt.Errorf("unknown condition %q", cond)
				},
			})
		})
	}
	if !ran {
		t.Fatalf("no testscript categories found under %s", root)
	}
}

// cmdEnvsubst expands $VAR references inside the named files, in place.
// Txtar bodies are copied verbatim (only their names are expanded), so a
// fixture that has to carry a generated value - a real public key, say -
// needs this.
func cmdEnvsubst(ts *testscript.TestScript, neg bool, args []string) {
	if neg || len(args) == 0 {
		ts.Fatalf("usage: envsubst file...")
	}

	for _, arg := range args {
		path := ts.MkAbs(arg)

		data, err := os.ReadFile(path)
		ts.Check(err)

		expanded := os.Expand(string(data), ts.Getenv)
		ts.Check(os.WriteFile(path, []byte(expanded), 0o644))
	}
}

// cmdHideGit trims $PATH down to the directory testscript.Main put the command
// binaries in, so `git` is gone while `sesam` itself stays runnable. That is
// the "git is not installed" case.
func cmdHideGit(ts *testscript.TestScript, neg bool, args []string) {
	if neg || len(args) > 0 {
		ts.Fatalf("usage: hide-git")
	}

	for _, dir := range filepath.SplitList(ts.Getenv("PATH")) {
		if _, err := os.Stat(filepath.Join(dir, "sesam")); err != nil {
			continue
		}

		ts.Setenv("PATH", dir)
		return
	}

	ts.Fatalf("no $PATH entry holds the sesam test binary")
}

// cmdFileMode asserts the permission bits of a file, in the octal form
// sesam.yml uses: `filemode 0644 path`. Portable where `stat` is not.
func cmdFileMode(ts *testscript.TestScript, neg bool, args []string) {
	if len(args) != 2 {
		ts.Fatalf("usage: filemode <octal mode> file")
	}

	want, err := strconv.ParseUint(args[0], 8, 32)
	ts.Check(err)

	info, err := os.Stat(ts.MkAbs(args[1]))
	ts.Check(err)

	got := info.Mode().Perm()
	switch {
	case neg && uint64(got) == want:
		ts.Fatalf("%s has mode %04o, want anything else", args[1], uint32(got))
	case !neg && uint64(got) != want:
		ts.Fatalf("%s has mode %04o, want %s", args[1], uint32(got), args[0])
	}
}

func writeEncryptedIdentity(path string, plaintext []byte, passphrase string) error {
	recipient, err := age.NewScryptRecipient(passphrase)
	if err != nil {
		return err
	}
	recipient.SetWorkFactor(10)

	var buf bytes.Buffer
	armorWriter := armor.NewWriter(&buf)
	writer, err := age.Encrypt(armorWriter, recipient)
	if err != nil {
		return err
	}
	if _, err := io.Copy(writer, bytes.NewReader(plaintext)); err != nil {
		return err
	}
	if err := writer.Close(); err != nil {
		return err
	}
	if err := armorWriter.Close(); err != nil {
		return err
	}

	return os.WriteFile(path, buf.Bytes(), 0o600)
}

// sesamRepoCmd sets up the git+sesam repo nearly every script opens with:
//
//	sesam-repo [user]        (user defaults to "admin")
//
// Anything the script wants to survive sesam's aggressive clean has to live
// outside the worktree, so the fixture files named after it are moved to
// $TMPDIR and can be copied back in as $TMPDIR/<name>.
func sesamRepoCmd(ts *testscript.TestScript, neg bool, args []string) {
	if neg {
		ts.Fatalf("sesam-repo does not support negation")
	}

	user := "admin"
	fixtures := args
	if len(args) > 0 && !strings.Contains(args[0], ".") {
		user, fixtures = args[0], args[1:]
	}

	for _, name := range fixtures {
		ts.Check(os.Rename(ts.MkAbs(name), filepath.Join(ts.Getenv("TMPDIR"), name)))
	}

	ts.Check(ts.Exec("git", "init"))
	ts.Check(ts.Exec("git", "config", "user.email", "test@sesam.dev"))
	ts.Check(ts.Exec("git", "config", "user.name", "Sesam Test"))
	ts.Check(ts.Exec("sesam", "init", "--user", user, "--install-merge"))
	ts.Check(ts.Exec("git", "add", "-A"))
	ts.Check(ts.Exec("git", "commit", "-m", "init sesam"))
}
