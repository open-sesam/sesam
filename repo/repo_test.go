package repo

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"filippo.io/age"
	"github.com/stretchr/testify/require"
	"opensesam.org/sesam/core"
)

// --- Init / Load lifecycle -------------------------------------------------

func TestInit_Negative(t *testing.T) {
	admin := writeTestIdentity(t, "admin")

	cases := []struct {
		name    string
		user    string
		dirFn   func(t *testing.T) string
		wantErr string
	}{
		{
			name:    "invalid user name",
			user:    "not a valid name",
			dirFn:   freshGitRepo,
			wantErr: "invalid initial user",
		},
		{
			name: "already initialized",
			user: "admin",
			dirFn: func(t *testing.T) string {
				return bootstrappedDir(t, admin)
			},
			wantErr: "already has sesam",
		},
		{
			name: "not a git repo",
			user: "admin",
			dirFn: func(t *testing.T) string {
				return t.TempDir() // no `git init`
			},
			wantErr: "no git repository",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := tc.dirFn(t)
			_, err := Init(
				context.Background(),
				dir,
				[]string{admin.Path},
				RepoInitOpts{InitialUserName: tc.user},
			)
			require.Error(t, err)
			require.Contains(t, err.Error(), tc.wantErr)
		})
	}
}

// Either marker alone is a damaged repo, which hooks must still guard.
func TestIsInitialized_EitherMarker(t *testing.T) {
	cases := []struct {
		name  string
		files []string
		want  bool
	}{
		{name: "empty", want: false},
		{name: "leftover .sesam dir", files: []string{".sesam/tmp/"}, want: false},
		{name: "only audit log", files: []string{".sesam/audit/log.jsonl"}, want: true},
		{name: "only sesam.yml", files: []string{"sesam.yml"}, want: true},
		{name: "both", files: []string{".sesam/audit/log.jsonl", "sesam.yml"}, want: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := freshGitRepo(t)
			for _, f := range tc.files {
				p := filepath.Join(dir, f)
				if strings.HasSuffix(f, "/") {
					require.NoError(t, os.MkdirAll(p, 0o700))
				} else {
					require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o700))
					require.NoError(t, os.WriteFile(p, nil, 0o600))
				}
			}

			got, err := IsInitialized(t.Context(), dir)
			require.NoError(t, err)
			require.Equal(t, tc.want, got)
		})
	}
}

func TestLoad_Negative(t *testing.T) {
	admin := writeTestIdentity(t, "admin")

	cases := []struct {
		name    string
		dirFn   func(t *testing.T) string
		idPaths []string
		wantErr string
	}{
		{
			name:    "no .sesam dir",
			dirFn:   freshGitRepo,
			idPaths: []string{admin.Path},
			wantErr: "sesam directory missing",
		},
		{
			name: "no identity supplied",
			dirFn: func(t *testing.T) string {
				return bootstrappedDir(t, admin)
			},
			idPaths: nil,
			wantErr: "at least one --identity",
		},
		{
			name:    "non-existent dir",
			dirFn:   func(t *testing.T) string { return filepath.Join(t.TempDir(), "missing") },
			idPaths: []string{admin.Path},
			wantErr: "failed to access repo path",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Load(t.Context(), tc.dirFn(t), tc.idPaths, RepoOpts{})
			require.Error(t, err)
			require.Contains(t, err.Error(), tc.wantErr)
		})
	}
}

// The load-time Verify walks the whole history to check .sesam/audit/init, and
// View.Verify hands that anchor down to VerifyHistory rather than having it
// walked again. A missing anchor would cost nothing but the walk - i.e. nothing
// visible - so pin that Load actually carries one.
func TestLoad_CarriesInitCommitAnchor(t *testing.T) {
	admin := writeTestIdentity(t, "admin")
	dir := bootstrappedDir(t, admin)
	gitCommitAll(t, dir, "init sesam")

	r := reloadSesamRepo(t, dir, admin)
	require.NotEmpty(t, r.vstate.InitCommit())
}

func TestRepo_SesamDir(t *testing.T) {
	admin := writeTestIdentity(t, "admin")
	dir, r := bootstrapRepo(t, admin)

	got, err := filepath.EvalSymlinks(r.SesamDir())
	require.NoError(t, err)
	want, err := filepath.EvalSymlinks(dir)
	require.NoError(t, err)
	require.Equal(t, want, got)
}

func TestRepo_Close_Idempotent(t *testing.T) {
	admin := writeTestIdentity(t, "admin")
	_, r := bootstrapRepo(t, admin)

	require.NoError(t, r.Close(), "first close")
	require.NoError(t, r.Close(), "second close is a no-op")
}

// --- Listing ---------------------------------------------------------------

func TestRepo_ListUsersAndSecrets_AfterInit(t *testing.T) {
	admin := writeTestIdentity(t, "admin")
	_, r := bootstrapRepo(t, admin)

	users, err := r.ListUsers()
	require.NoError(t, err)
	require.Len(t, users, 1)
	require.Equal(t, "admin", users[0].Name)
	require.Contains(t, users[0].Groups, "admin")

	secrets, err := r.ListSecrets(nil)
	require.NoError(t, err)
	require.Len(t, secrets, 1, "init seeds the README.md secret")
	require.Equal(t, "README.md", secrets[0].RevealedPath)
}

// --- Whoami ----------------------------------------------------------------

func TestRepo_Whoami(t *testing.T) {
	admin := writeTestIdentity(t, "admin")
	_, r := bootstrapRepo(t, admin)

	got, err := r.Whoami()
	require.NoError(t, err)
	require.Equal(t, "admin", got)
}

func TestRepo_Whoami_UnknownIdentity(t *testing.T) {
	admin := writeTestIdentity(t, "admin")
	stranger := writeTestIdentity(t, "stranger")

	dir := bootstrappedDir(t, admin)
	r, err := Load(t.Context(), dir, []string{stranger.Path}, RepoOpts{})
	require.Error(t, err, "Load should refuse an identity that cannot decrypt the audit log")
	require.Contains(t, err.Error(), "failed to load audit log")
	require.Nil(t, r)
}

// --- Secret CRUD -----------------------------------------------------------

func TestRepo_SecretAdd_RejectsBadInputs(t *testing.T) {
	admin := writeTestIdentity(t, "admin")
	_, r := bootstrapRepo(t, admin)

	cases := []struct {
		name    string
		paths   []string
		groups  []string
		wantErr string
	}{
		{
			name:    "no paths",
			paths:   nil,
			groups:  []string{"admin"},
			wantErr: "missing secret path",
		},
		// Note: empty groups is intentionally NOT a bad input - it means
		// "admin only" (see TestSecretAddEmptyGroups).
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := r.Update(func(s *Stage) error { return s.SecretAdd(t.Context(), tc.paths, tc.groups, 0, nil, false, false) })
			require.Error(t, err)
			require.Contains(t, err.Error(), tc.wantErr)
		})
	}
}

func TestRepo_SecretAddRemove_RoundTrip(t *testing.T) {
	admin := writeTestIdentity(t, "admin")
	dir, r := bootstrapRepo(t, admin)

	plaintext := filepath.Join(dir, "secrets", "api.token")
	require.NoError(t, os.MkdirAll(filepath.Dir(plaintext), 0o700))
	require.NoError(t, os.WriteFile(plaintext, []byte("hunter2\n"), 0o600))

	require.NoError(t, r.Update(func(s *Stage) error {
		return s.SecretAdd(t.Context(), []string{"secrets/api.token"}, []string{"admin"}, 0, nil, false, false)
	}))

	secrets, err := r.ListSecrets(nil)
	require.NoError(t, err)
	require.Len(t, secrets, 2, "README.md (from init) + the newly added secret")

	var paths []string
	for _, s := range secrets {
		paths = append(paths, s.RevealedPath)
	}
	require.Contains(t, paths, "secrets/api.token")

	require.NoError(t, r.Update(func(s *Stage) error { return s.SecretRemove([]string{"secrets/api.token"}) }))
	secrets, err = r.ListSecrets(nil)
	require.NoError(t, err)
	require.Len(t, secrets, 1, "only README.md remains")
	require.Equal(t, "README.md", secrets[0].RevealedPath)
}

func TestRepo_SecretRemove_RejectsEmpty(t *testing.T) {
	admin := writeTestIdentity(t, "admin")
	_, r := bootstrapRepo(t, admin)

	err := r.Update(func(s *Stage) error { return s.SecretRemove(nil) })
	require.Error(t, err)
	require.Contains(t, err.Error(), "missing secret path")
}

// --- User management ------------------------------------------------------

func TestRepo_UserTell_AddsUserAndReSeals(t *testing.T) {
	admin := writeTestIdentity(t, "admin")
	bob := writeTestIdentity(t, "bob")

	_, r := bootstrapRepo(t, admin)

	err := r.Update(func(s *Stage) error {
		return s.UserTell(context.Background(), bob.Name, []string{bob.Recipient}, []string{"developers"}, false)
	})
	require.NoError(t, err)

	users, err := r.ListUsers()
	require.NoError(t, err)
	names := make([]string, 0, len(users))
	for _, u := range users {
		names = append(names, u.Name)
	}
	require.ElementsMatch(t, []string{"admin", "bob"}, names)
}

// Telling an existing user updates them instead of failing: --group replaces,
// --group-add merges, and any new recipient is added to the account.
func TestRepo_UserTell_UpsertExisting(t *testing.T) {
	admin := writeTestIdentity(t, "admin")
	bob := writeTestIdentity(t, "bob")
	bobKey2 := writeTestIdentity(t, "bob-second-device")

	_, r := bootstrapRepo(t, admin)

	findUser := func(name string) UserInfo {
		users, err := r.ListUsers()
		require.NoError(t, err)
		for _, u := range users {
			if u.Name == name {
				return u
			}
		}
		t.Fatalf("user %q not found", name)
		return UserInfo{}
	}

	// Create bob as a dev with a single recipient.
	require.NoError(t, r.Update(func(s *Stage) error {
		return s.UserTell(context.Background(), "bob", []string{bob.Recipient}, []string{"dev"}, false)
	}))
	require.ElementsMatch(t, []string{"dev"}, findUser("bob").Groups)
	require.Len(t, findUser("bob").Recps, 1)

	// Re-tell with --group ops (replace) and no recipient: groups become [ops].
	require.NoError(t, r.Update(func(s *Stage) error {
		return s.UserTell(context.Background(), "bob", nil, []string{"ops"}, false)
	}))
	require.ElementsMatch(t, []string{"ops"}, findUser("bob").Groups)
	require.Len(t, findUser("bob").Recps, 1, "no recipient given must not change the key set")

	// Re-tell additive with a fresh recipient: dev comes back and the key is added.
	require.NoError(t, r.Update(func(s *Stage) error {
		return s.UserTell(context.Background(), "bob", []string{bobKey2.Recipient}, []string{"dev"}, true)
	}))
	require.ElementsMatch(t, []string{"ops", "dev"}, findUser("bob").Groups)
	require.Len(t, findUser("bob").Recps, 2, "additive tell must add the new recipient")

	// Recipient-only update: no group flag leaves the membership untouched.
	bobKey3 := writeTestIdentity(t, "bob-third-device")
	require.NoError(t, r.Update(func(s *Stage) error {
		return s.UserTell(context.Background(), "bob", []string{bobKey3.Recipient}, nil, false)
	}))
	require.ElementsMatch(t, []string{"ops", "dev"}, findUser("bob").Groups, "recipient-only tell must not touch groups")
	require.Len(t, findUser("bob").Recps, 3)

	// Neither groups nor recipients on an existing user is a silent no-op.
	require.NoError(t, r.Update(func(s *Stage) error {
		return s.UserTell(context.Background(), "bob", nil, nil, false)
	}))
	require.ElementsMatch(t, []string{"ops", "dev"}, findUser("bob").Groups)
	require.Len(t, findUser("bob").Recps, 3)
}

// A brand-new user must be given at least one group; creating one with an
// empty group set is rejected and leaves no trace of the user.
func TestRepo_UserTell_NewUserWithoutGroupsRejected(t *testing.T) {
	admin := writeTestIdentity(t, "admin")
	bob := writeTestIdentity(t, "bob")

	_, r := bootstrapRepo(t, admin)

	err := r.Update(func(s *Stage) error {
		return s.UserTell(context.Background(), "bob", []string{bob.Recipient}, nil, false)
	})
	require.ErrorContains(t, err, "at least one group")

	users, err := r.ListUsers()
	require.NoError(t, err)
	for _, u := range users {
		require.NotEqual(t, "bob", u.Name, "rejected user must not be created")
	}
}

func TestRepo_UserKill_RemovesUser(t *testing.T) {
	admin := writeTestIdentity(t, "admin")
	bob := writeTestIdentity(t, "bob")

	_, r := bootstrapRepo(t, admin)
	require.NoError(t, r.Update(func(s *Stage) error {
		return s.UserTell(context.Background(), bob.Name, []string{bob.Recipient}, []string{"developers"}, false)
	}))

	require.NoError(t, r.Update(func(s *Stage) error { return s.UserKill(bob.Name) }))

	users, err := r.ListUsers()
	require.NoError(t, err)
	require.Len(t, users, 1)
	require.Equal(t, "admin", users[0].Name)
}

// --- ShowUser --------------------------------------------------------------

func TestRepo_ShowUser(t *testing.T) {
	admin := writeTestIdentity(t, "admin")
	_, r := bootstrapRepo(t, admin)

	cases := []struct {
		name   string
		target string
		wantOk bool
		check  func(t *testing.T, payload string)
	}{
		{
			name:   "existing user",
			target: "admin",
			wantOk: true,
			check: func(t *testing.T, payload string) {
				var got map[string]any
				require.NoError(t, json.Unmarshal([]byte(payload), &got))
				require.Equal(t, "admin", got["name"])
			},
		},
		{
			name:   "unknown user",
			target: "nobody",
			wantOk: false,
			check:  func(t *testing.T, payload string) { require.Empty(t, payload) },
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			ok, err := r.ShowUser(tc.target, &buf)
			require.NoError(t, err)
			require.Equal(t, tc.wantOk, ok)
			tc.check(t, buf.String())
		})
	}
}

// --- Verify ----------------------------------------------------------------

func TestRepo_Verify_IntegrityOK(t *testing.T) {
	admin := writeTestIdentity(t, "admin")
	_, r := bootstrapRepo(t, admin)

	report, err := r.Verify(context.Background(), VerifyOptions{Integrity: true})
	require.NoError(t, err)
	// A clean repo produces no integrity errors, so the report is dropped to
	// nil (omitted from JSON). OK() still reports success.
	require.Nil(t, report.Integrity, "empty integrity report is omitted")
	require.True(t, report.OK())
}

func TestRepo_Verify_SignKey(t *testing.T) {
	for _, tc := range []struct {
		name     string
		replace  bool
		wantFail string
	}{
		{"matching key file", false, ""},
		{"replaced key file", true, "does not hold the sign key"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			admin := writeTestIdentity(t, "admin")
			dir := bootstrappedDir(t, admin)

			if tc.replace {
				// Someone with push access swaps in their own key, encrypted
				// to admin so it still decrypts.
				root, err := os.OpenRoot(dir)
				require.NoError(t, err)
				defer func() { _ = root.Close() }()
				recp, err := age.ParseX25519Recipient(admin.Recipient)
				require.NoError(t, err)
				_, err = core.GenerateSignKeyAt(root, "", admin.Name, []age.Recipient{recp})
				require.NoError(t, err)
			}

			// Load no longer unlocks the key, so only the SignKey check sees it.
			r := reloadSesamRepo(t, dir, admin)
			report, err := r.Verify(t.Context(), VerifyOptions{SignKey: true})
			require.NoError(t, err)

			if tc.wantFail == "" {
				require.NoError(t, report.SignKeyError)
				require.True(t, report.OK())
				return
			}
			require.ErrorContains(t, report.SignKeyError, tc.wantFail)
			require.False(t, report.OK())
		})
	}
}

func TestRepo_Verify_NoChecksMeansOK(t *testing.T) {
	admin := writeTestIdentity(t, "admin")
	_, r := bootstrapRepo(t, admin)

	report, err := r.Verify(context.Background(), VerifyOptions{})
	require.NoError(t, err)
	require.Nil(t, report.Integrity, "no checks requested → no Integrity report")
	require.True(t, report.OK())
}

// TestRepo_Verify_ConfigFlagsCommittedChange covers the gap "invalid modified
// config" left open: apply refuses a step that arrived already committed
// (see docs/src/design.md), but nothing previously told someone who only runs
// verify that sesam.yml has one sitting there, ready to be applied.
func TestRepo_Verify_ConfigFlagsCommittedChange(t *testing.T) {
	admin := writeTestIdentity(t, "admin")
	bob := writeTestIdentity(t, "bob")
	dir, r := bootstrapRepo(t, admin)

	gitCommitAll(t, dir, "init sesam")
	writeMainConfig(t, dir, declareBob(admin, bob))
	gitCommitAll(t, dir, "add bob")

	report, err := r.Verify(context.Background(), VerifyOptions{Config: true})
	require.NoError(t, err)
	require.False(t, report.OK())
	require.Equal(t, []core.Operation{core.OpUserTell}, opsOf(report.CommittedConfigChanges))

	// Verify only observes - nothing was actually applied.
	_, exists := r.vstate.UserExists("bob")
	require.False(t, exists)
}

// TestRepo_Verify_ConfigFlagNoOpBeforeAnyCommit mirrors apply's own rule:
// before the first commit nothing can have arrived committed.
func TestRepo_Verify_ConfigFlagNoOpBeforeAnyCommit(t *testing.T) {
	admin := writeTestIdentity(t, "admin")
	bob := writeTestIdentity(t, "bob")
	dir, r := bootstrapRepo(t, admin)

	writeMainConfig(t, dir, declareBob(admin, bob))

	report, err := r.Verify(context.Background(), VerifyOptions{Config: true})
	require.NoError(t, err)
	require.True(t, report.OK())
	require.Empty(t, report.CommittedConfigChanges)
}

func TestVerifyReport_OK(t *testing.T) {
	cases := []struct {
		name string
		rep  *VerifyReport
		want bool
	}{
		{"nil report is OK", nil, true},
		{"empty report is OK", &VerifyReport{}, true},
		// We can't easily construct a failing IntegrityReport from outside
		// core, but we can at least cover the nil/empty arms here.
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, tc.rep.OK())
		})
	}
}

// --- Seal / Reveal / DeleteRevealed ---------------------------------------

func TestRepo_SealReveal_RoundTrip(t *testing.T) {
	admin := writeTestIdentity(t, "admin")
	dir, r := bootstrapRepo(t, admin)

	revealed := filepath.Join(dir, "README.md")
	original, err := os.ReadFile(revealed)
	require.NoError(t, err)

	require.NoError(t, os.Remove(revealed))
	require.False(t, fileExists(t, revealed), "plaintext removed before reveal")

	_, err = r.RevealAll(t.Context(), true)
	require.NoError(t, err)
	got, err := os.ReadFile(revealed)
	require.NoError(t, err)
	require.Equal(t, original, got, "Reveal restores the original plaintext")

	require.NoError(t, r.Update(func(s *Stage) error { _, err := s.Seal(t.Context(), SealOpts{All: true}); return err }), "Seal on an already-sealed tree is a no-op")
}

// --- Clean (method dispatch) ----------------------------------------------

func TestRepo_Clean_SoftRemovesOnlyTrackedRevealed(t *testing.T) {
	admin := writeTestIdentity(t, "admin")
	dir, r := bootstrapRepo(t, admin)

	revealed := filepath.Join(dir, "README.md")
	require.True(t, fileExists(t, revealed))

	leaked := filepath.Join(dir, "leaked.txt")
	require.NoError(t, os.WriteFile(leaked, []byte("noise"), 0o600))

	_, err := r.Clean(context.Background(), CleanOpts{Aggressive: false})
	require.NoError(t, err)
	require.False(t, fileExists(t, revealed), "known revealed plaintext is removed")
	require.True(t, fileExists(t, leaked), "untracked unknown file survives soft clean")
}

func TestRepo_Clean_AggressiveAlsoWipesUnknownUntracked(t *testing.T) {
	admin := writeTestIdentity(t, "admin")
	dir, r := bootstrapRepo(t, admin)

	leaked := filepath.Join(dir, "leaked.txt")
	require.NoError(t, os.WriteFile(leaked, []byte("noise"), 0o600))

	_, err := r.Clean(context.Background(), CleanOpts{Aggressive: true})
	require.NoError(t, err)
	require.False(t, fileExists(t, leaked), "aggressive walks the worktree index")
}

// --- LoadIdentities / ResolveSesamDir (cheap helpers) ----------------------

func TestLoadIdentities_RequiresAtLeastOnePath(t *testing.T) {
	_, err := LoadIdentities(t.Context(), nil, RepoOpts{})
	require.Error(t, err)
	require.Contains(t, err.Error(), "at least one --identity")
}

func TestLoadIdentities_RoundTrip(t *testing.T) {
	admin := writeTestIdentity(t, "admin")

	ids, err := LoadIdentities(t.Context(), []string{admin.Path}, RepoOpts{})
	require.NoError(t, err)
	require.Len(t, ids, 1)
	require.Equal(t, []string{admin.Recipient}, ids.RecipientStrings())
}

func TestResolveSesamDir(t *testing.T) {
	admin := writeTestIdentity(t, "admin")
	dir, _ := bootstrapRepo(t, admin)

	subdir := filepath.Join(dir, "deep", "nested")
	require.NoError(t, os.MkdirAll(subdir, 0o700))

	cases := []struct {
		name string
		in   string
	}{
		{"worktree root", dir},
		{"nested subdir walks upward", subdir},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ResolveSesamDir(t.Context(), tc.in, false)
			require.NoError(t, err)
			gotResolved, err := filepath.EvalSymlinks(got)
			require.NoError(t, err)
			wantResolved, err := filepath.EvalSymlinks(dir)
			require.NoError(t, err)
			require.Equal(t, wantResolved, gotResolved)
		})
	}
}

func TestLoad_NoGit(t *testing.T) {
	admin := writeTestIdentity(t, "admin")
	// A copy, as OpenGit caches the handle of the original dir.
	dir := t.TempDir()
	require.NoError(t, os.CopyFS(dir, os.DirFS(bootstrappedDir(t, admin))))
	require.NoError(t, os.RemoveAll(filepath.Join(dir, ".git")))

	_, err := ResolveSesamDir(t.Context(), dir, false)
	require.ErrorIs(t, err, ErrNoGit)
	_, err = Load(t.Context(), dir, []string{admin.Path}, RepoOpts{})
	require.ErrorIs(t, err, ErrNoGit)

	subdir := filepath.Join(dir, "deep")
	require.NoError(t, os.MkdirAll(subdir, 0o700))
	got, err := ResolveSesamDir(t.Context(), subdir, true)
	require.NoError(t, err)
	require.Equal(t, dir, got)

	r, err := Load(t.Context(), dir, []string{admin.Path}, RepoOpts{AllowNoGit: true})
	require.NoError(t, err)
	t.Cleanup(func() { _ = r.Close() })
	require.False(t, r.HasGit())

	_, err = r.SyncStates(t.Context(), SyncOpts{})
	require.ErrorIs(t, err, ErrNoGit)

	report, err := r.Verify(t.Context(), VerifyOptions{Integrity: true, History: true})
	require.NoError(t, err)
	require.Nil(t, report.Integrity)
	require.ErrorIs(t, report.HistoryError, ErrNoGit)
}

// --- RepoOpts helpers ------------------------------------------------------

func TestRepoOpts_LockTimeoutDefault(t *testing.T) {
	require.Equal(t, defaultLockTimeout, RepoOpts{}.lockTimeout())
	require.Equal(t, defaultLockTimeout, RepoOpts{LockTimeout: 0}.lockTimeout())
	require.Equal(t, defaultLockTimeout, RepoOpts{LockTimeout: -1}.lockTimeout())

	const custom = 7 * 1_000_000_000 // 7s as time.Duration
	require.EqualValues(t, custom, RepoOpts{LockTimeout: custom}.lockTimeout())
}

func TestRepoOpts_PluginUI(t *testing.T) {
	require.NotNil(t, RepoOpts{}.pluginUI(), "non-interactive default")
	require.NotNil(t, RepoOpts{Interactive: true}.pluginUI(), "interactive variant")
}

func TestRepoOpts_AskpassRequired(t *testing.T) {
	require.Equal(t, "prefer", RepoOpts{}.askpassRequired())
	require.Equal(t, "prefer", RepoOpts{AskpassRequired: "invalid"}.askpassRequired())
	require.Equal(t, "prefer", RepoOpts{AskpassRequired: "prefer"}.askpassRequired())
	require.Equal(t, "force", RepoOpts{AskpassRequired: "force"}.askpassRequired())
	require.Equal(t, "never", RepoOpts{AskpassRequired: "never"}.askpassRequired())
}

// --- Status ----------------------------------------------------------------

// writeRepoFile writes content to dir/rel, creating parent dirs as needed.
func writeRepoFile(t *testing.T, dir, rel, content string) {
	t.Helper()
	full := filepath.Join(dir, rel)
	require.NoError(t, os.MkdirAll(filepath.Dir(full), 0o700))
	require.NoError(t, os.WriteFile(full, []byte(content), 0o600))
}

// statusStates runs Status and collapses the report into a path->state map so
// tests can assert on the specific secrets they created (ignoring the
// bootstrap README.md and any other entries).
func statusStates(t *testing.T, r *Repo, opts StatusOpts) map[string]SecretState {
	t.Helper()
	st, err := r.Status(t.Context(), opts)
	require.NoError(t, err)

	out := make(map[string]SecretState, len(st.Files))
	for _, f := range st.Files {
		out[f.RevealedPath] = f.State
	}
	return out
}

func TestRepoStatusStates(t *testing.T) {
	admin := writeTestIdentity(t, "admin")
	dir, r := bootstrapRepo(t, admin)

	add := func(rel, content string) {
		t.Helper()
		writeRepoFile(t, dir, rel, content)
		require.NoError(t, r.Update(func(s *Stage) error {
			return s.SecretAdd(t.Context(), []string{rel}, []string{"admin"}, 0, nil, false, false)
		}))
	}

	add("secrets/same", "identical")
	add("secrets/diff", "original")
	add("secrets/unrevealed", "gone-soon")
	add("secrets/unsealed", "seal-removed")
	add("secrets/mode", "chmodded")

	// Add only records the audit entry; seal writes the ciphertext objects.
	require.NoError(t, r.Update(func(s *Stage) error { _, err := s.Seal(t.Context(), SealOpts{All: true}); return err }))
	require.NoError(t, r.Close())

	// Reload so the runtime user (whoami) is resolved - Status needs it to
	// evaluate access, and Init alone does not populate it.
	r = reloadSesamRepo(t, dir, admin)

	// diff: change the revealed plaintext without re-sealing.
	writeRepoFile(t, dir, "secrets/diff", "changed!")
	// unrevealed: drop the revealed plaintext (sealed object stays).
	require.NoError(t, os.Remove(filepath.Join(dir, "secrets/unrevealed")))
	// unsealed: drop the sealed object (revealed plaintext stays).
	require.NoError(t, os.Remove(filepath.Join(dir, r.secret.SealedPath("secrets/unsealed"))))
	// unmanaged: an untracked file sesam does not know about.
	writeRepoFile(t, dir, "loose.txt", "junk")
	// mode: same content, permissions other than the recorded 0600.
	require.NoError(t, os.Chmod(filepath.Join(dir, "secrets/mode"), 0o644))

	t.Run("each state is classified", func(t *testing.T) {
		m := statusStates(t, r, StatusOpts{})
		require.Equal(t, SecretStateInSync, m["secrets/same"])
		require.Equal(t, SecretStateNotInSync, m["secrets/diff"])
		require.Equal(t, SecretStateNoRevealedPath, m["secrets/unrevealed"])
		require.Equal(t, SecretStateNoSealedPath, m["secrets/unsealed"])
		require.Equal(t, SecretStateUnmanaged, m["loose.txt"])
		require.Equal(t, SecretStateFileModeChanged, m["secrets/mode"])

		// The repo lock is a sibling of .sesam at the worktree root but is
		// sesam-internal infra, not an unmanaged worktree file.
		_, hasLock := m[".sesam.lock"]
		require.False(t, hasLock, "the repo lock must not be reported as unmanaged")
	})

	t.Run("ignore-unmanaged drops loose files but keeps secrets", func(t *testing.T) {
		m := statusStates(t, r, StatusOpts{IgnoreUnmanaged: true})
		_, ok := m["loose.txt"]
		require.False(t, ok, "unmanaged file must not appear")
		require.Equal(t, SecretStateInSync, m["secrets/same"])
	})
}

// A recipient change (a user told into a secret's group) makes the secret
// drift even though its plaintext is untouched: it must be re-sealed to add the
// new recipient. Status compares the recipient set, so it must surface this -
// and not as an edit, which reveal would then keep and clean would spare.
func TestRepoStatusRecipientDrift(t *testing.T) {
	admin := writeTestIdentity(t, "admin")
	bob := writeTestIdentity(t, "bob")
	dir, r := bootstrapRepo(t, admin)

	writeRepoFile(t, dir, "secrets/dev", "dev-content")
	require.NoError(t, r.Update(func(s *Stage) error {
		return s.SecretAdd(t.Context(), []string{"secrets/dev"}, []string{"dev"}, 0, nil, false, false)
	}))
	require.NoError(t, r.Update(func(s *Stage) error { _, err := s.Seal(t.Context(), SealOpts{All: true}); return err }))
	require.Equal(t, SecretStateInSync, statusStates(t, r, StatusOpts{})["secrets/dev"])

	// Tell bob into "dev" but do not seal: the recipient set now differs from
	// the sealed object, though the plaintext is identical.
	require.NoError(t, r.Update(func(s *Stage) error {
		return s.UserTell(context.Background(), bob.Name, []string{bob.Recipient}, []string{"dev"}, false)
	}))

	require.Equal(t, SecretStateRecipientsChanged, statusStates(t, r, StatusOpts{})["secrets/dev"],
		"a user added to the group must show the secret as needing a reseal")
}

// A user without access to a secret must see it reported as no-access, and
// Status must not try to decrypt it (the user is not a recipient).
func TestRepoStatusUserHasNoAccess(t *testing.T) {
	admin := writeTestIdentity(t, "admin")
	bob := writeTestIdentity(t, "bob")
	dir, r := bootstrapRepo(t, admin)

	// A secret in a group bob will never belong to.
	writeRepoFile(t, dir, "secrets/ops", "ops-only")
	require.NoError(t, r.Update(func(s *Stage) error {
		return s.SecretAdd(t.Context(), []string{"secrets/ops"}, []string{"ops"}, 0, nil, false, false)
	}))

	// Tell bob, but only into "dev" - he has no access to the "ops" secret.
	require.NoError(t, r.Update(func(s *Stage) error {
		return s.UserTell(context.Background(), "bob", []string{bob.Recipient}, []string{"dev"}, false)
	}))
	require.NoError(t, r.Close())

	rb := reloadSesamRepo(t, dir, bob)
	m := statusStates(t, rb, StatusOpts{})
	require.Equal(t, SecretStateUserHasNoAccess, m["secrets/ops"])
}

// With WriteDiffDirs the diff dir must hold the decrypted *sealed* content
// under sealed/ and the working-tree plaintext under revealed/, mirroring the
// secret's revealed path, so `git diff --no-index sealed revealed` works.
func TestRepoStatusDiffDir(t *testing.T) {
	admin := writeTestIdentity(t, "admin")
	dir, r := bootstrapRepo(t, admin)

	writeRepoFile(t, dir, "secrets/diff", "v1-sealed")
	require.NoError(t, r.Update(func(s *Stage) error {
		return s.SecretAdd(t.Context(), []string{"secrets/diff"}, []string{"admin"}, 0, nil, false, false)
	}))
	require.NoError(t, r.Update(func(s *Stage) error { _, err := s.Seal(t.Context(), SealOpts{All: true}); return err }))
	require.NoError(t, r.Close())

	// Reload so whoami is resolved (Init does not set it).
	r = reloadSesamRepo(t, dir, admin)

	// Modify the working copy so sealed and revealed differ.
	writeRepoFile(t, dir, "secrets/diff", "v2-working")

	st, err := r.Status(t.Context(), StatusOpts{WriteDiffDirs: true})
	require.NoError(t, err)
	require.NotEmpty(t, st.DiffDir)
	t.Cleanup(func() { _ = os.RemoveAll(st.DiffDir) })

	sealed, err := os.ReadFile(filepath.Join(st.DiffDir, "sealed", "secrets/diff"))
	require.NoError(t, err)
	require.Equal(t, "v1-sealed", string(sealed), "sealed/ holds the decrypted sealed content")

	revealed, err := os.ReadFile(filepath.Join(st.DiffDir, "revealed", "secrets/diff"))
	require.NoError(t, err)
	require.Equal(t, "v2-working", string(revealed), "revealed/ holds the working-tree plaintext")
}
