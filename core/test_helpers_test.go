package core

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"filippo.io/age"
	"github.com/stretchr/testify/require"
)

// revealableBy reports whether u can decrypt and reveal revealedPath from its
// sealed object independently of current access policy. A "not a recipient"
// outcome is reported as false rather than an error - the recipient-membership
// probe the user-manager tests need.
func revealableBy(t *testing.T, sesamDir string, u *testUser, kr Keyring, state *VerifiedState, revealedPath string) bool {
	t.Helper()

	root := testRoot(t, sesamDir)
	src, err := root.Open(ObjectPath(revealedPath))
	require.NoError(t, err)
	defer src.Close()

	var plaintext bytes.Buffer
	_, err = RevealStreamAndVerify(src, &plaintext, Identities{u.Identity}.AgeIdentities(), kr, state.SealerAuthorized, revealedPath)
	if err == nil {
		require.NoError(t, root.WriteFile(revealedPath, plaintext.Bytes(), 0o600))
		return true
	}

	var noMatch *age.NoIdentityMatchError
	if errors.As(err, &noMatch) {
		return false
	}

	require.NoError(t, err) // any other error is a real failure
	return false
}

// testUser holds all key material for a test user.
type testUser struct {
	Name       string
	Signer     Signer
	Identity   *Identity
	Recipient  *Recipient
	SignPubKey string // multicode-encoded
}

func newTestUser(t testing.TB, name string) *testUser {
	t.Helper()

	ageID, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}

	id := &Identity{
		Identity: ageID,
		pub:      newStringPubKey(ageID.Recipient().String()),
	}

	recp := &Recipient{
		Recipient:           ageID.Recipient(),
		comparablePublicKey: id.pub,
		Source:              KeySourceManual,
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	signer := &ed25519Signer{pub: pub, priv: priv, user: name}
	signPubKey := MulticodeEncode(pub, MhEd25519Pub)

	return &testUser{
		Name:       name,
		Signer:     signer,
		Identity:   id,
		Recipient:  recp,
		SignPubKey: signPubKey,
	}
}

func (tu *testUser) DetailUserTell(groups []string) DetailUserTell {
	return DetailUserTell{
		User:       tu.Name,
		Groups:     groups,
		PubKeys:    []UserPubKey{{Key: tu.Recipient.String(), Source: KeySourceManual}},
		SignPubKey: tu.SignPubKey,
	}
}

// testRepo creates a temp dir with all required .sesam subdirectories.
func testRepo(t testing.TB) string {
	t.Helper()
	sesamDir := t.TempDir()

	for _, dir := range []string{
		filepath.Join(sesamDir, ".sesam", "objects"),
		filepath.Join(sesamDir, ".sesam", "tmp"),
		filepath.Join(sesamDir, ".sesam", "audit"),
	} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	return sesamDir
}

// testRoot opens an os.Root on sesamDir, closed on test cleanup. It is the
// repository handle every core API takes since the path refactor.
func testRoot(t testing.TB, sesamDir string) *os.Root {
	t.Helper()
	root, err := os.OpenRoot(sesamDir)
	require.NoError(t, err)
	t.Cleanup(func() { _ = root.Close() })
	return root
}

// testRepoRoot creates a temp repo and returns it together with an open root.
func testRepoRoot(t testing.TB) (string, *os.Root) {
	t.Helper()
	sesamDir := testRepo(t)
	return sesamDir, testRoot(t, sesamDir)
}

// testKeyring creates a keyring populated with the given users.
func testKeyring(t *testing.T, users ...*testUser) *MemoryKeyring {
	t.Helper()
	kr := EmptyKeyring()
	for _, u := range users {
		require.NoError(t, kr.SetSignPubKey(u.Name, u.Signer.PublicKey()))
		mustAddRecipient(t, kr, u.Name, u.Recipient)
	}

	return kr
}

// mustAddRecipient adds a recipient and fails the test on error, discarding the
// inserted flag callers that only care about success don't need.
func mustAddRecipient(t *testing.T, kr Keyring, user string, recp *Recipient) {
	t.Helper()
	_, err := kr.AddRecipient(user, recp)
	require.NoError(t, err)
}

// initAuditLog creates a fresh audit log with the given user as admin. It opens
// a repo root (closed on cleanup) the audit log uses for its lifetime.
func initAuditLog(t testing.TB, sesamDir string, admin *testUser) *AuditLog {
	t.Helper()

	root := testRoot(t, sesamDir)
	al, err := InitAuditLog(
		root,
		admin.Signer,
		Recipients{admin.Recipient},
		admin.DetailUserTell([]string{"admin"}),
	)
	if err != nil {
		t.Fatal(err)
	}

	// Real init (InitAdminUser) writes the admin's signing key to disk via
	// GenerateSignKeyAt; mirror that so on-disk fixtures match production and
	// operations like UserRename (which moves the key file) can find it.
	persistSignKey(t, root, admin)

	return al
}

// persistSignKey writes u's signing key to disk under
// .sesam/signkeys/<user>.age, encrypted to u's own recipient — the same shape
// GenerateSignKeyAt produces during a real init/tell. It reuses u's existing key
// so the in-memory signer and the on-disk file stay consistent.
func persistSignKey(t testing.TB, root *os.Root, u *testUser) {
	t.Helper()

	signer, ok := u.Signer.(*ed25519Signer)
	require.True(t, ok, "test user signer must be *ed25519Signer")

	require.NoError(t, writeSignKeyAt(root, "", u.Name, []age.Recipient{u.Recipient.Recipient}, MulticodeEncode(signer.priv, MhEd25519Priv)))
}

// loadAuditLog loads an existing audit log using the given users' identities.
func loadAuditLog(t *testing.T, sesamDir string, users ...*testUser) *AuditLog {
	t.Helper()

	ids := make(Identities, 0, len(users))
	for _, u := range users {
		ids = append(ids, u.Identity)
	}

	al, err := LoadAuditLog(testRoot(t, sesamDir), ids)
	if err != nil {
		t.Fatal(err)
	}

	return al
}

// writeSecret creates a plaintext file at revealedPath inside the repo. It is a
// test fixture writing plaintext, so it goes straight to disk rather than
// through the repo root.
func writeSecret(t *testing.T, sesamDir, revealedPath, content string) {
	t.Helper()
	fullPath := filepath.Join(sesamDir, revealedPath)
	require.NoError(t, os.MkdirAll(filepath.Dir(fullPath), 0o700))
	require.NoError(t, os.WriteFile(fullPath, []byte(content), 0o600))
}

// testGit runs git in dir with a test committer and returns its trimmed stdout.
func testGit(t *testing.T, dir string, args ...string) string {
	t.Helper()

	base := []string{"-c", "user.name=Test", "-c", "user.email=test@test.com", "-c", "commit.gpgsign=false"}
	cmd := exec.CommandContext(context.Background(), "git", append(base, args...)...)
	cmd.Dir = dir

	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	require.NoError(t, err, "git %v: %s", args, stderr.String())

	return strings.TrimSpace(string(out))
}

// gitRemove deletes rel from the worktree and the index. Unlike `git rm` it
// leaves the emptied directory in place.
func gitRemove(t *testing.T, dir, rel string) {
	t.Helper()
	testGit(t, dir, "rm", "-q", "--cached", "--", rel)
	require.NoError(t, os.Remove(filepath.Join(dir, rel)))
}

// testGitRepo creates a temp dir initialized as a git repo with .sesam subdirs.
func testGitRepo(t *testing.T) (string, *Git) {
	t.Helper()
	sesamDir := testRepo(t)
	testGit(t, sesamDir, "init", "-q")

	repo, err := OpenGit(t.Context(), sesamDir)
	require.NoError(t, err)

	return sesamDir, repo
}

// gitCommitAll stages all files and commits them.
func testOpenGit(t *testing.T, dir string) *Git {
	t.Helper()
	g, err := OpenGit(t.Context(), dir)
	require.NoError(t, err)
	return g
}

func gitCommitAll(t *testing.T, repo *Git, msg string) {
	t.Helper()
	gitCommit(t, repo, msg)
}

// gitCommit stages all files and commits them on top of parents (HEAD when
// none are given), moving HEAD along. Returns the new commit.
func gitCommit(t *testing.T, repo *Git, msg string, parents ...string) string {
	t.Helper()
	testGit(t, repo.Root(), "add", "-A")

	if len(parents) == 0 {
		testGit(t, repo.Root(), "commit", "-q", "-m", msg)
		return testGit(t, repo.Root(), "rev-parse", "HEAD")
	}

	args := []string{"commit-tree", testGit(t, repo.Root(), "write-tree"), "-m", msg}
	for _, p := range parents {
		args = append(args, "-p", p)
	}

	hash := testGit(t, repo.Root(), args...)
	testGit(t, repo.Root(), "update-ref", "HEAD", hash)
	return hash
}

// testSecretManagerFull creates a SecretManager backed by a full audit log and verified state.
func testSecretManagerFull(t *testing.T) *SecretManager {
	t.Helper()
	sesamDir, root := testRepoRoot(t)
	admin := newTestUser(t, "admin")
	al := initAuditLog(t, sesamDir, admin)

	// Add a secret to the audit log.
	al.AddEntry(admin.Signer, newAuditEntry("admin", &DetailSecretAdd{
		RevealedPath: "secrets/test",
		AccessGroups: []string{"admin"},
	}), nil)

	al.AddEntry(admin.Signer, newAuditEntry("admin", &DetailSeal{
		RootHash:    "placeholder",
		FilesSealed: 0,
	}), nil)

	kr := EmptyKeyring()
	state := &VerifiedState{auditLog: al, keyring: kr}
	if err := verify(state); err != nil {
		t.Fatal(err)
	}

	mgr, err := BuildSecretManager(
		sesamDir,
		root,
		Identities{admin.Identity},
		admin.Signer,
		kr,
		al,
		state,
		"",
	)
	if err != nil {
		t.Fatal(err)
	}

	return mgr
}

// verified wraps plain secrets the way replay stores them.
func verified(secrets ...SecretAccess) []VerifiedSecret {
	out := make([]VerifiedSecret, len(secrets))
	for i, s := range secrets {
		out[i] = VerifiedSecret{SecretAccess: s}
	}

	return out
}
