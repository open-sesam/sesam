package core

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"filippo.io/age"
	"github.com/stretchr/testify/require"
)

// countingIdentity counts how often it is asked to unwrap a header.
type countingIdentity struct {
	age.Identity
	unwraps int
}

func (c *countingIdentity) Unwrap(stanzas []*age.Stanza) ([]byte, error) {
	c.unwraps++
	return c.Identity.Unwrap(stanzas)
}

func testSecretManager(t *testing.T) *SecretManager {
	t.Helper()
	sesamDir := testRepo(t)
	user := newTestUser(t, "testuser")
	kr := testKeyring(t, user)

	state := &VerifiedState{
		Users: []VerifiedUser{{
			Name:   user.Name,
			Groups: []string{"admin"},
		}},
	}
	state.BuildIndexes()

	return &SecretManager{
		SesamDir:   sesamDir,
		root:       testRoot(t, sesamDir),
		Identities: Identities{user.Identity},
		Signer:     user.Signer,
		Keyring:    kr,
		State:      state,
	}
}

// testSecret writes a plaintext file and registers it in the verified state
// so reveal-time authorization checks pass for the default test user (admin).
// It returns the revealed path, which seal/reveal helpers take directly.
func testSecret(t *testing.T, mgr *SecretManager, path, content string) string {
	t.Helper()
	writeSecret(t, mgr.SesamDir, path, content)

	if mgr.State != nil {
		mgr.State.addSecret(VerifiedSecret{SecretAccess: SecretAccess{
			RevealedPath: path,
			AccessGroups: []string{"admin"},
		}})
	}

	return path
}

func TestSealAndReveal(t *testing.T) {
	mgr := testSecretManager(t)
	path := testSecret(t, mgr, "secrets/db_password", "super-secret-password-123")

	sig, err := sealSecret(mgr, path, mgr.recipientsFor(path), mgr.cryptPath(path), "testuser")
	require.NoError(t, err)
	require.Equal(t, "secrets/db_password", sig.RevealedPath)
	require.Equal(t, "testuser", sig.SealedBy)
	require.NotEmpty(t, sig.CipherTextHash)
	require.NotEmpty(t, sig.Signature)

	// Check file was created.
	require.FileExists(t, filepath.Join(mgr.SesamDir, mgr.cryptPath("secrets/db_password")))

	// Remove plaintext, then reveal and compare.
	plainPath := filepath.Join(mgr.SesamDir, "secrets/db_password")
	os.Remove(plainPath)

	require.NoError(t, revealSecret(mgr, path))

	got, _ := os.ReadFile(plainPath)
	require.Equal(t, "super-secret-password-123", string(got))
}

// TestSealWritesBlake3Footer pins that new seals use BLAKE3 and the current
// footer format version, and that the algorithm lives in the multihash prefix.
func TestSealWritesBlake3Footer(t *testing.T) {
	mgr := testSecretManager(t)
	path := testSecret(t, mgr, "secrets/pw", "super-secret-value")

	sig, err := sealSecret(mgr, path, mgr.recipientsFor(path), mgr.cryptPath(path), "testuser")
	require.NoError(t, err)
	require.Equal(t, footerFormatVersion, sig.Version)

	for _, stored := range []string{sig.CipherTextHash, sig.HMACContentHash, sig.RecipientsHash} {
		_, code, err := multicodeDecode(stored)
		require.NoError(t, err)
		require.Equal(t, uint64(MhBlake3), code)
	}
}

// TestVerifyLegacySHA3Object proves an object sealed with the pre-BLAKE3
// SHA3-256 format still verifies: the read path picks the algorithm from the
// stored hash prefix, so no re-sealing is required. The fixture is a generic
// object produced by the old SHA3-256 sealing code; its ciphertext hash is
// checked without decryption.
func TestVerifyLegacySHA3Object(t *testing.T) {
	fd, err := os.Open(filepath.Join("testdata", "legacy_sha3_object.sesam"))
	require.NoError(t, err)
	defer func() { _ = fd.Close() }()

	ageRd, footer, err := readFooter(fd)
	require.NoError(t, err)

	newHash, code, err := hasherForStored(footer.CipherTextHash)
	require.NoError(t, err)
	require.Equal(t, uint64(MhSHA3_256), code, "fixture must be a SHA3-256 object")

	h := newHash()
	_, err = io.Copy(h, ageRd)
	require.NoError(t, err)
	_, _ = h.Write([]byte(footer.RevealedPath))

	ok, err := hashEqual(footer.CipherTextHash, h.Sum(nil))
	require.NoError(t, err)
	require.True(t, ok, "legacy SHA3-256 ciphertext hash must still verify")
}

func TestReadFooterVersion(t *testing.T) {
	tests := []struct {
		name    string
		version int
		wantErr string
	}{
		{name: "v1", version: 1},
		{name: "current", version: footerFormatVersion},
		{name: "newer", version: footerFormatVersion + 1, wantErr: "please upgrade sesam"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			obj := fmt.Sprintf("ciphertext\n{\"path\":\"x\",\"version\":%d}", tt.version)
			_, footer, err := readFooter(strings.NewReader(obj))
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				return
			}

			require.NoError(t, err)
			require.Equal(t, tt.version, footer.Version)
		})
	}
}

// TestRevealFooterV1 pins that objects sealed by older sesam (footer v1,
// Ed25519 signature) still reveal and are not resealed just for their version.
// The version field is not signed, so rewriting it yields a genuine v1 object.
func TestRevealFooterV1(t *testing.T) {
	mgr := testSecretManager(t)
	path := testSecret(t, mgr, "secrets/v1", "old-secret")

	_, err := sealSecret(mgr, path, mgr.recipientsFor(path), mgr.cryptPath(path), "testuser")
	require.NoError(t, err)

	objPath := filepath.Join(mgr.SesamDir, mgr.cryptPath(path))
	obj, err := os.ReadFile(objPath)
	require.NoError(t, err)
	current := fmt.Sprintf(`"version":%d}`, footerFormatVersion)
	require.True(t, bytes.HasSuffix(obj, []byte(current)))
	obj = append(bytes.TrimSuffix(obj, []byte(current)), `"version":1}`...)
	require.NoError(t, os.WriteFile(objPath, obj, 0o600))

	fd, err := os.Open(objPath)
	require.NoError(t, err)
	defer func() { _ = fd.Close() }()
	_, footer, err := readFooter(fd)
	require.NoError(t, err)
	require.Equal(t, 1, footer.Version)
	_, code, err := multicodeDecode(footer.Signature)
	require.NoError(t, err)
	require.Equal(t, uint64(MhEdDSA), code, "v1 footers carry Ed25519 signatures")

	outdated, err := mgr.footerOutdated(footer, path)
	require.NoError(t, err)
	require.False(t, outdated, "a v1 footer alone is no reason to reseal")

	require.NoError(t, os.Remove(filepath.Join(mgr.SesamDir, path)))
	require.NoError(t, revealSecret(mgr, path))
	got, err := os.ReadFile(filepath.Join(mgr.SesamDir, path))
	require.NoError(t, err)
	require.Equal(t, "old-secret", string(got))
}

func TestSealRevealTableDriven(t *testing.T) {
	cases := []struct {
		name    string
		path    string
		content string
	}{
		{"empty file", "secrets/empty", ""},
		{"short secret", "secrets/short", "pw"},
		{"with newlines", "secrets/multi", "line1\nline2\nline3"},
		{"binary-ish", "secrets/bin", string([]byte{0, 1, 2, 255, 254})},
		{"nested path", "deep/nested/dir/secret", "nested-content"},
		{"unicode", "secrets/unicode", "пароль 密码 パスワード"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mgr := testSecretManager(t)
			secret := testSecret(t, mgr, tc.path, tc.content)

			_, err := sealSecret(mgr, secret, mgr.recipientsFor(secret), mgr.cryptPath(secret), "testuser")
			require.NoError(t, err)

			os.Remove(filepath.Join(mgr.SesamDir, tc.path))

			require.NoError(t, revealSecret(mgr, secret))

			got, _ := os.ReadFile(filepath.Join(mgr.SesamDir, tc.path))
			require.Equal(t, tc.content, string(got))
		})
	}
}

func TestSealCreatesSignatureFile(t *testing.T) {
	mgr := testSecretManager(t)
	secret := testSecret(t, mgr, "config/api_key", "key-abc-456")

	_, err := sealSecret(mgr, secret, mgr.recipientsFor(secret), mgr.cryptPath(secret), "testuser")
	require.NoError(t, err)

	sigs, err := readAllSignatures(mgr.root)
	require.NoError(t, err)
	require.Len(t, sigs, 1)

	sigDesc := sigs[0]
	require.NoError(t, err)
	require.Equal(t, "config/api_key", sigDesc.RevealedPath)
	require.Equal(t, "testuser", sigDesc.SealedBy)
}

func TestRevealDetectsCorruptedCiphertext(t *testing.T) {
	mgr := testSecretManager(t)
	secret := testSecret(t, mgr, "secrets/token", "original-token")

	_, err := sealSecret(mgr, secret, mgr.recipientsFor(secret), mgr.cryptPath(secret), "testuser")
	require.NoError(t, err)

	// Corrupt the .sesam file contents.
	os.WriteFile(filepath.Join(mgr.SesamDir, mgr.cryptPath("secrets/token")), []byte("corrupted-ciphertext"), 0o600)

	err = revealSecret(mgr, secret)
	require.Error(t, err, "reveal should detect corrupted ciphertext")
}

func TestRevealDetectsTruncatedCiphertext(t *testing.T) {
	mgr := testSecretManager(t)
	secret := testSecret(t, mgr, "secrets/trunc", "some-data")

	_, err := sealSecret(mgr, secret, mgr.recipientsFor(secret), mgr.cryptPath(secret), "testuser")
	require.NoError(t, err)

	// Truncate the .age file to half its size.
	agePath := filepath.Join(mgr.SesamDir, mgr.cryptPath("secrets/trunc"))
	data, _ := os.ReadFile(agePath)
	os.WriteFile(agePath, data[:len(data)/2], 0o600)

	err = revealSecret(mgr, secret)
	require.Error(t, err, "reveal should detect truncated ciphertext")
}

func TestRevealDetectsBadSignature(t *testing.T) {
	mgr := testSecretManager(t)
	secret := testSecret(t, mgr, "secrets/cert", "cert-data")

	_, err := sealSecret(mgr, secret, mgr.recipientsFor(secret), mgr.cryptPath(secret), "testuser")
	require.NoError(t, err)

	// Replace keyring with a different signing key.
	_, otherPriv, _ := ed25519.GenerateKey(rand.Reader)
	otherPub := otherPriv.Public().(ed25519.PublicKey)
	mgr.Keyring = EmptyKeyring()
	mgr.Keyring.SetSignPubKey("testuser", SignPublicKey{Code: MhEd25519Pub, Raw: otherPub})

	err = revealSecret(mgr, secret)
	require.Error(t, err, "reveal should detect signature from wrong key")
}

func TestRevealDetectsWrongSigner(t *testing.T) {
	mgr := testSecretManager(t)
	secret := testSecret(t, mgr, "secrets/wrong-signer", "data")

	_, err := sealSecret(mgr, secret, mgr.recipientsFor(secret), mgr.cryptPath(secret), "testuser")
	require.NoError(t, err)

	// Add a second user and remove the original, so sealedBy doesn't match any key.
	mgr.Keyring = EmptyKeyring()
	other := newTestUser(t, "other")
	mgr.Keyring.SetSignPubKey("other", other.Signer.PublicKey())

	err = revealSecret(mgr, secret)
	require.Error(t, err, "reveal should fail when sealed_by user has no matching key")
}

func TestSealMissingFile(t *testing.T) {
	mgr := testSecretManager(t)
	path := "does/not/exist"
	recps := mgr.Keyring.Recipients([]string{"testuser"})

	_, err := sealSecret(mgr, path, recps, mgr.cryptPath(path), "testuser")
	require.Error(t, err)
}

func TestRevealMissingAgeFile(t *testing.T) {
	mgr := testSecretManager(t)

	err := revealSecret(mgr, "does/not/exist")
	require.Error(t, err)
}

func TestRevealMissingFooter(t *testing.T) {
	mgr := testSecretManager(t)
	secret := testSecret(t, mgr, "secrets/nofooter", "data")

	_, err := sealSecret(mgr, secret, mgr.recipientsFor(secret), mgr.cryptPath(secret), "testuser")
	require.NoError(t, err)

	// Overwrite the .sesam file with content that has no newline footer.
	os.WriteFile(filepath.Join(mgr.SesamDir, mgr.cryptPath("secrets/nofooter")), []byte("no-footer-here"), 0o600)

	err = revealSecret(mgr, secret)
	require.Error(t, err, "reveal should fail when footer is missing")
}

func TestSealRevealLargeFile(t *testing.T) {
	mgr := testSecretManager(t)
	data := make([]byte, 1<<20)
	for i := range data {
		data[i] = byte(i % 256)
	}

	secret := testSecret(t, mgr, "secrets/large", string(data))

	_, err := sealSecret(mgr, secret, mgr.recipientsFor(secret), mgr.cryptPath(secret), "testuser")
	require.NoError(t, err)

	os.Remove(filepath.Join(mgr.SesamDir, "secrets/large"))
	require.NoError(t, revealSecret(mgr, secret))

	got, _ := os.ReadFile(filepath.Join(mgr.SesamDir, "secrets/large"))
	require.Equal(t, data, got)
}

func TestSealDoesNotLeakFileDescriptors(t *testing.T) {
	mgr := testSecretManager(t)
	secret := testSecret(t, mgr, "secrets/fdleak", "fd-test")

	fdsBefore := countOpenFDs(t)

	for i := 0; i < 50; i++ {
		_, err := sealSecret(mgr, secret, mgr.recipientsFor(secret), mgr.cryptPath(secret), "testuser")
		require.NoError(t, err)
	}

	// Force GC to close any lingering finalizers.
	runtime.GC()

	fdsAfter := countOpenFDs(t)
	// Allow some slack (runtime opens fds too), but not 50.
	require.Less(t, fdsAfter-fdsBefore, 10, "file descriptors leaked during Seal")
}

func TestRevealDoesNotLeakFileDescriptors(t *testing.T) {
	mgr := testSecretManager(t)
	secret := testSecret(t, mgr, "secrets/fdleak2", "fd-test")

	_, err := sealSecret(mgr, secret, mgr.recipientsFor(secret), mgr.cryptPath(secret), "testuser")
	require.NoError(t, err)

	fdsBefore := countOpenFDs(t)

	for i := 0; i < 50; i++ {
		require.NoError(t, revealSecret(mgr, secret))
	}

	runtime.GC()

	fdsAfter := countOpenFDs(t)
	require.Less(t, fdsAfter-fdsBefore, 10, "file descriptors leaked during Reveal")
}

// countOpenFDs returns the number of open file descriptors for the current process.
func countOpenFDs(t *testing.T) int {
	t.Helper()
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Skip("cannot read /proc/self/fd (not Linux)")
	}
	return len(entries)
}

func TestReadStoredSignatureRoundtrip(t *testing.T) {
	mgr := testSecretManager(t)
	secret := testSecret(t, mgr, "secrets/roundtrip", "roundtrip-data")

	expected, err := sealSecret(mgr, secret, mgr.recipientsFor(secret), mgr.cryptPath(secret), "testuser")
	require.NoError(t, err)

	sigs, err := readAllSignatures(mgr.root)
	require.NoError(t, err)
	require.Len(t, sigs, 1)

	got := sigs[0]
	require.Equal(t, expected.RevealedPath, got.RevealedPath)
	require.Equal(t, expected.CipherTextHash, got.CipherTextHash)
	require.Equal(t, expected.Signature, got.Signature)
	require.Equal(t, expected.SealedBy, got.SealedBy)
}

// Sanity: an authorized sealer's footer is accepted at reveal time.
// Guards against the new authorization layer false-positiving.
func TestRevealAcceptsAuthorizedSealer(t *testing.T) {
	mgr := testSecretManager(t)
	s := testSecret(t, mgr, "secrets/legit", "payload")

	_, err := sealSecret(mgr, s, mgr.recipientsFor(s), mgr.cryptPath(s), mgr.Signer.UserName())
	require.NoError(t, err)

	require.NoError(t, os.Remove(filepath.Join(mgr.SesamDir, s)))
	require.NoError(t, revealSecret(mgr, s))

	got, err := os.ReadFile(filepath.Join(mgr.SesamDir, s))
	require.NoError(t, err)
	require.Equal(t, "payload", string(got))
}

// Load-bearing test: the malicious-client scenario.
//
// Bob is in the audit log (in the "dev" group) but the access policy
// does not grant the "dev" group "secrets/admin-only". An honest client
// refuses to seal that path as bob, but a patched client could skip the
// policy guard. We simulate that by calling sealSecret directly with
// bob's signer. Admin's reveal must still reject the substituted footer
// even though bob's signature is cryptographically valid.
func TestRevealRejectsUnauthorizedSealer(t *testing.T) {
	sesamDir := testRepo(t)
	admin := newTestUser(t, "admin")
	bob := newTestUser(t, "bob")
	kr := testKeyring(t, admin, bob)

	state := &VerifiedState{
		Users: []VerifiedUser{
			{Name: "admin", Groups: []string{"admin"}},
			{Name: "bob", Groups: []string{"dev"}},
		},
		Secrets: verified(
			SecretAccess{RevealedPath: "secrets/admin-only", AccessGroups: []string{"admin"}},
		),
	}
	state.BuildIndexes()

	adminMgr := &SecretManager{
		SesamDir:   sesamDir,
		root:       testRoot(t, sesamDir),
		Identities: Identities{admin.Identity},
		Signer:     admin.Signer,
		Keyring:    kr,
		State:      state,
	}

	// Step 1: admin legitimately seals the secret.
	writeSecret(t, sesamDir, "secrets/admin-only", "admin payload")
	adminRecps := kr.Recipients([]string{"admin"})
	_, err := sealSecret(adminMgr, "secrets/admin-only", adminRecps, adminMgr.cryptPath("secrets/admin-only"), "admin")
	require.NoError(t, err)

	// Step 2: bob substitutes content, bypassing the policy guard.
	// This is what a patched client would do. Deriving the content-hash
	// key requires decrypting the file, so bob can only seal a file he is
	// a recipient of - he seals to a set including himself (admin is kept
	// so admin can still reveal). Bob is a valid recipient here but still
	// not an authorized *sealer* of admin-only per the access policy.
	bobMgr := &SecretManager{
		SesamDir:   sesamDir,
		root:       testRoot(t, sesamDir),
		Identities: Identities{bob.Identity},
		Signer:     bob.Signer,
	}
	writeSecret(t, sesamDir, "secrets/admin-only", "bob's evil payload")
	bobRecps := kr.Recipients([]string{"admin", "bob"})
	_, err = sealSecret(bobMgr, "secrets/admin-only", bobRecps, adminMgr.cryptPath("secrets/admin-only"), "bob")
	require.NoError(t, err, "low-level sealSecret must accept this - the attacker bypassed the policy guard")

	// Step 3: admin reveals. The substituted footer is cryptographically
	// valid (real bob signature) but bob has no authority over admin-only.
	require.NoError(t, os.Remove(filepath.Join(sesamDir, "secrets/admin-only")))
	err = revealSecret(adminMgr, "secrets/admin-only")
	require.Error(t, err, "reveal must reject a footer signed by an unauthorized sealer")
	require.Contains(t, err.Error(), "not authorized")
	require.Contains(t, err.Error(), "bob")
}

// TestReadAgeEncryptionKey covers recovering the per-file age key from a
// sealed file's header - the key the content hash is derived from. It must
// be recoverable by a recipient, be deterministic for a given ciphertext,
// and fail for anyone who cannot decrypt the header.
func TestReadAgeEncryptionKey(t *testing.T) {
	mgr := testSecretManager(t)
	path := testSecret(t, mgr, "secrets/token", "top secret value")
	_, err := sealSecret(mgr, path, mgr.recipientsFor(path), mgr.cryptPath(path), "testuser")
	require.NoError(t, err)

	openSealed := func(t *testing.T) *os.File {
		t.Helper()
		//nolint:gosec
		fd, err := os.Open(filepath.Join(mgr.SesamDir, mgr.cryptPath(path)))
		require.NoError(t, err)
		t.Cleanup(func() { _ = fd.Close() })
		return fd
	}

	t.Run("recipient recovers the file key", func(t *testing.T) {
		key, err := readAgeEncryptionKey(openSealed(t), mgr.Identities.AgeIdentities())
		require.NoError(t, err)
		require.Len(t, key, 16) // age file key size
	})

	t.Run("same ciphertext yields the same key", func(t *testing.T) {
		k1, err := readAgeEncryptionKey(openSealed(t), mgr.Identities.AgeIdentities())
		require.NoError(t, err)
		k2, err := readAgeEncryptionKey(openSealed(t), mgr.Identities.AgeIdentities())
		require.NoError(t, err)
		require.Equal(t, k1, k2)
	})

	t.Run("non-recipient cannot recover the key", func(t *testing.T) {
		outsider := newTestUser(t, "outsider")
		_, err := readAgeEncryptionKey(openSealed(t), Identities{outsider.Identity}.AgeIdentities())
		require.Error(t, err)
	})

	t.Run("no identities is an error", func(t *testing.T) {
		_, err := readAgeEncryptionKey(openSealed(t), nil)
		require.Error(t, err)
	})
}

// recomputeContentHash reproduces what `sesam status` does to decide whether
// the working-tree plaintext still matches a sealed secret: read the sealed
// file's age key, hash plaintext+path, key it with the HKDF/HMAC derivation,
// and multicode-encode it the same way the footer stores it.
func recomputeContentHash(t *testing.T, mgr *SecretManager, path, plaintext string) string {
	t.Helper()
	//nolint:gosec
	fd, err := os.Open(filepath.Join(mgr.SesamDir, mgr.cryptPath(path)))
	require.NoError(t, err)
	defer func() { _ = fd.Close() }()

	ageKey, err := readAgeEncryptionKey(fd, mgr.Identities.AgeIdentities())
	require.NoError(t, err)

	newHash, err := newHasher(defaultHashCode)
	require.NoError(t, err)

	h := newHash()
	_, _ = h.Write([]byte(plaintext))
	_, _ = h.Write([]byte(path))

	mac := keyContentHash(newHash, ageKey, h.Sum(nil))
	return MulticodeEncode(mac, defaultHashCode)
}

// TestContentHashStableForUnchangedContent pins the property `status` relies
// on: for a given sealed file, recomputing the keyed content hash from the
// unchanged plaintext reproduces the value stored in the footer, while any
// change to the plaintext produces a different hash (drift is detectable).
func TestContentHashStableForUnchangedContent(t *testing.T) {
	mgr := testSecretManager(t)
	const content = "the original content"
	path := testSecret(t, mgr, "secrets/token", content)

	footer, err := sealSecret(mgr, path, mgr.recipientsFor(path), mgr.cryptPath(path), "testuser")
	require.NoError(t, err)
	require.NotEmpty(t, footer.HMACContentHash)

	t.Run("unchanged plaintext reproduces the stored hash", func(t *testing.T) {
		require.Equal(t, footer.HMACContentHash, recomputeContentHash(t, mgr, path, content))
	})

	t.Run("changed plaintext yields a different hash", func(t *testing.T) {
		require.NotEqual(t, footer.HMACContentHash, recomputeContentHash(t, mgr, path, content+" tampered"))
	})
}

// TestContentHashChangesOnReseal documents the equality-hiding property:
// re-sealing identical plaintext must change the stored keyed hash, because
// age draws a fresh file key per encryption and the HMAC key is derived from
// it. This hides whether two seals (or two files) share a plaintext from
// anyone who cannot decrypt. `status` never relies on cross-seal stability -
// it always recomputes against the current seal (see
// TestContentHashStableForUnchangedContent).
func TestContentHashChangesOnReseal(t *testing.T) {
	mgr := testSecretManager(t)
	const content = "same content both times"
	path := testSecret(t, mgr, "secrets/token", content)

	first, err := sealSecret(mgr, path, mgr.recipientsFor(path), mgr.cryptPath(path), "testuser")
	require.NoError(t, err)

	// Plaintext on disk is unchanged; the re-seal produces a new ciphertext
	// and a fresh age file key.
	second, err := sealSecret(mgr, path, mgr.recipientsFor(path), mgr.cryptPath(path), "testuser")
	require.NoError(t, err)

	require.NotEqual(t, first.HMACContentHash, second.HMACContentHash,
		"fresh age file key per seal must change the keyed hash (equality hiding)")
}

func TestPruneOrphanObjects(t *testing.T) {
	root, err := os.OpenRoot(t.TempDir())
	require.NoError(t, err)
	defer func() { _ = root.Close() }()

	require.NoError(t, root.MkdirAll(".sesam/objects/sub", 0o700))
	for _, p := range []string{"db.sesam", "api.sesam", "sub/x.sesam"} {
		f, err := root.Create(".sesam/objects/" + p)
		require.NoError(t, err)
		require.NoError(t, f.Close())
	}

	// keep db and the nested sub/x; api is an orphan.
	pruned, err := PruneOrphanObjects(root, "", map[string]bool{"db": true, "sub/x": true})
	require.NoError(t, err)
	require.Equal(t, []string{"api"}, pruned)

	_, err = root.Stat(".sesam/objects/api.sesam")
	require.True(t, os.IsNotExist(err), "orphan object must be removed")
	_, err = root.Stat(".sesam/objects/db.sesam")
	require.NoError(t, err)
	_, err = root.Stat(".sesam/objects/sub/x.sesam")
	require.NoError(t, err, "kept nested object must remain")
}

// Every footer seal accepts must also be found again by reveal: the reader
// needs the newline in front of it inside its maxFooterSize window.
func TestSealRevealFooterSizeLimit(t *testing.T) {
	u := newTestUser(t, "u")
	dir := t.TempDir()

	for n := maxFooterSize - 600; ; n++ {
		path := strings.Repeat("a", n)
		fd, err := os.Create(filepath.Join(dir, "obj"))
		require.NoError(t, err)

		_, err = SealStream(strings.NewReader("x"), fd, path, Recipients{u.Recipient}, nil, u.Signer, "u")
		if err != nil {
			require.ErrorContains(t, err, "footer bigger than")
			require.NoError(t, fd.Close())
			return
		}

		_, _, _, err = RevealStream(fd, io.Discard, []age.Identity{u.Identity.Identity})
		require.NoError(t, err, "path length %d", n)
		require.NoError(t, fd.Close())
	}
}

// Each unwrap is an asymmetric decryption (or a plugin round trip), and git's
// textconv reveals once per blob, so RevealStream must unwrap only once.
func TestRevealStreamUnwrapsOnce(t *testing.T) {
	u := newTestUser(t, "u")
	fd, err := os.Create(filepath.Join(t.TempDir(), "obj"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = fd.Close() })

	_, err = SealStream(strings.NewReader("x"), fd, "p", Recipients{u.Recipient}, nil, u.Signer, "u")
	require.NoError(t, err)

	id := &countingIdentity{Identity: u.Identity.Identity}
	var out bytes.Buffer
	_, _, _, err = RevealStream(fd, &out, []age.Identity{id})
	require.NoError(t, err)
	require.Equal(t, "x", out.String())
	require.Equal(t, 1, id.unwraps)
}
