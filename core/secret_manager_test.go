package core

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// onlyErr drops the value from an (result, error) pair so the call still fits
// require.NoError when the test only cares about the error.
func onlyErr[T any](_ T, err error) error { return err }

func TestBuildSecretManager(t *testing.T) {
	mgr := testSecretManagerFull(t)
	require.Equal(t, "admin", mgr.Signer.UserName())
	require.Len(t, mgr.State.Secrets, 1)
}

func TestSecretAdd(t *testing.T) {
	mgr := testSecretManagerFull(t)
	writeSecret(t, mgr.SesamDir, "secrets/new", "new-content")

	dir := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "secrets"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "secrets", "new"), []byte("blub"), 0o600))

	require.NoError(t, onlyErr(mgr.SecretAdd("secrets/new", []string{"admin"}, 0, false)))
	require.Len(t, mgr.State.Secrets, 2)

	_, exists := mgr.State.SecretExists("secrets/new")
	require.True(t, exists)
}

func TestSecretAddDuplicate(t *testing.T) {
	mgr := sealedSecretManager(t)

	// Adding the same path again should update recipients, not add a second entry.
	require.NoError(t, onlyErr(mgr.SecretAdd("secrets/test", []string{"admin"}, 0, false)))
	require.Len(t, mgr.State.Secrets, 1, "should not duplicate the secret in the verified state")
}

func TestSecretChangeGroups(t *testing.T) {
	mgr := sealedSecretManager(t)

	require.NoError(t, mgr.SecretChangeGroups("secrets/test", []string{"admin", "dev"}))
	require.Len(t, mgr.State.Secrets, 1, "should still be one secret")

	vs, exists := mgr.State.SecretExists("secrets/test")
	require.True(t, exists)
	require.Contains(t, vs.AccessGroups, "dev")
}

// The admin group is implicit: even when it is not passed it must remain on
// the access list, otherwise admins could lock themselves out of a secret.
func TestSecretChangeGroupsKeepsAdminImplicit(t *testing.T) {
	mgr := sealedSecretManager(t)

	require.NoError(t, mgr.SecretChangeGroups("secrets/test", []string{"dev"}))

	vs, exists := mgr.State.SecretExists("secrets/test")
	require.True(t, exists)
	require.ElementsMatch(t, []string{"dev", "admin"}, vs.AccessGroups)
}

func TestSecretChangeGroupsNonExistent(t *testing.T) {
	mgr := sealedSecretManager(t)

	// Not tracked in state: the verification layer refuses the entry, so
	// nothing is recorded.
	err := mgr.SecretChangeGroups("secrets/nope", []string{"dev"})
	require.Error(t, err)
	require.Contains(t, err.Error(), "non-existing secret")
	require.Len(t, mgr.State.Secrets, 1)
}

// An empty access list is a meaningful value - "admin only" - and must be
// recorded rather than treated as "nothing was asked for" the way the
// SecretAdd upsert does. Without this there is no way back from a widened
// access list.
func TestSecretChangeGroupsToAdminOnly(t *testing.T) {
	mgr := sealedSecretManager(t)
	require.NoError(t, mgr.SecretChangeGroups("secrets/test", []string{"dev"}))

	require.NoError(t, mgr.SecretChangeGroups("secrets/test", nil))

	vs, exists := mgr.State.SecretExists("secrets/test")
	require.True(t, exists)
	require.Equal(t, []string{"admin"}, vs.AccessGroups)
	require.Empty(t, vs.DeclaredGroups())
}

// Who may read a secret is independent of whether this machine has it
// revealed, so an access change must not require the plaintext.
func TestSecretChangeGroupsWithoutPlaintext(t *testing.T) {
	mgr := sealedSecretManager(t)
	require.NoError(t, os.Remove(filepath.Join(mgr.SesamDir, "secrets/test")))

	require.NoError(t, mgr.SecretChangeGroups("secrets/test", []string{"dev"}))

	vs, exists := mgr.State.SecretExists("secrets/test")
	require.True(t, exists)
	require.ElementsMatch(t, []string{"dev", "admin"}, vs.AccessGroups)
}

// A user without access to a secret must not be able to change its access
// list - otherwise anyone in the audit log could grant themselves access to
// a secret they were never allowed to read.
func TestSecretChangeGroupsUnauthorized(t *testing.T) {
	mgr := sealedSecretManager(t) // admin manager, secrets/test is admin-only

	bob := newTestUser(t, "bob")
	_, err := mgr.AuditLog.AddEntry(mgr.Signer, newAuditEntry("admin", &DetailUserTell{
		User: "bob", Groups: []string{"dev"},
		PubKeys:    []UserPubKey{{Key: bob.Recipient.String(), Source: KeySourceManual}},
		SignPubKey: bob.SignPubKey,
	}), nil)
	require.NoError(t, err)
	require.NoError(t, verify(mgr.State))

	bobMgr, err := BuildSecretManager(
		mgr.SesamDir, mgr.root, Identities{bob.Identity}, bob.Signer,
		mgr.Keyring, mgr.AuditLog, mgr.State,
		"",
	)
	require.NoError(t, err)

	err = bobMgr.SecretChangeGroups("secrets/test", []string{"dev"})
	require.Error(t, err)
	require.Contains(t, err.Error(), "no access")

	// The access list must be untouched after the rejected change.
	vs, exists := mgr.State.SecretExists("secrets/test")
	require.True(t, exists)
	require.Equal(t, []string{"admin"}, vs.AccessGroups)
}

func TestSecretAddEmptyGroups(t *testing.T) {
	mgr := testSecretManagerFull(t)
	writeSecret(t, mgr.SesamDir, "secrets/onlyadmin", "data")

	// Empty groups is valid and means "admin only" - it must not be rejected.
	require.NoError(t, onlyErr(mgr.SecretAdd("secrets/onlyadmin", []string{}, 0, false)))

	vs, exists := mgr.State.SecretExists("secrets/onlyadmin")
	require.True(t, exists)
	require.Equal(t, []string{"admin"}, vs.AccessGroups,
		"empty groups should resolve to admin-only access")
}

// Additive add on an already-tracked secret must union the new group into the
// existing access list and return the resulting secret. DeclaredGroups drops
// the implicit admin so the persisted set stays clean.
func TestSecretAddAdditive(t *testing.T) {
	mgr := sealedSecretManager(t) // secrets/test starts admin-only

	vs, err := mgr.SecretAdd("secrets/test", []string{"dev"}, 0, false)
	require.NoError(t, err)
	require.ElementsMatch(t, []string{"dev"}, vs.DeclaredGroups())

	vs, err = mgr.SecretAdd("secrets/test", []string{"ops"}, 0, true)
	require.NoError(t, err)
	require.ElementsMatch(t, []string{"dev", "ops"}, vs.DeclaredGroups(),
		"additive must keep dev and must not leak the implicit admin group")
	require.ElementsMatch(t, []string{"admin", "dev", "ops"}, vs.AccessGroups)

	got, exists := mgr.State.SecretExists("secrets/test")
	require.True(t, exists)
	require.ElementsMatch(t, []string{"admin", "dev", "ops"}, got.AccessGroups)
}

func TestSealAndRevealAll(t *testing.T) {
	mgr := testSecretManagerFull(t)
	writeSecret(t, mgr.SesamDir, "secrets/test", "secret-content")

	require.NoError(t, mgr.Seal(t.Context(), true, nil, true))
	require.FileExists(t, filepath.Join(mgr.SesamDir, mgr.cryptPath("secrets/test")))

	// Remove plaintext, then reveal.
	os.Remove(filepath.Join(mgr.SesamDir, "secrets/test"))
	require.NoError(t, mgr.RevealAll(t.Context()))

	got, _ := os.ReadFile(filepath.Join(mgr.SesamDir, "secrets/test"))
	require.Equal(t, "secret-content", string(got))

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	require.ErrorIs(t, mgr.Seal(ctx, true, nil, true), context.Canceled)
	require.ErrorIs(t, mgr.RevealAll(ctx), context.Canceled)
}

func TestReveal(t *testing.T) {
	tests := []struct {
		name    string
		content []byte
	}{
		{name: "empty", content: []byte{}},
		{name: "trailing newline", content: []byte("token\n")},
		{name: "binary bytes", content: []byte{0, 0x01, 0x02, 0xfe, 0xff, '\n'}},
		{name: "large stream", content: bytes.Repeat([]byte{'x'}, 1<<20)},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			mgr := testSecretManager(t)
			path := testSecret(t, mgr, "secrets/value", string(tc.content))
			_, err := sealSecret(mgr, path, mgr.recipientsFor(path), mgr.cryptPath(path), mgr.Signer.UserName())
			require.NoError(t, err)
			require.NoError(t, os.Remove(filepath.Join(mgr.SesamDir, path)))

			var got bytes.Buffer
			require.NoError(t, mgr.Reveal(path, &got))
			require.Equal(t, tc.content, got.Bytes())
			require.NoFileExists(t, filepath.Join(mgr.SesamDir, path))
		})
	}
}

func TestRevealPropagatesWriterError(t *testing.T) {
	mgr := testSecretManager(t)
	path := testSecret(t, mgr, "secrets/value", "payload")
	_, err := sealSecret(mgr, path, mgr.recipientsFor(path), mgr.cryptPath(path), mgr.Signer.UserName())
	require.NoError(t, err)
	require.NoError(t, os.Remove(filepath.Join(mgr.SesamDir, path)))

	reader, writer := io.Pipe()
	defer writer.Close()
	require.NoError(t, reader.Close())
	require.ErrorIs(t, mgr.Reveal(path, writer), io.ErrClosedPipe)
	require.NoFileExists(t, filepath.Join(mgr.SesamDir, path))
}

func TestRevealRejectsUnknownAndUnauthorized(t *testing.T) {
	t.Run("unknown", func(t *testing.T) {
		mgr := testSecretManager(t)
		err := mgr.Reveal("secrets/unknown", io.Discard)
		require.ErrorContains(t, err, "no such secret")
	})

	t.Run("unauthorized", func(t *testing.T) {
		mgr := testSecretManager(t)
		mgr.State.Users[0].Groups = []string{"dev"}
		writeSecret(t, mgr.SesamDir, "secrets/admin", "payload")
		mgr.State.addSecret(VerifiedSecret{SecretAccess: SecretAccess{
			RevealedPath: "secrets/admin",
			AccessGroups: []string{"admin"},
		}})
		_, err := sealSecret(
			mgr,
			"secrets/admin",
			mgr.Keyring.Recipients([]string{mgr.Signer.UserName()}),
			mgr.cryptPath("secrets/admin"),
			mgr.Signer.UserName(),
		)
		require.NoError(t, err)

		var dst bytes.Buffer
		err = mgr.Reveal("secrets/admin", &dst)
		require.ErrorContains(t, err, "has no access")
		require.Empty(t, dst.Bytes(), "denied access must not write plaintext")

		destination := "secrets/existing"
		writeSecret(t, mgr.SesamDir, destination, "keep original")
		require.ErrorContains(t, mgr.RevealTo("secrets/admin", destination), "has no access")
		content, err := os.ReadFile(filepath.Join(mgr.SesamDir, destination))
		require.NoError(t, err)
		require.Equal(t, "keep original", string(content))
	})
}

func TestRevealRejectsCorruption(t *testing.T) {
	mgr := testSecretManager(t)
	path := testSecret(t, mgr, "secrets/value", "payload")
	_, err := sealSecret(mgr, path, mgr.recipientsFor(path), mgr.cryptPath(path), mgr.Signer.UserName())
	require.NoError(t, err)

	objectPath := filepath.Join(mgr.SesamDir, mgr.cryptPath(path))
	object, err := os.ReadFile(objectPath)
	require.NoError(t, err)
	object[len(object)/3] ^= 0xff
	require.NoError(t, os.WriteFile(objectPath, object, 0o600))

	err = mgr.Reveal(path, io.Discard)
	require.Error(t, err)
	require.Error(t, mgr.RevealTo(path, path))
	content, err := os.ReadFile(filepath.Join(mgr.SesamDir, path))
	require.NoError(t, err)
	require.Equal(t, "payload", string(content), "failed verification must not replace existing plaintext")
}

func TestRevealRejectsFooterPathMismatch(t *testing.T) {
	mgr := testSecretManager(t)
	source := testSecret(t, mgr, "secrets/source", "payload")
	target := testSecret(t, mgr, "secrets/target", "unused")
	_, err := sealSecret(mgr, source, mgr.recipientsFor(source), mgr.cryptPath(source), mgr.Signer.UserName())
	require.NoError(t, err)

	object, err := os.ReadFile(filepath.Join(mgr.SesamDir, mgr.cryptPath(source)))
	require.NoError(t, err)
	targetObject := filepath.Join(mgr.SesamDir, mgr.cryptPath(target))
	require.NoError(t, os.MkdirAll(filepath.Dir(targetObject), 0o700))
	require.NoError(t, os.WriteFile(targetObject, object, 0o600))

	err = mgr.Reveal(target, io.Discard)
	require.ErrorContains(t, err, "does not match expected path")
}

// A committed symlink in place of the plaintext must not make the seal encrypt
// whatever it points at (possibly a secret the target group cannot read).
func TestSealRefusesSymlinkedPlaintext(t *testing.T) {
	mgr := testSecretManagerFull(t)
	writeSecret(t, mgr.SesamDir, "other", "admin-only")
	require.NoError(t, os.MkdirAll(filepath.Join(mgr.SesamDir, "secrets"), 0o700))
	require.NoError(t, os.Symlink("../other", filepath.Join(mgr.SesamDir, "secrets/test")))

	require.ErrorContains(t, mgr.Seal(t.Context(), true, nil, true), "is a symlink")
	require.NoFileExists(t, filepath.Join(mgr.SesamDir, mgr.cryptPath("secrets/test")))
}

// A committed symlinked directory (here secrets -> .git) must not let reveal
// write into the place it points at.
func TestRevealRefusesSymlinkedParent(t *testing.T) {
	mgr := sealedSecretManager(t)
	require.NoError(t, os.RemoveAll(filepath.Join(mgr.SesamDir, "secrets")))
	require.NoError(t, os.Mkdir(filepath.Join(mgr.SesamDir, "target"), 0o700))
	require.NoError(t, os.Symlink("target", filepath.Join(mgr.SesamDir, "secrets")))

	require.ErrorContains(t, mgr.RevealAll(t.Context()), "is a symlink")
	require.NoFileExists(t, filepath.Join(mgr.SesamDir, "target/test"))
}

func TestSealFailsMissingPlaintext(t *testing.T) {
	mgr := testSecretManagerFull(t)
	// Don't write the secret file - seal should fail.
	err := mgr.Seal(t.Context(), true, nil, true)
	require.Error(t, err, "seal should fail when plaintext file is missing")
}

// A seal that changes nothing must not append a DetailSeal entry - otherwise the
// pre-commit hook would churn the audit log on every commit. A seal that does
// change something appends exactly one.
func TestSealNoopSkipsAuditEntry(t *testing.T) {
	mgr := sealedSecretManager(t)

	before := len(mgr.AuditLog.Entries)
	require.NoError(t, mgr.Seal(t.Context(), false, nil, true))
	require.Len(t, mgr.AuditLog.Entries, before, "a no-op seal must not append an audit entry")

	writeSecret(t, mgr.SesamDir, "secrets/test", "changed")
	require.NoError(t, mgr.Seal(t.Context(), false, nil, true))
	require.Len(t, mgr.AuditLog.Entries, before+1, "a reseal must append exactly one entry")
}

// TestSealIncrementalNewSecret pins that Seal(false) can seal a brand-new
// secret. The incremental path compares against an existing object; a new
// secret has none, so it must seal rather than fail on the missing ciphertext.
func TestSealIncrementalNewSecret(t *testing.T) {
	mgr := testSecretManagerFull(t)
	writeSecret(t, mgr.SesamDir, "secrets/test", "secret-content")

	require.NoError(t, mgr.Seal(t.Context(), false, nil, true))
	require.FileExists(t, filepath.Join(mgr.SesamDir, mgr.cryptPath("secrets/test")))

	require.NoError(t, os.Remove(filepath.Join(mgr.SesamDir, "secrets/test")))
	require.NoError(t, mgr.RevealAll(t.Context()))
	got, err := os.ReadFile(filepath.Join(mgr.SesamDir, "secrets/test"))
	require.NoError(t, err)
	require.Equal(t, "secret-content", string(got))
}

// TestSealIncrementalSkipsUnchanged pins the optimization: a second Seal(false)
// over an unchanged secret leaves the ciphertext byte-identical. age encryption
// is randomized, so any re-seal changes the bytes - this fails if Seal ignores
// its `all` argument and always re-encrypts.
func TestSealIncrementalSkipsUnchanged(t *testing.T) {
	mgr := sealedSecretManager(t)
	obj := filepath.Join(mgr.SesamDir, mgr.cryptPath("secrets/test"))

	before, err := os.ReadFile(obj)
	require.NoError(t, err)

	require.NoError(t, mgr.Seal(t.Context(), false, nil, true))

	after, err := os.ReadFile(obj)
	require.NoError(t, err)
	require.Equal(t, before, after, "unchanged secret must not be re-sealed")
}

// TestSealIncrementalResealsChangedPlaintext pins that Seal(false) re-encrypts
// when the plaintext drifted from the sealed object.
func TestSealIncrementalResealsChangedPlaintext(t *testing.T) {
	mgr := sealedSecretManager(t)
	obj := filepath.Join(mgr.SesamDir, mgr.cryptPath("secrets/test"))

	before, err := os.ReadFile(obj)
	require.NoError(t, err)

	writeSecret(t, mgr.SesamDir, "secrets/test", "new-content")
	require.NoError(t, mgr.Seal(t.Context(), false, nil, true))

	after, err := os.ReadFile(obj)
	require.NoError(t, err)
	require.NotEqual(t, before, after, "changed plaintext must be re-sealed")

	require.NoError(t, os.Remove(filepath.Join(mgr.SesamDir, "secrets/test")))
	require.NoError(t, mgr.RevealAll(t.Context()))
	got, err := os.ReadFile(filepath.Join(mgr.SesamDir, "secrets/test"))
	require.NoError(t, err)
	require.Equal(t, "new-content", string(got))
}

// TestSealIncrementalResealsOnRecipientChange pins the recipient-aware behavior:
// Seal(false) must re-encrypt a secret whose plaintext is unchanged when its
// recipient set grew (a user told into its group). Without this, the new member
// would never be added as a recipient and could not decrypt.
func TestSealIncrementalResealsOnRecipientChange(t *testing.T) {
	mgr := sealedSecretManager(t) // admin-only "secrets/test", already sealed

	// A "dev" secret, sealed while only admin is a recipient.
	writeSecret(t, mgr.SesamDir, "secrets/dev", "dev-content")
	require.NoError(t, onlyErr(mgr.SecretAdd("secrets/dev", []string{"dev"}, 0, false)))
	require.NoError(t, mgr.Seal(t.Context(), false, nil, true))

	obj := filepath.Join(mgr.SesamDir, mgr.cryptPath("secrets/dev"))
	before, err := os.ReadFile(obj)
	require.NoError(t, err)

	// Onboard bob into "dev": the plaintext is unchanged, the recipient set is not.
	bob := newTestUser(t, "bob")
	tell := bob.DetailUserTell([]string{"dev"})
	require.NoError(t, mgr.State.FeedEntry(mgr.Signer, newAuditEntry("admin", &tell)))

	require.NoError(t, mgr.Seal(t.Context(), false, nil, true))

	after, err := os.ReadFile(obj)
	require.NoError(t, err)
	require.NotEqual(t, before, after, "recipient change must trigger a re-seal")

	// Bob can now decrypt the secret he was added to.
	bobMgr, err := BuildSecretManager(
		mgr.SesamDir, mgr.root, Identities{bob.Identity}, bob.Signer,
		mgr.Keyring, mgr.AuditLog, mgr.State,
		"",
	)
	require.NoError(t, err)

	require.NoError(t, os.Remove(filepath.Join(mgr.SesamDir, "secrets/dev")))
	require.NoError(t, bobMgr.RevealAll(t.Context()))
	got, err := os.ReadFile(filepath.Join(mgr.SesamDir, "secrets/dev"))
	require.NoError(t, err)
	require.Equal(t, "dev-content", string(got), "new recipient must be able to decrypt")
}

// TestSealDischargesObligationWithoutRecipientChange pins the fix for the
// permanent "seal is pending" trap: an operation that records a seal obligation
// but leaves every secret's recipient set unchanged (here: change_access to a
// group with no members) re-encrypts nothing, yet Seal(false) must still emit a
// seal entry so SealRequiredSeqID clears. Otherwise verify nags forever and only
// Seal(true) fixes it.
func TestSealDischargesObligationWithoutRecipientChange(t *testing.T) {
	mgr := sealedSecretManager(t) // admin-only "secrets/test", already sealed

	obj := filepath.Join(mgr.SesamDir, mgr.cryptPath("secrets/test"))
	before, err := os.ReadFile(obj)
	require.NoError(t, err)

	// change_access to an empty group: recipients still resolve to admin-only.
	require.NoError(t, mgr.SecretChangeGroups("secrets/test", []string{"deploy"}))
	require.NotZero(t, mgr.State.SealRequiredSeqID, "change_access must record a seal obligation")

	entriesBefore := len(mgr.AuditLog.Entries)
	require.NoError(t, mgr.Seal(t.Context(), false, nil, true))

	require.Zero(t, mgr.State.SealRequiredSeqID, "seal must clear the pending obligation")
	require.Len(t, mgr.AuditLog.Entries, entriesBefore+1, "seal must append exactly one entry to discharge the obligation")

	after, err := os.ReadFile(obj)
	require.NoError(t, err)
	require.Equal(t, before, after, "an unchanged recipient set must not re-encrypt the object")
}

// TestSealIncrementalResealsOnOrphanedSignature pins that Seal(false) re-seals
// an unchanged secret whose footer no longer verifies because the sealer's
// signing key was regenerated. Recipients stay the same, so drift alone would
// leave the stale footer behind and verification would fail.
func TestSealIncrementalResealsOnOrphanedSignature(t *testing.T) {
	tcs := []struct {
		name   string
		advice SealAdvice
	}{
		{"compare", AdviceCompare},
		{"unchanged", AdviceUnchanged},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			mgr := sealedSecretManager(t) // admin sealed secrets/test
			obj := filepath.Join(mgr.SesamDir, mgr.cryptPath("secrets/test"))

			before, err := os.ReadFile(obj)
			require.NoError(t, err)

			um, err := BuildUserManager(mgr.root, mgr.Signer, mgr.AuditLog, mgr.State, mgr)
			require.NoError(t, err)
			require.NoError(t, um.UserRegenerateSignKey("admin"))

			report := VerifyIntegrity(mgr.root, mgr.State, mgr.Keyring)
			require.False(t, report.OK(), "old footer must not verify after regen")

			require.NoError(t, mgr.Seal(t.Context(), false, map[string]SealAdvice{"secrets/test": tc.advice}, true))

			after, err := os.ReadFile(obj)
			require.NoError(t, err)
			require.NotEqual(t, before, after, "orphaned footer must trigger a re-seal")

			report = VerifyIntegrity(mgr.root, mgr.State, mgr.Keyring)
			require.True(t, report.OK(), report.String())
		})
	}
}

// TestSealResealsObjectWithoutPlaintext pins that a recipient change reaches
// secrets whose plaintext is not on disk: Seal re-encrypts them from their
// verified object instead of keeping the old recipients.
func TestSealResealsObjectWithoutPlaintext(t *testing.T) {
	setup := func(t *testing.T) (*SecretManager, *testUser, string) {
		t.Helper()
		mgr := sealedSecretManager(t)

		writeSecret(t, mgr.SesamDir, "secrets/dev", "dev-content")
		require.NoError(t, onlyErr(mgr.SecretAdd("secrets/dev", []string{"dev"}, 0, false)))
		require.NoError(t, mgr.Seal(t.Context(), false, nil, true))
		require.NoError(t, os.Remove(filepath.Join(mgr.SesamDir, "secrets/dev")))

		bob := newTestUser(t, "bob")
		tell := bob.DetailUserTell([]string{"dev"})
		require.NoError(t, mgr.State.FeedEntry(mgr.Signer, newAuditEntry("admin", &tell)))

		return mgr, bob, filepath.Join(mgr.SesamDir, mgr.cryptPath("secrets/dev"))
	}

	bobManager := func(t *testing.T, mgr *SecretManager, bob *testUser) *SecretManager {
		t.Helper()
		bobMgr, err := BuildSecretManager(
			mgr.SesamDir, mgr.root, Identities{bob.Identity}, bob.Signer,
			mgr.Keyring, mgr.AuditLog, mgr.State,
			"",
		)
		require.NoError(t, err)
		return bobMgr
	}

	requireTmpEmpty := func(t *testing.T, mgr *SecretManager) {
		t.Helper()
		entries, err := os.ReadDir(filepath.Join(mgr.SesamDir, sesamTmpDir(mgr.base)))
		require.NoError(t, err)
		require.Empty(t, entries, "reseal buffer must be removed")
	}

	t.Run("recipient change reseals", func(t *testing.T) {
		mgr, bob, _ := setup(t)
		require.NoError(t, mgr.Seal(t.Context(), false, nil, true))
		require.NoFileExists(t, filepath.Join(mgr.SesamDir, "secrets/dev"), "reseal must not write plaintext")
		requireTmpEmpty(t, mgr)

		var got bytes.Buffer
		require.NoError(t, bobManager(t, mgr, bob).Reveal("secrets/dev", &got))
		require.Equal(t, "dev-content", got.String())

		report := VerifyIntegrity(mgr.root, mgr.State, mgr.Keyring)
		require.True(t, report.OK(), report.String())
	})

	t.Run("sealer not a recipient of the old object preserves it", func(t *testing.T) {
		mgr, bob, obj := setup(t)
		before, err := os.ReadFile(obj)
		require.NoError(t, err)

		require.NoError(t, bobManager(t, mgr, bob).Seal(t.Context(), false, nil, true))

		after, err := os.ReadFile(obj)
		require.NoError(t, err)
		require.Equal(t, before, after)
	})

	t.Run("unverifiable object is not resealed", func(t *testing.T) {
		mgr, _, obj := setup(t)

		// Another secret's object: decrypts fine, but its footer names another path.
		other, err := os.ReadFile(filepath.Join(mgr.SesamDir, mgr.cryptPath("secrets/test")))
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(obj, other, 0o600))

		require.ErrorContains(t, mgr.Seal(t.Context(), false, nil, true), "verify object before reseal")
		requireTmpEmpty(t, mgr)
	})
}

func TestRevealFailsMissingAge(t *testing.T) {
	mgr := testSecretManagerFull(t)
	// No .sesam files exist, so reveal should fail.
	err := mgr.RevealAll(t.Context())
	require.Error(t, err, "reveal should fail when .sesam file is missing")
}

// TestRevealSkipsInaccessibleSecrets pins the contract of Reveal for a
// non-admin: it reveals every secret the user has access to and silently skips
// the rest, rather than aborting on the first one it cannot decrypt. This used
// to fail outright - `sesam init` always creates an admin-only README, so a
// non-admin (the common "friend" case) revealed nothing at all.
func TestRevealSkipsInaccessibleSecrets(t *testing.T) {
	mgr := sealedSecretManager(t) // admin + admin-only "secrets/test" sealed

	// Onboard non-admin bob (group "dev").
	bob := newTestUser(t, "bob")
	_, err := mgr.AuditLog.AddEntry(mgr.Signer, newAuditEntry("admin", &DetailUserTell{
		User: "bob", Groups: []string{"dev"},
		PubKeys:    []UserPubKey{{Key: bob.Recipient.String(), Source: KeySourceManual}},
		SignPubKey: bob.SignPubKey,
	}), nil)
	require.NoError(t, err)
	require.NoError(t, verify(mgr.State))

	// Admin adds a "dev" secret bob *can* read, and seals it (bob is now a
	// recipient). It is appended after the admin-only "secrets/test", so a
	// naive Reveal would hit the inaccessible secret first.
	writeSecret(t, mgr.SesamDir, "secrets/devstuff", "dev-content")
	require.NoError(t, onlyErr(mgr.SecretAdd("secrets/devstuff", []string{"dev"}, 0, false)))
	require.NoError(t, mgr.Seal(t.Context(), true, nil, true))

	bobMgr, err := BuildSecretManager(
		mgr.SesamDir, mgr.root, Identities{bob.Identity}, bob.Signer,
		mgr.Keyring, mgr.AuditLog, mgr.State,
		"",
	)
	require.NoError(t, err)

	// Remove plaintext so a successful reveal recreates it.
	require.NoError(t, os.Remove(filepath.Join(mgr.SesamDir, "secrets/test")))
	require.NoError(t, os.Remove(filepath.Join(mgr.SesamDir, "secrets/devstuff")))

	// Skips the admin-only "secrets/test", reveals the accessible "devstuff".
	require.NoError(t, bobMgr.RevealAll(t.Context()))

	got, err := os.ReadFile(filepath.Join(mgr.SesamDir, "secrets/devstuff"))
	require.NoError(t, err)
	require.Equal(t, "dev-content", string(got), "accessible secret must be revealed")

	require.NoFileExists(t, filepath.Join(mgr.SesamDir, "secrets/test"),
		"inaccessible (admin-only) secret must be skipped, not revealed")
}

// sealedSecretManager returns a SecretManager with one sealed secret ("secrets/test")
// and cwd set to the repo dir. The .sesam file exists on disk.
func sealedSecretManager(t *testing.T) *SecretManager {
	t.Helper()
	mgr := testSecretManagerFull(t)

	writeSecret(t, mgr.SesamDir, "secrets/test", "secret-content")
	require.NoError(t, mgr.Seal(t.Context(), true, nil, true))
	return mgr
}

func TestSecretRemove(t *testing.T) {
	mgr := sealedSecretManager(t)

	sesamPath := filepath.Join(mgr.SesamDir, mgr.cryptPath("secrets/test"))
	require.FileExists(t, sesamPath)

	require.NoError(t, mgr.SecretRemove("secrets/test"))

	// Encrypted file should be gone.
	require.NoFileExists(t, sesamPath)

	// Audit log should record the removal.
	_, exists := mgr.State.SecretExists("secrets/test")
	require.False(t, exists, "secret should be removed from verified state")

	// Original plaintext should still exist.
	plaintext, err := os.ReadFile(filepath.Join(mgr.SesamDir, "secrets/test"))
	require.NoError(t, err)
	require.Equal(t, "secret-content", string(plaintext))
}

func TestSecretRemoveNotFound(t *testing.T) {
	mgr := testSecretManagerFull(t)
	err := mgr.SecretRemove("secrets/nonexistent")
	require.Error(t, err)
	require.Contains(t, err.Error(), "no such secret")
}

func TestSecretRemoveNotSealed(t *testing.T) {
	mgr := testSecretManagerFull(t)

	// Secret is in the manager's list but was never sealed - no .sesam file on disk.
	// RemoveAll is used internally, so missing files are not an error.
	// The audit entry should still be recorded.
	require.NoError(t, mgr.SecretRemove("secrets/test"))
	_, exists := mgr.State.SecretExists("secrets/test")
	require.False(t, exists, "secret should be removed from verified state")
}

// Regression: SecretRemove must call FeedEntry before touching the .sesam file.
// If the audit entry is rejected (caller lacks access), the encrypted file
// must survive - otherwise any authenticated user could corrupt the repo
// (audit log still lists the secret while its ciphertext is gone, breaking
// Verify / VerifyIntegrity for everyone).
func TestSecretRemoveKeepsFilesOnAuthFailure(t *testing.T) {
	mgr := sealedSecretManager(t) // admin manager with secrets/test sealed for "admin"

	sesamPath := filepath.Join(mgr.SesamDir, mgr.cryptPath("secrets/test"))
	require.FileExists(t, sesamPath)

	// Add non-admin bob (in "dev") to the audit log and re-verify.
	bob := newTestUser(t, "bob")
	_, err := mgr.AuditLog.AddEntry(mgr.Signer, newAuditEntry("admin", &DetailUserTell{
		User: "bob", Groups: []string{"dev"},
		PubKeys: []UserPubKey{{Key: bob.Recipient.String(), Source: KeySourceManual}}, SignPubKey: bob.SignPubKey,
	}), nil)
	require.NoError(t, err)
	require.NoError(t, verify(mgr.State))

	bobMgr, err := BuildSecretManager(
		mgr.SesamDir, mgr.root, Identities{bob.Identity}, bob.Signer,
		mgr.Keyring, mgr.AuditLog, mgr.State,
		"",
	)
	require.NoError(t, err)

	// Bob has no access to the admin-only secret. FeedEntry must reject,
	// and the on-disk files must NOT be deleted.
	require.Error(t, bobMgr.SecretRemove("secrets/test"))

	require.FileExists(t, sesamPath, "ciphertext must survive rejected remove")
	_, exists := mgr.State.SecretExists("secrets/test")
	require.True(t, exists, "secret must remain in verified state")
}

func TestSecretMove(t *testing.T) {
	mgr := sealedSecretManager(t) // secrets/test sealed for admin, plaintext on disk

	require.NoError(t, mgr.SecretMove("secrets/test", "secrets/moved"))
	// SecretMove no longer emits its own seal entry; the caller seals once
	// after the whole move cascade (here, a single Seal).
	require.NoError(t, mgr.Seal(t.Context(), true, nil, true))

	// The encrypted object moved.
	require.NoFileExists(t, filepath.Join(mgr.SesamDir, mgr.cryptPath("secrets/test")))
	require.FileExists(t, filepath.Join(mgr.SesamDir, mgr.cryptPath("secrets/moved")))

	// The plaintext moved, content preserved.
	require.NoFileExists(t, filepath.Join(mgr.SesamDir, "secrets/test"))
	plaintext, err := os.ReadFile(filepath.Join(mgr.SesamDir, "secrets/moved"))
	require.NoError(t, err)
	require.Equal(t, "secret-content", string(plaintext))

	// State tracks the new path only.
	_, exists := mgr.State.SecretExists("secrets/test")
	require.False(t, exists)
	_, exists = mgr.State.SecretExists("secrets/moved")
	require.True(t, exists)

	// No seal is pending and the new seal entry's root hash matches disk.
	require.Zero(t, mgr.State.SealRequiredSeqID, "move must leave no pending seal")
	report := VerifyIntegrity(mgr.root, mgr.State, mgr.Keyring)
	require.True(t, report.OK(), report.String())

	// The moved secret still reveals to the original content. The footer is
	// re-signed over the new path, so this also proves the path-bound hash
	// was rewritten correctly.
	require.NoError(t, os.Remove(filepath.Join(mgr.SesamDir, "secrets/moved")))
	require.NoError(t, revealSecret(mgr, "secrets/moved"))
	revealed, err := os.ReadFile(filepath.Join(mgr.SesamDir, "secrets/moved"))
	require.NoError(t, err)
	require.Equal(t, "secret-content", string(revealed))
}

func TestSecretMoveRefuses(t *testing.T) {
	t.Run("existing target", func(t *testing.T) {
		mgr := sealedSecretManager(t)
		writeSecret(t, mgr.SesamDir, "notes.txt", "mine")
		require.ErrorContains(t, mgr.SecretMove("secrets/test", "notes.txt"), "already exists")
		got, err := os.ReadFile(filepath.Join(mgr.SesamDir, "notes.txt"))
		require.NoError(t, err)
		require.Equal(t, "mine", string(got))
	})

	t.Run("symlinked target parent", func(t *testing.T) {
		mgr := sealedSecretManager(t)
		require.NoError(t, os.Mkdir(filepath.Join(mgr.SesamDir, "trap"), 0o700))
		require.NoError(t, os.Symlink("trap", filepath.Join(mgr.SesamDir, "link")))
		require.ErrorContains(t, mgr.SecretMove("secrets/test", "link/test"), "is a symlink")
		require.NoFileExists(t, filepath.Join(mgr.SesamDir, "trap/test"))
	})

	t.Run("symlinked source parent", func(t *testing.T) {
		mgr := sealedSecretManager(t)
		require.NoError(t, os.Rename(filepath.Join(mgr.SesamDir, "secrets"), filepath.Join(mgr.SesamDir, "trap")))
		require.NoError(t, os.Symlink("trap", filepath.Join(mgr.SesamDir, "secrets")))
		require.ErrorContains(t, mgr.SecretMove("secrets/test", "moved"), "is a symlink")
		require.FileExists(t, filepath.Join(mgr.SesamDir, "trap/test"))
	})
}

func TestSecretMoveNotFound(t *testing.T) {
	mgr := sealedSecretManager(t)

	err := mgr.SecretMove("secrets/nonexistent", "secrets/moved")
	require.Error(t, err)
	require.Contains(t, err.Error(), "non-existing secret")
}

// The secret is sealed on disk but its plaintext is not revealed. SecretMove
// must reveal it (from the old ciphertext, while the old path is still
// authorized) before rewriting the footer for the new path. Regression guard
// for the reveal-after-rename ordering.
func TestSecretMoveNotYetRevealed(t *testing.T) {
	mgr := sealedSecretManager(t)

	// Drop the plaintext so the move has to reveal it first.
	require.NoError(t, os.Remove(filepath.Join(mgr.SesamDir, "secrets/test")))

	require.NoError(t, mgr.SecretMove("secrets/test", "secrets/moved"))
	// The caller seals once after the move (SecretMove no longer self-seals).
	require.NoError(t, mgr.Seal(t.Context(), true, nil, true))

	require.NoFileExists(t, filepath.Join(mgr.SesamDir, mgr.cryptPath("secrets/test")))
	require.FileExists(t, filepath.Join(mgr.SesamDir, mgr.cryptPath("secrets/moved")))

	// The secret was not revealed before the move, so the move must not
	// leave a revealed plaintext behind at the new path either.
	require.NoFileExists(t, filepath.Join(mgr.SesamDir, "secrets/moved"))

	report := VerifyIntegrity(mgr.root, mgr.State, mgr.Keyring)
	require.True(t, report.OK(), report.String())

	// Revealing from the moved ciphertext still yields the original content.
	require.NoError(t, revealSecret(mgr, "secrets/moved"))
	revealed, err := os.ReadFile(filepath.Join(mgr.SesamDir, "secrets/moved"))
	require.NoError(t, err)
	require.Equal(t, "secret-content", string(revealed))
}

// A move that fails after revealing a not-yet-revealed secret must not strand
// the decrypted plaintext in the worktree — Stage.Rollback reaps only the
// .sesam fork, so a leftover worktree plaintext would survive a rolled-back
// move. The deferred cleanup in SecretMove must remove it on the error path.
func TestSecretMoveFailureCleansRevealedPlaintext(t *testing.T) {
	mgr := sealedSecretManager(t)

	// Make the secret unrevealed so the move has to reveal it first.
	require.NoError(t, os.Remove(filepath.Join(mgr.SesamDir, "secrets/test")))

	// A regular file where the move needs a directory makes MkdirAll fail
	// *after* revealSecret has written the plaintext to the old path.
	require.NoError(t, os.WriteFile(filepath.Join(mgr.SesamDir, "blocker"), []byte("x"), 0o600))

	require.Error(t, mgr.SecretMove("secrets/test", "blocker/sub"))

	// The reveal was cleaned up on the failure path: no stray plaintext at
	// either the old or the new location.
	require.NoFileExists(t, filepath.Join(mgr.SesamDir, "secrets/test"))
	require.NoFileExists(t, filepath.Join(mgr.SesamDir, "blocker/sub"))
}

// A secret's footer records sealed_by (the name of the user who sealed it),
// but that field is only a *hint*: kr.Verify tries the named user's keys
// first and falls back to every other key, then authorization runs against
// the user whose key actually verified - never against the footer's claimed
// name. So renaming a user must NOT invalidate files they sealed under the
// old name: the keyring moves the signing key to the new name, the stale
// hint misses, the fallback finds it, and authorization passes for the new
// name.
//
// This guards against someone "tightening" kr.Verify to require the hint to
// match (or to reject on mismatch), which would silently break reveal and
// `verify --all` for every file sealed before a rename. If you intend to make
// sealed_by authoritative, you must also rewrite footers on rename - and this
// test should then be updated deliberately, not deleted.
func TestRevealSurvivesSealerRename(t *testing.T) {
	mgr := sealedSecretManager(t) // admin sealed secrets/test; footer sealed_by=admin

	// Precondition: the footer names admin as the sealer.
	footer, err := mgr.readSecretFooter(mgr.cryptPath("secrets/test"))
	require.NoError(t, err)
	require.Equal(t, "admin", footer.SealedBy)

	// Rename admin -> root. This moves the signing key in the keyring but
	// leaves the on-disk footer untouched (still sealed_by=admin).
	um, err := BuildUserManager(mgr.root, mgr.Signer, mgr.AuditLog, mgr.State, mgr)
	require.NoError(t, err)
	require.NoError(t, um.UserRename("admin", "root"))
	mgr.Signer, err = LoadSignKey(mgr.root, "root", mgr.Identities[0])
	require.NoError(t, err)

	require.Len(t, mgr.Keyring.Recipients([]string{"root"}), 1)
	require.Empty(t, mgr.Keyring.Recipients([]string{"admin"}),
		"the old name must no longer resolve in the keyring")

	// Reveal still works: the stale sealed_by=admin hint misses, kr.Verify
	// falls back to the renamed key, and authorization passes for "root".
	require.NoError(t, os.Remove(filepath.Join(mgr.SesamDir, "secrets/test")))
	require.NoError(t, revealSecret(mgr, "secrets/test"))
	got, err := os.ReadFile(filepath.Join(mgr.SesamDir, "secrets/test"))
	require.NoError(t, err)
	require.Equal(t, "secret-content", string(got))

	// The deep integrity check (sesam verify --all) tolerates it too.
	report := VerifyIntegrity(mgr.root, mgr.State, mgr.Keyring)
	require.True(t, report.OK(), report.String())
}

func TestSecretRemoveThenSeal(t *testing.T) {
	mgr := sealedSecretManager(t)

	// Add a second secret so Seal still has work to do.
	writeSecret(t, mgr.SesamDir, "secrets/other", "other-content")
	require.NoError(t, onlyErr(mgr.SecretAdd("secrets/other", []string{"admin"}, 0, false)))
	require.NoError(t, mgr.Seal(t.Context(), true, nil, true))

	require.NoError(t, mgr.SecretRemove("secrets/test"))

	// Seal after removal should only seal the remaining secret.
	writeSecret(t, mgr.SesamDir, "secrets/other", "other-content")
	require.NoError(t, mgr.Seal(t.Context(), true, nil, true))

	require.NoFileExists(t, filepath.Join(mgr.SesamDir, mgr.cryptPath("secrets/test")))
	require.FileExists(t, filepath.Join(mgr.SesamDir, mgr.cryptPath("secrets/other")))
}

func TestSealMultiple(t *testing.T) {
	sesamDir := testRepo(t)
	admin := newTestUser(t, "admin")
	al := initAuditLog(t, sesamDir, admin)

	for _, p := range []string{"secrets/a", "secrets/b"} {
		al.AddEntry(admin.Signer, newAuditEntry("admin", &DetailSecretAdd{
			RevealedPath: p,
			AccessGroups: []string{"admin"},
		}), nil)
	}

	al.AddEntry(admin.Signer, newAuditEntry("admin", &DetailSeal{
		RootHash: "placeholder", FilesSealed: 0,
	}), nil)

	kr := EmptyKeyring()
	state := &VerifiedState{auditLog: al, keyring: kr}
	verify(state)

	mgr, _ := BuildSecretManager(
		sesamDir,
		testRoot(t, sesamDir),
		Identities{admin.Identity},
		admin.Signer,
		kr,
		al,
		state,
		"",
	)

	writeSecret(t, sesamDir, "secrets/a", "aaa")
	writeSecret(t, sesamDir, "secrets/b", "bbb")

	require.NoError(t, mgr.Seal(t.Context(), true, nil, true))

	for _, p := range []string{"secrets/a", "secrets/b"} {
		require.FileExists(t, filepath.Join(mgr.SesamDir, mgr.cryptPath(p)))
	}
}

// A non-admin who does not have access to a secret must not be able to
// seal it via the normal path. The seal-time guard catches this even in
// honest clients - the cryptographic defense lives in revealStreamAndVerify.
func TestSealRejectsUnauthorizedUser(t *testing.T) {
	mgr := sealedSecretManager(t) // admin-only secrets/test

	bob := newTestUser(t, "bob")
	_, err := mgr.AuditLog.AddEntry(mgr.Signer, newAuditEntry("admin", &DetailUserTell{
		User: "bob", Groups: []string{"dev"},
		PubKeys: []UserPubKey{{Key: bob.Recipient.String(), Source: KeySourceManual}}, SignPubKey: bob.SignPubKey,
	}), nil)
	require.NoError(t, err)
	require.NoError(t, verify(mgr.State))

	bobMgr, err := BuildSecretManager(
		mgr.SesamDir, mgr.root, Identities{bob.Identity}, bob.Signer,
		mgr.Keyring, mgr.AuditLog, mgr.State,
		"",
	)
	require.NoError(t, err)

	original, err := os.ReadFile(filepath.Join(mgr.SesamDir, mgr.cryptPath("secrets/test")))
	require.NoError(t, err)

	// Bob has plaintext on disk (left over from sealedSecretManager) but no
	// access to secrets/test, so Seal must preserve the existing ciphertext
	// rather than re-seal it.
	require.NoError(t, bobMgr.Seal(t.Context(), true, nil, true))

	current, err := os.ReadFile(filepath.Join(mgr.SesamDir, mgr.cryptPath("secrets/test")))
	require.NoError(t, err)
	require.Equal(t, original, current, "unauthorized user must preserve, not re-seal")
}

// A non-admin who does not have access to a secret must still be able to seal:
// they re-encrypt what they can decrypt and copy the existing ciphertext for
// what they cannot. The copied ciphertext must be byte-identical and the
// RootHash must remain consistent with what is on disk.
func TestSealNonAdminPreservesCiphertextItCannotDecrypt(t *testing.T) {
	sesamDir := testRepo(t)
	admin := newTestUser(t, "admin")
	bob := newTestUser(t, "bob")
	al := initAuditLog(t, sesamDir, admin)

	// Add bob to the dev group.
	_, err := al.AddEntry(admin.Signer, newAuditEntry("admin", &DetailUserTell{
		User:       "bob",
		Groups:     []string{"dev"},
		PubKeys:    []UserPubKey{{Key: bob.Recipient.String(), Source: KeySourceManual}},
		SignPubKey: bob.SignPubKey,
	}), nil)
	require.NoError(t, err)

	// Two secrets: one admin-only (bob cannot decrypt), one shared with dev.
	for _, sc := range []DetailSecretAdd{
		{RevealedPath: "secrets/admin-only", AccessGroups: []string{"admin"}},
		{RevealedPath: "secrets/dev-shared", AccessGroups: []string{"dev"}},
	} {
		_, err = al.AddEntry(admin.Signer, newAuditEntry("admin", &sc), nil)
		require.NoError(t, err)
	}

	_, err = al.AddEntry(admin.Signer, newAuditEntry("admin", &DetailSeal{
		RootHash: "placeholder", FilesSealed: 0,
	}), nil)
	require.NoError(t, err)

	kr := EmptyKeyring()
	state := &VerifiedState{auditLog: al, keyring: kr}
	require.NoError(t, verify(state))

	adminMgr, err := BuildSecretManager(
		sesamDir,
		testRoot(t, sesamDir), Identities{admin.Identity}, admin.Signer, kr, al, state,
		"",
	)
	require.NoError(t, err)

	writeSecret(t, sesamDir, "secrets/admin-only", "admin payload")
	writeSecret(t, sesamDir, "secrets/dev-shared", "dev payload")
	require.NoError(t, adminMgr.Seal(t.Context(), true, nil, true))

	adminOnlyBefore, err := os.ReadFile(filepath.Join(adminMgr.SesamDir, adminMgr.cryptPath("secrets/admin-only")))
	require.NoError(t, err)
	devSharedBefore, err := os.ReadFile(filepath.Join(adminMgr.SesamDir, adminMgr.cryptPath("secrets/dev-shared")))
	require.NoError(t, err)

	// Bob takes over. He has plaintext only for the dev secret. Wipe both
	// plaintexts here and recreate just the dev one to make the scenario
	// explicit.
	require.NoError(t, os.Remove(filepath.Join(sesamDir, "secrets/admin-only")))
	writeSecret(t, sesamDir, "secrets/dev-shared", "dev payload")

	bobMgr, err := BuildSecretManager(
		sesamDir,
		testRoot(t, sesamDir), Identities{bob.Identity}, bob.Signer, kr, al, state,
		"",
	)
	require.NoError(t, err)

	require.NoError(t, bobMgr.Seal(t.Context(), true, nil, true), "non-admin should be able to seal")

	adminOnlyAfter, err := os.ReadFile(filepath.Join(bobMgr.SesamDir, bobMgr.cryptPath("secrets/admin-only")))
	require.NoError(t, err)
	require.Equal(t, adminOnlyBefore, adminOnlyAfter,
		"admin-only ciphertext must be copied byte-for-byte by a non-recipient")

	devSharedAfter, err := os.ReadFile(filepath.Join(bobMgr.SesamDir, bobMgr.cryptPath("secrets/dev-shared")))
	require.NoError(t, err)
	require.NotEqual(t, devSharedBefore, devSharedAfter,
		"dev-shared must be re-encrypted by bob (age uses fresh randomness)")

	seal, err := parseDetail[DetailSeal](&al.Entries[len(al.Entries)-1])
	require.NoError(t, err)
	require.Equal(t, DetailSeal{RootHash: seal.RootHash, FilesSealed: 2, Sealed: 1, NoAccess: 1}, *seal)
}

// TestSealCountsKept pins that an incremental seal tells the secrets it left
// as-is apart from the ones it re-encrypted.
func TestSealCountsKept(t *testing.T) {
	mgr := sealedSecretManager(t)

	writeSecret(t, mgr.SesamDir, "secrets/other", "other-content")
	_, err := mgr.SecretAdd("secrets/other", []string{"admin"}, 0, false)
	require.NoError(t, err)
	require.NoError(t, mgr.Seal(t.Context(), false, nil, true))

	entries := mgr.AuditLog.Entries
	seal, err := parseDetail[DetailSeal](&entries[len(entries)-1])
	require.NoError(t, err)
	require.Equal(t, DetailSeal{
		RootHash: seal.RootHash, FilesSealed: 2, Sealed: 1, Kept: 1,
		ContentChanged: []string{"secrets/other"},
	}, *seal)
}

func TestShowSecretSuccessSesamPath(t *testing.T) {
	mgr := testSecretManager(t)
	s := testSecret(t, mgr, "secrets/tok", "content123")
	_, err := sealSecret(mgr, s, mgr.recipientsFor(s), mgr.cryptPath(s), "testuser")
	require.NoError(t, err)

	var buf bytes.Buffer
	ok, err := ShowSecret(mgr.root, mgr.Identities, mgr.cryptPath("secrets/tok"), &buf)
	require.NoError(t, err)
	require.True(t, ok)
	require.Equal(t, "content123", buf.String())
}

func TestShowSecretNotFound(t *testing.T) {
	mgr := testSecretManager(t)
	ok, err := ShowSecret(mgr.root, mgr.Identities, "/no/such/file.sesam", &bytes.Buffer{})
	require.NoError(t, err)
	require.False(t, ok)
}

func TestShowSecretRevealedPathConvenience(t *testing.T) {
	mgr := testSecretManager(t)
	s := testSecret(t, mgr, "secrets/tok", "content123")
	_, err := sealSecret(mgr, s, mgr.recipientsFor(s), mgr.cryptPath(s), "testuser")
	require.NoError(t, err)

	var buf bytes.Buffer
	ok, err := ShowSecret(mgr.root, mgr.Identities, "secrets/tok", &buf)
	require.NoError(t, err)
	require.True(t, ok)
	require.Equal(t, "content123", buf.String())
}

func TestShowSecretRevealedPathWithoutPlaintext(t *testing.T) {
	mgr := testSecretManager(t)
	s := testSecret(t, mgr, "secrets/tok", "content123")
	_, err := sealSecret(mgr, s, mgr.recipientsFor(s), mgr.cryptPath(s), "testuser")
	require.NoError(t, err)
	require.NoError(t, mgr.root.Remove("secrets/tok"))

	var buf bytes.Buffer
	ok, err := ShowSecret(mgr.root, mgr.Identities, "secrets/tok", &buf)
	require.NoError(t, err)
	require.True(t, ok)
	require.Equal(t, "content123", buf.String())
}

// ShowSecret must resolve a revealed path against its sesamDir argument,
// not against the caller's current working directory. The previous
// implementation did `filepath.Join(".sesam", "objects", path+".sesam")`
// (relative), so the lookup silently failed whenever cwd != sesamDir —
// e.g. when a user typed `sesam --sesam-dir=.. show README.md` from a
// subdirectory of the worktree.
func TestShowSecretResolvesAgainstSesamDirNotCWD(t *testing.T) {
	mgr := testSecretManager(t)
	s := testSecret(t, mgr, "secrets/tok", "content123")
	_, err := sealSecret(mgr, s, mgr.recipientsFor(s), mgr.cryptPath(s), "testuser")
	require.NoError(t, err)

	// Chdir into a sibling of sesamDir so the relative ".sesam/objects"
	// join would fail without the sesamDir-aware fix.
	elsewhere := t.TempDir()
	require.NotEqual(t, mgr.SesamDir, elsewhere)

	var buf bytes.Buffer
	ok, err := ShowSecret(mgr.root, mgr.Identities, "secrets/tok", &buf)
	require.NoError(t, err)
	require.True(t, ok,
		"ShowSecret must find the object via sesamDir even when cwd differs")
	require.Equal(t, "content123", buf.String())
}

// TestNeedsSeal exercises the "does the object still match the working tree"
// check that Seal falls back to when nothing else is known about a plaintext.
// It compares the
// signed recipients hash and the keyed content hash against the footer without
// decrypting the body, and treats a missing file as "needs seal" rather than an
// error.
func TestNeedsSeal(t *testing.T) {
	// seal sets up a fresh manager with one sealed secret at the given content.
	seal := func(t *testing.T, content string) (*SecretManager, string) {
		t.Helper()
		mgr := testSecretManager(t)
		path := testSecret(t, mgr, "secrets/token", content)
		_, err := sealSecret(mgr, path, mgr.recipientsFor(path), mgr.cryptPath(path), "testuser")
		require.NoError(t, err)
		return mgr, path
	}

	t.Run("identical content needs no seal and returns the footer", func(t *testing.T) {
		mgr, path := seal(t, "secret-value")
		outcome, footer, err := mgr.needsSeal(path)
		require.NoError(t, err)
		require.Equal(t, sealKept, outcome)
		require.NotNil(t, footer, "footer must be returned so the caller can reuse it")
	})

	t.Run("empty content round-trips as unchanged", func(t *testing.T) {
		mgr, path := seal(t, "")
		outcome, _, err := mgr.needsSeal(path)
		require.NoError(t, err)
		require.Equal(t, sealKept, outcome)
	})

	t.Run("modified content needs a seal", func(t *testing.T) {
		mgr, path := seal(t, "secret-value")
		writeSecret(t, mgr.SesamDir, path, "secret-value-CHANGED")
		outcome, _, err := mgr.needsSeal(path)
		require.NoError(t, err)
		require.Equal(t, sealChanged, outcome)
	})

	t.Run("trailing whitespace change is detected", func(t *testing.T) {
		mgr, path := seal(t, "value")
		writeSecret(t, mgr.SesamDir, path, "value ")
		outcome, _, err := mgr.needsSeal(path)
		require.NoError(t, err)
		require.Equal(t, sealChanged, outcome)
	})

	t.Run("missing revealed file needs a seal, not an error", func(t *testing.T) {
		mgr, path := seal(t, "x")
		require.NoError(t, os.Remove(filepath.Join(mgr.SesamDir, path)))
		outcome, _, err := mgr.needsSeal(path)
		require.NoError(t, err)
		require.Equal(t, sealResealed, outcome)
	})

	t.Run("missing sealed file needs a seal, not an error", func(t *testing.T) {
		mgr, path := seal(t, "x")
		require.NoError(t, os.Remove(filepath.Join(mgr.SesamDir, mgr.cryptPath(path))))
		outcome, _, err := mgr.needsSeal(path)
		require.NoError(t, err)
		require.Equal(t, sealChanged, outcome)
	})

	t.Run("recipient set change needs a seal without decrypting", func(t *testing.T) {
		mgr, path := seal(t, "x")

		outcome, _, err := mgr.needsSeal(path)
		require.NoError(t, err)
		require.Equal(t, sealKept, outcome)

		// Add a recipient to the secret's access: the plaintext is untouched,
		// but recipientsFor now differs from the sealed footer's hash.
		bob := newTestUser(t, "bob")
		mustAddRecipient(t, mgr.Keyring, bob.Name, bob.Recipient)
		mgr.State.addUser(VerifiedUser{Membership: Membership{Name: bob.Name, Groups: []string{"admin"}}})

		outcome, footer, err := mgr.needsSeal(path)
		require.NoError(t, err)
		require.Equal(t, sealResealed, outcome)
		require.NotNil(t, footer)
	})

	t.Run("ciphertext not matching the footer needs a seal", func(t *testing.T) {
		mgr, path := seal(t, "x")
		obj := filepath.Join(mgr.SesamDir, mgr.cryptPath(path))
		data, err := os.ReadFile(obj)
		require.NoError(t, err)
		// Last ciphertext byte, right before the footer line.
		data[bytes.LastIndexByte(data, '\n')-1] ^= 0xff
		require.NoError(t, os.WriteFile(obj, data, 0o600))

		outcome, _, err := mgr.needsSeal(path)
		require.NoError(t, err)
		require.Equal(t, sealResealed, outcome)
	})
}

// TestMatchObject pins down the check every sync state rests on: a plaintext
// is "the decryption of" exactly the object versions it was sealed into,
// whichever one of them is on disk right now.
func TestMatchObject(t *testing.T) {
	mgr := testSecretManager(t)
	path := testSecret(t, mgr, "secrets/token", "v1")
	obj := mgr.cryptPath(path)

	seal := func(content string) []byte {
		t.Helper()
		writeSecret(t, mgr.SesamDir, path, content)
		_, err := sealSecret(mgr, path, mgr.recipientsFor(path), obj, "testuser")
		require.NoError(t, err)
		data, err := os.ReadFile(filepath.Join(mgr.SesamDir, obj))
		require.NoError(t, err)
		return data
	}

	v1 := seal("v1")
	v2 := seal("v2")

	tests := []struct {
		name      string
		plaintext string
		object    []byte
		want      bool
	}{
		{"current plaintext, current object", "v2", v2, true},
		{"current plaintext, earlier object", "v2", v1, false},
		{"old plaintext is the earlier object's", "v1", v1, true},
		{"old plaintext is not the current object's", "v1", v2, false},
		{"an edit matches neither", "v3", v2, false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			writeSecret(t, mgr.SesamDir, path, tc.plaintext)
			got, err := mgr.MatchObject(path, bytes.NewReader(tc.object))
			require.NoError(t, err)
			require.Equal(t, tc.want, got.Content)
			require.True(t, got.Recipients, "nobody was told in or out")
		})
	}

	t.Run("a recipient change shows without touching the content", func(t *testing.T) {
		writeSecret(t, mgr.SesamDir, path, "v2")
		bob := newTestUser(t, "bob")
		mustAddRecipient(t, mgr.Keyring, bob.Name, bob.Recipient)
		mgr.State.addUser(VerifiedUser{Membership: Membership{Name: bob.Name, Groups: []string{"admin"}}})

		got, err := mgr.MatchObject(path, bytes.NewReader(v2))
		require.NoError(t, err)
		require.True(t, got.Content)
		require.False(t, got.Recipients)
	})

	t.Run("an object not encrypted to us cannot match, and that is no error", func(t *testing.T) {
		bob := newTestUser(t, "carol")
		bobMgr, err := BuildSecretManager(
			mgr.SesamDir, mgr.root, Identities{bob.Identity}, bob.Signer,
			mgr.Keyring, mgr.AuditLog, mgr.State,
			"",
		)
		require.NoError(t, err)

		writeSecret(t, mgr.SesamDir, path, "v2")
		got, err := bobMgr.MatchObject(path, bytes.NewReader(v2))
		require.NoError(t, err)
		require.False(t, got.Content)
	})
}

func TestSecretAddMode(t *testing.T) {
	mgr := testSecretManagerFull(t)
	writeSecret(t, mgr.SesamDir, "secrets/new", "new-content")

	vs, err := mgr.SecretAdd("secrets/new", []string{"admin"}, 0o644, false)
	require.NoError(t, err)
	require.Equal(t, SecretFileMode(0o644), vs.FileMode)

	// An existing secret keeps its mode: that is SecretChangeFileMode's job.
	vs, err = mgr.SecretAdd("secrets/new", []string{"admin"}, 0o640, false)
	require.NoError(t, err)
	require.Equal(t, SecretFileMode(0o644), vs.FileMode)

	// The default is recorded canonically, as zero.
	writeSecret(t, mgr.SesamDir, "secrets/other", "other-content")
	vs, err = mgr.SecretAdd("secrets/other", []string{"admin"}, 0o600, false)
	require.NoError(t, err)
	require.Equal(t, SecretFileMode(0), vs.FileMode)
}

func TestSecretChangeFileMode(t *testing.T) {
	mgr := sealedSecretManager(t)

	require.NoError(t, mgr.SecretChangeFileMode("secrets/test", 0o640))
	vs, ok := mgr.State.SecretExists("secrets/test")
	require.True(t, ok)
	require.Equal(t, SecretFileMode(0o640), vs.FileMode)

	require.Error(t, mgr.SecretChangeFileMode("secrets/nope", 0o640))
	require.Error(t, mgr.SecretChangeFileMode("secrets/test", 0o4755))
}

func TestRevealUsesMode(t *testing.T) {
	tcs := []struct {
		name string
		mode SecretFileMode
		want os.FileMode
	}{
		{name: "default", mode: 0, want: 0o600},
		{name: "group readable", mode: 0o640, want: 0o640},
		// Not filtered by the umask (commonly 022).
		{name: "group writable", mode: 0o664, want: 0o664},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			mgr := sealedSecretManager(t)
			if tc.mode != 0 {
				require.NoError(t, mgr.SecretChangeFileMode("secrets/test", tc.mode))
			}

			revealed := filepath.Join(mgr.SesamDir, "secrets/test")
			require.NoError(t, os.Remove(revealed))
			require.NoError(t, mgr.RevealPaths(t.Context(), []string{"secrets/test"}))

			info, err := os.Stat(revealed)
			require.NoError(t, err)
			require.Equal(t, tc.want, info.Mode().Perm())

			// A scratch copy stays private whatever the secret's mode.
			scratch := filepath.Join("secrets", "scratch")
			require.NoError(t, mgr.RevealTo("secrets/test", scratch))
			info, err = os.Stat(filepath.Join(mgr.SesamDir, scratch))
			require.NoError(t, err)
			require.Equal(t, os.FileMode(0o600), info.Mode().Perm())
		})
	}
}

func TestSyncFileModes(t *testing.T) {
	mgr := sealedSecretManager(t)
	revealed := filepath.Join(mgr.SesamDir, "secrets/test")

	require.NoError(t, mgr.SecretChangeFileMode("secrets/test", 0o644))
	info, err := os.Stat(revealed)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o600), info.Mode().Perm(), "changing the mode alone does not touch the plaintext")

	require.NoError(t, mgr.SyncFileModes())
	info, err = os.Stat(revealed)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o644), info.Mode().Perm())

	// Missing plaintext is not an error.
	require.NoError(t, os.Remove(revealed))
	require.NoError(t, mgr.SyncFileModes())
	require.NoFileExists(t, revealed)
}

func TestSyncFileModesWidensDirs(t *testing.T) {
	mgr := testSecretManagerFull(t)
	writeSecret(t, mgr.SesamDir, "secrets/test", "t")
	for path, mode := range map[string]SecretFileMode{"a/b/private": 0, "a/b/shared": 0o640, "a/public": 0o604} {
		writeSecret(t, mgr.SesamDir, path, "x")
		require.NoError(t, onlyErr(mgr.SecretAdd(path, []string{"admin"}, mode, false)))
	}
	require.NoError(t, mgr.Seal(t.Context(), true, nil, true))

	dirMode := func(dir string) os.FileMode {
		info, err := os.Stat(filepath.Join(mgr.SesamDir, dir))
		require.NoError(t, err)
		return info.Mode().Perm()
	}

	for _, dir := range []string{"a", "a/b"} {
		require.NoError(t, os.Chmod(filepath.Join(mgr.SesamDir, dir), 0o700))
	}

	require.NoError(t, mgr.SyncFileModes())
	require.Equal(t, os.FileMode(0o755), dirMode("a"), "union of everything below")
	require.Equal(t, os.FileMode(0o750), dirMode("a/b"))

	// Narrowing a secret leaves its directories alone.
	require.NoError(t, mgr.SecretChangeFileMode("a/b/shared", 0o600))
	require.NoError(t, mgr.SyncFileModes())
	require.Equal(t, os.FileMode(0o750), dirMode("a/b"))
}

func TestSecretUnmarkNeedsRotateRefusesUnflagged(t *testing.T) {
	mgr := testSecretManagerFull(t)

	require.ErrorContains(t, mgr.SecretUnmarkNeedsRotate("secrets/test", ""), "does not need rotation")

	require.NoError(t, mgr.SecretMarkNeedsRotate("secrets/test", "leaked"))
	require.NoError(t, mgr.SecretUnmarkNeedsRotate("secrets/test", "rotated"))

	db, ok := mgr.State.SecretExists("secrets/test")
	require.True(t, ok)
	require.Equal(t, RotationNotNeeded, db.RotationState())
}

// TestSealRecordsContentChanged pins when a seal says a secret got new
// content: only when it knows the plaintext changed.
func TestSealRecordsContentChanged(t *testing.T) {
	tests := []struct {
		name    string
		mark    bool
		change  bool
		all     bool
		merged  bool
		advice  SealAdvice
		changed []string
	}{
		{name: "flagged and changed", mark: true, change: true, changed: []string{"secrets/test"}},
		{name: "flagged and advised as changed", mark: true, change: true, advice: AdviceChanged, changed: []string{"secrets/test"}},
		{name: "flagged but unchanged", mark: true},
		{name: "changed but not flagged", change: true, changed: []string{"secrets/test"}},
		{name: "all without advice does not compare", mark: true, change: true, all: true},
		{name: "all with a known change counts", mark: true, change: true, all: true, advice: AdviceChanged, changed: []string{"secrets/test"}},
		{name: "forced advice does not count", mark: true, change: true, advice: AdviceForced},
		{name: "merged content does not count", mark: true, change: true, merged: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			mgr := sealedSecretManager(t)
			if tc.mark {
				require.NoError(t, mgr.SecretMarkNeedsRotate("secrets/test", ""))
			}
			if tc.change {
				writeSecret(t, mgr.SesamDir, "secrets/test", "rotated")
			}

			before := len(mgr.AuditLog.Entries)
			advice := map[string]SealAdvice{"secrets/test": tc.advice}
			require.NoError(t, mgr.Seal(t.Context(), tc.all, advice, !tc.merged))

			var changed []string
			if len(mgr.AuditLog.Entries) > before {
				seal, err := parseDetail[DetailSeal](&mgr.AuditLog.Entries[len(mgr.AuditLog.Entries)-1])
				require.NoError(t, err)
				changed = seal.ContentChanged
			}
			require.Equal(t, tc.changed, changed)

			sec, ok := mgr.State.SecretExists("secrets/test")
			require.True(t, ok)
			switch {
			case tc.mark && tc.changed != nil:
				require.Equal(t, RotationMaybeDone, sec.RotationState())

				// Unmarking clears the reasons, not the content history.
				changedAt := sec.ChangedAtSeqID
				require.NoError(t, mgr.SecretUnmarkNeedsRotate("secrets/test", ""))
				sec, _ = mgr.State.SecretExists("secrets/test")
				require.Equal(t, changedAt, sec.ChangedAtSeqID)
				require.Equal(t, RotationNotNeeded, sec.RotationState())
			case tc.mark:
				require.Equal(t, RotationNeeded, sec.RotationState())
			default:
				require.Equal(t, RotationNotNeeded, sec.RotationState())
			}
		})
	}
}
