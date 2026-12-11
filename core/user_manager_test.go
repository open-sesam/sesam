package core

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"

	"filippo.io/age"
	"github.com/stretchr/testify/require"
)

// buildTestUserManager creates a UserManager backed by a fresh audit log with admin as the signer.
func buildTestUserManager(t *testing.T) (*UserManager, *testUser) {
	t.Helper()
	sesamDir := testRepo(t)
	admin := newTestUser(t, "admin")
	al := initAuditLog(t, sesamDir, admin)

	kr := EmptyKeyring()
	state := &VerifiedState{auditLog: al, keyring: kr}
	if err := verify(state); err != nil {
		t.Fatal(err)
	}

	secMgr, err := BuildSecretManager(
		sesamDir,
		testRoot(t, sesamDir), Identities{admin.Identity}, admin.Signer, kr, al, state,
		"",
	)
	if err != nil {
		t.Fatal(err)
	}

	um, err := BuildUserManager(testRoot(t, sesamDir), admin.Signer, al, state, secMgr)
	if err != nil {
		t.Fatal(err)
	}

	return um, admin
}

func TestBuildUserManagerUnknownSigner(t *testing.T) {
	sesamDir := testRepo(t)
	admin := newTestUser(t, "admin")
	al := initAuditLog(t, sesamDir, admin)

	kr := EmptyKeyring()
	state := &VerifiedState{auditLog: al, keyring: kr}
	require.NoError(t, verify(state))

	secMgr, err := BuildSecretManager(
		sesamDir,
		testRoot(t, sesamDir), Identities{admin.Identity}, admin.Signer, kr, al, state,
		"",
	)
	require.NoError(t, err)

	stranger := newTestUser(t, "stranger")
	_, err = BuildUserManager(testRoot(t, sesamDir), stranger.Signer, al, state, secMgr)
	require.Error(t, err)
	require.Contains(t, err.Error(), "does not exist")
}

func TestUserTellSuccess(t *testing.T) {
	um, _ := buildTestUserManager(t)
	bob := newTestUser(t, "bob")

	err := um.UserTell(context.Background(), "bob", []string{bob.Recipient.String()}, []string{"dev"})
	require.NoError(t, err)

	_, exists := um.state.UserExists("bob")
	require.True(t, exists)
}

func TestUserTellNonAdmin(t *testing.T) {
	sesamDir := testRepo(t)
	admin := newTestUser(t, "admin")
	bob := newTestUser(t, "bob")
	al := initAuditLog(t, sesamDir, admin)

	_, err := al.AddEntry(admin.Signer, newAuditEntry("admin", &DetailUserTell{
		User:       "bob",
		Groups:     []string{"dev"},
		PubKeys:    []UserPubKey{{Key: bob.Recipient.String(), Source: KeySourceManual}},
		SignPubKey: bob.SignPubKey,
	}), nil)
	require.NoError(t, err)

	kr := EmptyKeyring()
	state := &VerifiedState{auditLog: al, keyring: kr}
	require.NoError(t, verify(state))

	secMgr, err := BuildSecretManager(
		sesamDir,
		testRoot(t, sesamDir), Identities{bob.Identity}, bob.Signer, kr, al, state,
		"",
	)
	require.NoError(t, err)

	um, err := BuildUserManager(testRoot(t, sesamDir), bob.Signer, al, state, secMgr)
	require.NoError(t, err)

	charlie := newTestUser(t, "charlie")
	err = um.UserTell(context.Background(), "charlie", []string{charlie.Recipient.String()}, []string{"dev"})
	require.Error(t, err)
	require.Contains(t, err.Error(), "admin")
}

func TestUserTellDuplicate(t *testing.T) {
	um, _ := buildTestUserManager(t)
	bob := newTestUser(t, "bob")

	require.NoError(t, um.UserTell(context.Background(), "bob", []string{bob.Recipient.String()}, []string{"dev"}))

	err := um.UserTell(context.Background(), "bob", []string{bob.Recipient.String()}, []string{"dev"})
	require.Error(t, err, "re-adding an existing user should fail")
}

func TestUserTellInvalidName(t *testing.T) {
	um, _ := buildTestUserManager(t)

	err := um.UserTell(context.Background(), "Invalid User!", []string{}, []string{"dev"})
	require.Error(t, err)
}

func TestUserKillSuccess(t *testing.T) {
	um, _ := buildTestUserManager(t)
	bob := newTestUser(t, "bob")

	require.NoError(t, um.UserTell(context.Background(), "bob", []string{bob.Recipient.String()}, []string{"dev"}))
	_, exists := um.state.UserExists("bob")
	require.True(t, exists)

	require.NoError(t, um.UserKill("bob"))
	_, exists = um.state.UserExists("bob")
	require.False(t, exists)
}

func TestUserKillNonAdmin(t *testing.T) {
	sesamDir := testRepo(t)
	admin := newTestUser(t, "admin")
	bob := newTestUser(t, "bob")
	al := initAuditLog(t, sesamDir, admin)

	_, err := al.AddEntry(admin.Signer, newAuditEntry("admin", &DetailUserTell{
		User:       "bob",
		Groups:     []string{"dev"},
		PubKeys:    []UserPubKey{{Key: bob.Recipient.String(), Source: KeySourceManual}},
		SignPubKey: bob.SignPubKey,
	}), nil)
	require.NoError(t, err)

	kr := EmptyKeyring()
	state := &VerifiedState{auditLog: al, keyring: kr}
	require.NoError(t, verify(state))

	secMgr, err := BuildSecretManager(
		sesamDir,
		testRoot(t, sesamDir), Identities{bob.Identity}, bob.Signer, kr, al, state,
		"",
	)
	require.NoError(t, err)

	um, err := BuildUserManager(testRoot(t, sesamDir), bob.Signer, al, state, secMgr)
	require.NoError(t, err)

	err = um.UserKill("admin")
	require.Error(t, err)
	require.Contains(t, err.Error(), "admin")
}

// Tell no longer auto-seals (reseal moved to the CLI). A freshly told user
// therefore cannot read existing ciphertext until an explicit seal re-encrypts
// it to include them. This asserts both halves: invisible before the seal,
// readable after.
func TestTellThenSealGivesNewRecipientAccess(t *testing.T) {
	sesamDir := testRepo(t)
	admin := newTestUser(t, "admin")
	al := initAuditLog(t, sesamDir, admin)

	kr := EmptyKeyring()
	state := &VerifiedState{auditLog: al, keyring: kr}
	require.NoError(t, verify(state))

	secMgr, err := BuildSecretManager(
		sesamDir,
		testRoot(t, sesamDir), Identities{admin.Identity}, admin.Signer, kr, al, state,
		"",
	)
	require.NoError(t, err)

	writeSecret(t, sesamDir, "secrets/api", "shared")
	require.NoError(t, onlyErr(secMgr.SecretAdd("secrets/api", []string{"dev", "admin"}, 0, false)))
	require.NoError(t, secMgr.Seal(t.Context(), true, nil)) // sealed for admin only; "dev" is empty

	um, err := BuildUserManager(testRoot(t, sesamDir), admin.Signer, al, state, secMgr)
	require.NoError(t, err)

	bob := newTestUser(t, "bob")
	require.NoError(t, um.UserTell(
		context.Background(),
		"bob",
		[]string{bob.Recipient.String()},
		[]string{"dev"},
	))

	// Before an explicit seal, the ciphertext is still admin-only: bob cannot read it.
	require.False(t, revealableBy(t, sesamDir, bob, kr, state, "secrets/api"),
		"bob must not be a recipient before an explicit seal")

	// An explicit seal re-encrypts to include the new "dev" member.
	require.NoError(t, secMgr.Seal(t.Context(), true, nil))

	require.NoError(t, os.Remove(filepath.Join(sesamDir, "secrets/api")))
	require.True(t, revealableBy(t, sesamDir, bob, kr, state, "secrets/api"),
		"bob must be a recipient after the explicit seal")

	got, err := os.ReadFile(filepath.Join(sesamDir, "secrets/api"))
	require.NoError(t, err)
	require.Equal(t, "shared", string(got))
}

// Kill no longer auto-seals; the caller must seal to evict the killed user
// from the ciphertext. After kill + an explicit seal they can no longer
// decrypt the *current* file, even with intact identity material.
// (Old git-history ciphertext is unavoidably still readable; that
// limitation is documented in design.md.)
func TestKillThenSealEvictsRecipient(t *testing.T) {
	sesamDir := testRepo(t)
	admin := newTestUser(t, "admin")
	al := initAuditLog(t, sesamDir, admin)

	kr := EmptyKeyring()
	state := &VerifiedState{auditLog: al, keyring: kr}
	require.NoError(t, verify(state))

	secMgr, err := BuildSecretManager(
		sesamDir,
		testRoot(t, sesamDir), Identities{admin.Identity}, admin.Signer, kr, al, state,
		"",
	)
	require.NoError(t, err)

	um, err := BuildUserManager(testRoot(t, sesamDir), admin.Signer, al, state, secMgr)
	require.NoError(t, err)

	bob := newTestUser(t, "bob")
	require.NoError(t, um.UserTell(
		context.Background(),
		"bob",
		[]string{bob.Recipient.String()},
		[]string{"dev"},
	))

	writeSecret(t, sesamDir, "secrets/api", "shared")
	require.NoError(t, onlyErr(secMgr.SecretAdd("secrets/api", []string{"dev", "admin"}, 0, false)))
	require.NoError(t, secMgr.Seal(t.Context(), true, nil))

	// Sanity: bob can decrypt before kill.
	require.NoError(t, os.Remove(filepath.Join(sesamDir, "secrets/api")))
	require.True(t, revealableBy(t, sesamDir, bob, kr, state, "secrets/api"),
		"bob should be a recipient before kill")

	// Kill does not auto-seal; an explicit seal must drop bob from the recipients.
	require.NoError(t, um.UserKill("bob"))
	require.NoError(t, secMgr.Seal(t.Context(), true, nil))

	require.NoError(t, os.Remove(filepath.Join(sesamDir, "secrets/api")))
	require.False(t, revealableBy(t, sesamDir, bob, kr, state, "secrets/api"),
		"killed user must not be a recipient of the resealed file")
}

// nonAdminUserManager returns a UserManager signed by bob (a non-admin "dev"
// user) sharing one audit log and state with the admin who created the repo.
// Used to exercise the admin-only guards on rename / change-groups.
func nonAdminUserManager(t *testing.T) *UserManager {
	t.Helper()
	sesamDir := testRepo(t)
	admin := newTestUser(t, "admin")
	bob := newTestUser(t, "bob")
	al := initAuditLog(t, sesamDir, admin)

	_, err := al.AddEntry(admin.Signer, newAuditEntry("admin", &DetailUserTell{
		User:       "bob",
		Groups:     []string{"dev"},
		PubKeys:    []UserPubKey{{Key: bob.Recipient.String(), Source: KeySourceManual}},
		SignPubKey: bob.SignPubKey,
	}), nil)
	require.NoError(t, err)

	kr := EmptyKeyring()
	state := &VerifiedState{auditLog: al, keyring: kr}
	require.NoError(t, verify(state))

	secMgr, err := BuildSecretManager(
		sesamDir,
		testRoot(t, sesamDir), Identities{bob.Identity}, bob.Signer, kr, al, state,
		"",
	)
	require.NoError(t, err)

	um, err := BuildUserManager(testRoot(t, sesamDir), bob.Signer, al, state, secMgr)
	require.NoError(t, err)
	return um
}

func TestUserRenameSuccess(t *testing.T) {
	um, _ := buildTestUserManager(t)
	bob := newTestUser(t, "bob")
	require.NoError(t, um.UserTell(context.Background(), "bob", []string{bob.Recipient.String()}, []string{"dev"}))

	require.NoError(t, um.UserRename("bob", "robert"))

	_, exists := um.state.UserExists("bob")
	require.False(t, exists, "old name must be gone from state")
	vu, exists := um.state.UserExists("robert")
	require.True(t, exists, "new name must exist in state")
	require.Equal(t, []string{"dev"}, vu.Groups, "groups must carry over to the new name")

	// The keyring entry moved with the rename, so recipients resolve under
	// the new name and no longer under the old one.
	require.Len(t, um.secMgr.Keyring.Recipients([]string{"robert"}), 1)
	require.Empty(t, um.secMgr.Keyring.Recipients([]string{"bob"}))
}

func TestUserRenameSelfKeepsSigning(t *testing.T) {
	um, _ := buildTestUserManager(t)
	require.NoError(t, um.UserRename("admin", "boss"))

	// Entries after the rename must be signed under the new name.
	bob := newTestUser(t, "bob")
	require.NoError(t, um.UserTell(context.Background(), "bob", []string{bob.Recipient.String()}, []string{"dev"}))
	require.Equal(t, "boss", um.log.Entries[len(um.log.Entries)-1].ChangedBy)
	require.Equal(t, "boss", um.secMgr.Signer.UserName())
}

func TestUserRenameNonAdmin(t *testing.T) {
	um := nonAdminUserManager(t)

	err := um.UserRename("admin", "root")
	require.Error(t, err)
	require.Contains(t, err.Error(), "admin")
}

func TestUserRenameNotFound(t *testing.T) {
	um, _ := buildTestUserManager(t)

	err := um.UserRename("ghost", "phantom")
	require.Error(t, err)
	require.Contains(t, err.Error(), "does not exist")
}

func TestUserRenameToExistingName(t *testing.T) {
	um, _ := buildTestUserManager(t)
	bob := newTestUser(t, "bob")
	require.NoError(t, um.UserTell(context.Background(), "bob", []string{bob.Recipient.String()}, []string{"dev"}))

	err := um.UserRename("bob", "admin")
	require.Error(t, err)
	require.Contains(t, err.Error(), "already exists")
}

func TestUserRenameInvalidNewName(t *testing.T) {
	um, _ := buildTestUserManager(t)

	err := um.UserRename("admin", "Invalid Name!")
	require.Error(t, err)
	require.Contains(t, err.Error(), "invalid new user name")
}

func TestUserChangeGroupsSuccess(t *testing.T) {
	um, _ := buildTestUserManager(t)
	bob := newTestUser(t, "bob")
	require.NoError(t, um.UserTell(context.Background(), "bob", []string{bob.Recipient.String()}, []string{"dev"}))

	require.NoError(t, onlyErr(um.UserChangeGroups("bob", []string{"dev", "ops"}, false)))

	vu, exists := um.state.UserExists("bob")
	require.True(t, exists)
	require.ElementsMatch(t, []string{"dev", "ops"}, vu.Groups)

	// Membership changes require a re-seal so ciphertext recipients catch up.
	require.NotZero(t, um.state.SealRequiredSeqID, "group change must mark a seal as pending")
}

// Additive change-groups must merge into the current membership and hand back
// the union (deduplicated), never replace it.
func TestUserChangeGroupsAdditive(t *testing.T) {
	um, _ := buildTestUserManager(t)
	bob := newTestUser(t, "bob")
	require.NoError(t, um.UserTell(context.Background(), "bob", []string{bob.Recipient.String()}, []string{"dev"}))

	merged, err := um.UserChangeGroups("bob", []string{"ops"}, true)
	require.NoError(t, err)
	require.ElementsMatch(t, []string{"dev", "ops"}, merged, "additive must keep the existing groups")

	vu, exists := um.state.UserExists("bob")
	require.True(t, exists)
	require.ElementsMatch(t, []string{"dev", "ops"}, vu.Groups)

	// Adding a group the user already has is a no-op union, not a duplicate.
	merged, err = um.UserChangeGroups("bob", []string{"dev"}, true)
	require.NoError(t, err)
	require.ElementsMatch(t, []string{"dev", "ops"}, merged)
}

func TestUserChangeGroupsNonAdmin(t *testing.T) {
	um := nonAdminUserManager(t)

	_, err := um.UserChangeGroups("admin", []string{"dev"}, false)
	require.Error(t, err)
	require.Contains(t, err.Error(), "admin")
}

func TestUserChangeGroupsUnknownUser(t *testing.T) {
	um, _ := buildTestUserManager(t)

	_, err := um.UserChangeGroups("ghost", []string{"dev"}, false)
	require.Error(t, err)
	require.Contains(t, err.Error(), "does not exist")
}

// Stripping the admin group from the sole admin would lock everyone out of
// future admin operations, so verify must refuse it.
func TestUserChangeGroupsLastAdmin(t *testing.T) {
	um, _ := buildTestUserManager(t)

	_, err := um.UserChangeGroups("admin", []string{"dev"}, false)
	require.Error(t, err)
	require.Contains(t, err.Error(), "last admin admin from admin (new groups: [dev]")
}

func TestShowUserSuccess(t *testing.T) {
	um, _ := buildTestUserManager(t)

	var buf bytes.Buffer
	ok, err := um.ShowUser("admin", &buf)
	require.NoError(t, err)
	require.True(t, ok)
	require.Contains(t, buf.String(), "admin")
}

func TestShowUserNotFound(t *testing.T) {
	um, _ := buildTestUserManager(t)

	ok, err := um.ShowUser("nobody", &bytes.Buffer{})
	require.NoError(t, err)
	require.False(t, ok)
}

// --- add / remove recipients ----------------------------------------------

func TestUserAddRecipientSuccess(t *testing.T) {
	um, _ := buildTestUserManager(t)
	bob := newTestUser(t, "bob")
	require.NoError(t, um.UserTell(
		context.Background(), "bob", []string{bob.Recipient.String()}, []string{"dev"},
	))

	// A second key for bob, e.g. a new device.
	bobDevice := newTestUser(t, "bob")
	require.NoError(t, um.UserAddRecipient(
		context.Background(), "bob", []string{bobDevice.Recipient.String()},
	))

	vu, exists := um.state.UserExists("bob")
	require.True(t, exists)
	require.Len(t, vu.Recps, 2, "state must hold both of bob's recipients")
	require.Len(t, um.state.keyring.Recipients([]string{"bob"}), 2)

	// The audit key was re-encrypted, so the new key alone can load and replay
	// the log.
	al := loadAuditLog(t, um.root.Name(), bobDevice)
	_, err := VerifyChain(al, EmptyKeyring(), nil)
	require.NoError(t, err, "newly added recipient must be able to decrypt and replay the log")
}

// Re-adding a key bob already holds must not diverge the keyring from the
// verified state: both must keep exactly one entry (regression - the state
// used to gain a phantom second entry that broke a later rm_recipients).
// Nothing changed, so neither the log nor bob's sign key may change either.
func TestUserAddRecipientReAddIsConsistent(t *testing.T) {
	um, _ := buildTestUserManager(t)
	bob := newTestUser(t, "bob")
	require.NoError(t, um.UserTell(
		context.Background(), "bob", []string{bob.Recipient.String()}, []string{"dev"},
	))

	entriesBefore := len(um.state.auditLog.Entries)
	signKeyBefore, _ := um.state.keyring.SignPubKey("bob")
	require.NoError(t, um.UserAddRecipient(
		context.Background(), "bob", []string{bob.Recipient.String()},
	))

	vu, exists := um.state.UserExists("bob")
	require.True(t, exists)
	require.Len(t, vu.Recps, 1, "state must not gain a phantom duplicate")
	require.Len(t, um.state.keyring.Recipients([]string{"bob"}), 1,
		"keyring and state must agree on the recipient count")
	require.Len(t, um.state.auditLog.Entries, entriesBefore)
	signKeyAfter, _ := um.state.keyring.SignPubKey("bob")
	require.True(t, signKeyBefore.Equal(signKeyAfter))
}

// Re-adding a known key under a new source records the source, but keeps
// bob's sign key.
func TestUserAddRecipientNewSourceKeepsSignKey(t *testing.T) {
	um, _ := buildTestUserManager(t)
	bob := newTestUser(t, "bob")
	require.NoError(t, um.UserTell(
		context.Background(), "bob", []string{bob.Recipient.String()}, []string{"dev"},
	))
	require.NoError(t, um.root.WriteFile("bob.pub", []byte(bob.Recipient.String()+"\n"), 0o600))

	entriesBefore := len(um.state.auditLog.Entries)
	signKeyBefore, _ := um.state.keyring.SignPubKey("bob")
	require.NoError(t, um.UserAddRecipient(context.Background(), "bob", []string{"file://bob.pub"}))

	vu, _ := um.state.UserExists("bob")
	require.Len(t, vu.Recps, 1)
	require.Equal(t, KeySource("file://bob.pub"), vu.Recps[0].Source)
	require.Len(t, um.state.auditLog.Entries, entriesBefore+1, "only the add entry, no sign key rotation")
	signKeyAfter, _ := um.state.keyring.SignPubKey("bob")
	require.True(t, signKeyBefore.Equal(signKeyAfter))
}

func TestUserAddRecipientNonAdmin(t *testing.T) {
	um := nonAdminUserManager(t)
	intruder := newTestUser(t, "intruder")

	err := um.UserAddRecipient(context.Background(), "admin", []string{intruder.Recipient.String()})
	require.Error(t, err)
	require.Contains(t, err.Error(), "admin")
}

func TestUserAddRecipientUnknownUser(t *testing.T) {
	um, _ := buildTestUserManager(t)
	ghost := newTestUser(t, "ghost")

	err := um.UserAddRecipient(context.Background(), "ghost", []string{ghost.Recipient.String()})
	require.Error(t, err)
	require.Contains(t, err.Error(), "does not exist")
}

func TestUserRmRecipientSuccess(t *testing.T) {
	um, _ := buildTestUserManager(t)
	bob := newTestUser(t, "bob")
	bobDevice := newTestUser(t, "bob")
	require.NoError(t, um.UserTell(
		context.Background(), "bob",
		[]string{bob.Recipient.String(), bobDevice.Recipient.String()},
		[]string{"dev"},
	))
	require.Len(t, um.state.keyring.Recipients([]string{"bob"}), 2)

	require.NoError(t, um.UserRmRecipient(
		context.Background(), "bob", []string{bobDevice.Recipient.String()},
	))

	vu, _ := um.state.UserExists("bob")
	require.Len(t, vu.Recps, 1)
	require.True(t, vu.Recps[0].Equal(bob.Recipient), "the surviving recipient must be the one we kept")
	require.Equal(t, um.state.VerifiedUntil, um.state.SealRequiredSeqID, "removing a key must mark a seal as pending")

	// The audit key was rotated: the removed device is locked out of the log...
	_, err := LoadAuditLog(um.root, Identities{bobDevice.Identity})
	require.Error(t, err, "removed recipient must no longer decrypt the rotated audit log")

	// ...while a surviving recipient can still load and replay it.
	al := loadAuditLog(t, um.root.Name(), bob)
	_, err = VerifyChain(al, EmptyKeyring(), nil)
	require.NoError(t, err)
}

// TestSignerChangingOwnRecipientsKeepsSigning regresses a signer changing its
// own keys: that regenerates its signing key, and every later entry must be
// signed with the new one or the log rejects it.
func TestSignerChangingOwnRecipientsKeepsSigning(t *testing.T) {
	um, admin := buildTestUserManager(t)
	ctx := context.Background()
	newKey := newTestUser(t, "admin")
	bob := newTestUser(t, "bob")

	require.NoError(t, um.UserAddRecipient(ctx, "admin", []string{newKey.Recipient.String()}))
	require.NoError(t, um.UserTell(ctx, "bob", []string{bob.Recipient.String()}, []string{"dev"}))

	require.NoError(t, um.UserRmRecipient(ctx, "admin", []string{admin.Recipient.String()}))
	_, err := um.UserChangeGroups("bob", []string{"ops"}, false)
	require.NoError(t, err)

	require.Same(t, um.signer, um.secMgr.Signer, "both managers must sign as the same key")
}

func TestUserRmRecipientLastRecipient(t *testing.T) {
	um, _ := buildTestUserManager(t)
	bob := newTestUser(t, "bob")
	require.NoError(t, um.UserTell(
		context.Background(), "bob", []string{bob.Recipient.String()}, []string{"dev"},
	))

	err := um.UserRmRecipient(context.Background(), "bob", []string{bob.Recipient.String()})
	require.Error(t, err)
	require.Contains(t, err.Error(), "only one")

	// The rejected removal must leave the last recipient intact.
	require.Len(t, um.state.keyring.Recipients([]string{"bob"}), 1)
}

// An empty removal would still rotate keys and reseal everything.
func TestUserRmRecipientEmpty(t *testing.T) {
	um, _ := buildTestUserManager(t)
	before := len(um.state.auditLog.Entries)

	require.ErrorContains(t, um.UserRmRecipient(context.Background(), "admin", nil), "no recipients to remove")
	require.Len(t, um.state.auditLog.Entries, before)
}

func TestUserRmRecipientNonAdmin(t *testing.T) {
	um := nonAdminUserManager(t)
	intruder := newTestUser(t, "intruder")

	err := um.UserRmRecipient(context.Background(), "admin", []string{intruder.Recipient.String()})
	require.Error(t, err)
	require.Contains(t, err.Error(), "admin")
}

// --- regenerate signing key ------------------------------------------------

func TestUserRegenerateSignKeySuccess(t *testing.T) {
	um, _ := buildTestUserManager(t)
	bob := newTestUser(t, "bob")
	require.NoError(t, um.UserTell(
		context.Background(), "bob", []string{bob.Recipient.String()}, []string{"dev"},
	))

	before, _ := um.state.UserExists("bob")
	oldPub := before.SignPubKey
	// The signing key generated at tell time, loaded from disk before regen.
	oldSigner, err := LoadSignKey(um.root, "bob", bob.Identity)
	require.NoError(t, err)

	require.NoError(t, um.UserRegenerateSignKey("bob"))

	after, _ := um.state.UserExists("bob")
	require.NotEqual(t, oldPub, after.SignPubKey, "regen must change the recorded signing pubkey")

	// The on-disk signing key matches the newly recorded pubkey and verifies as
	// bob - this catches both the encode/decode bug and a log/disk mismatch.
	newSigner, err := LoadSignKey(um.root, "bob", bob.Identity)
	require.NoError(t, err)
	require.Equal(t, after.SignPubKey, newSigner.PublicKey().String(),
		"on-disk signing key must match the pubkey recorded in the audit log")

	data := []byte("regen check")
	sig, err := newSigner.Sign(SesamDomainSignSecretTag, data)
	require.NoError(t, err)
	who, err := um.state.keyring.Verify(SesamDomainSignSecretTag, data, sig, "bob")
	require.NoError(t, err)
	require.Equal(t, "bob", who)

	// The pre-regen signing key was replaced and must no longer verify.
	oldSig, err := oldSigner.Sign(SesamDomainSignSecretTag, data)
	require.NoError(t, err)
	_, err = um.state.keyring.Verify(SesamDomainSignSecretTag, data, oldSig, "bob")
	require.Error(t, err, "the replaced signing key must no longer verify")

	// Footers signed with the old key are orphaned until the next seal.
	require.Equal(t, um.state.VerifiedUntil, um.state.SealRequiredSeqID,
		"regen must mark a seal as pending")
}

// Users from before hybrid keys migrate via regen: the old Ed25519 key must
// stop verifying and the mixed log must still replay.
func TestUserRegenerateSignKeyMigratesEd25519(t *testing.T) {
	um, admin := buildTestUserManager(t)

	before, _ := um.state.keyring.SignPubKey("admin")
	require.Equal(t, MhEd25519Pub, before.Code)
	require.Equal(t, []string{"admin"}, um.state.ClassicSignKeyUsers())

	require.NoError(t, um.UserRegenerateSignKey("admin"))

	after, _ := um.state.keyring.SignPubKey("admin")
	require.Equal(t, MhMLDSA65Ed25519Pub, after.Code)
	require.Empty(t, um.state.ClassicSignKeyUsers())

	data := []byte("migration check")
	oldSig, err := admin.Signer.Sign(SesamDomainSignSecretTag, data)
	require.NoError(t, err)
	_, err = um.state.keyring.Verify(SesamDomainSignSecretTag, data, oldSig, "admin")
	require.Error(t, err, "the old ed25519 key must no longer verify")

	al := loadAuditLog(t, um.root.Name(), admin)
	_, err = VerifyChain(al, EmptyKeyring(), nil)
	require.NoError(t, err)
}

func TestUserRegenerateSignKeyReloads(t *testing.T) {
	um, admin := buildTestUserManager(t)
	bob := newTestUser(t, "bob")
	require.NoError(t, um.UserTell(
		context.Background(), "bob", []string{bob.Recipient.String()}, []string{"dev"},
	))
	require.NoError(t, um.UserRegenerateSignKey("bob"))

	// Replaying the log from disk (including the regenerate entry) must verify
	// cleanly and yield the new pubkey.
	al := loadAuditLog(t, um.root.Name(), admin)
	state, err := VerifyChain(al, EmptyKeyring(), nil)
	require.NoError(t, err)

	reloaded, ok := state.UserExists("bob")
	require.True(t, ok)
	after, _ := um.state.UserExists("bob")
	require.Equal(t, after.SignPubKey, reloaded.SignPubKey)
}

func TestUserRegenerateSignKeyNonAdmin(t *testing.T) {
	um := nonAdminUserManager(t)

	err := um.UserRegenerateSignKey("admin")
	require.Error(t, err)
	require.Contains(t, err.Error(), "admin")
}

func TestUserRegenerateSignKeyUnknownUser(t *testing.T) {
	um, _ := buildTestUserManager(t)

	err := um.UserRegenerateSignKey("ghost")
	require.Error(t, err)
	require.Contains(t, err.Error(), "does not exist")
}

func TestCheckRecipientKind(t *testing.T) {
	classic := newTestUser(t, "classic").Recipient
	pqID, err := age.GenerateHybridIdentity()
	require.NoError(t, err)
	pq, err := ParseRecipient(pqID.Recipient().String(), nil)
	require.NoError(t, err)
	fromGitHub := &Recipient{Recipient: classic.Recipient, comparablePublicKey: classic.comparablePublicKey, Source: "github:alice"}
	fromKeyserver := &Recipient{Recipient: classic.Recipient, comparablePublicKey: classic.comparablePublicKey, Source: "keyserver:alice@example.com"}

	tests := []struct {
		name     string
		existing Recipients
		added    Recipients
		wantErr  string
	}{
		{"empty repo, pq", nil, Recipients{pq}, ""},
		{"empty repo, classic", nil, Recipients{classic}, ""},
		{"classic repo, classic", Recipients{classic}, Recipients{classic}, ""},
		{"pq repo, pq", Recipients{pq}, Recipients{pq}, ""},
		{"pq repo, classic", Recipients{pq}, Recipients{classic}, "age-keygen -pq"},
		{"pq repo, classic from github", Recipients{pq}, Recipients{fromGitHub}, "publish it as age.pub in github.com/alice/alice"},
		{"pq repo, classic from keyserver", Recipients{pq}, Recipients{fromKeyserver}, "register it at https://keyserver.geomys.org"},
		{"classic repo, pq", Recipients{classic}, Recipients{pq}, ""},
		{"mixed repo, classic", Recipients{pq, classic}, Recipients{classic}, ""},
		{"pq repo, nothing added", Recipients{pq}, nil, ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := checkRecipientKind(tt.existing, tt.added)
			if tt.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, tt.wantErr)
		})
	}
}

// While migrating, a repository mixes both kinds: everyone keeps access.
func TestUserTellMixesKinds(t *testing.T) {
	um, admin := buildTestUserManager(t)
	pqID, err := age.GenerateHybridIdentity()
	require.NoError(t, err)

	require.NoError(t, um.UserTell(context.Background(), "bob", []string{pqID.Recipient().String()}, []string{"dev"}))
	require.Equal(t, []string{"admin"}, um.state.ClassicRecipientUsers())

	pqIdentity := &Identity{Identity: pqID, pub: newStringPubKey(pqID.Recipient().String())}
	for _, ids := range []Identities{{admin.Identity}, {pqIdentity}} {
		_, err := LoadAuditLog(um.root, ids)
		require.NoError(t, err)
	}
}

// Swapping the last non-pq key switches the repository; it cannot fall back.
func TestUserSwitchesToPostQuantum(t *testing.T) {
	um, admin := buildTestUserManager(t)
	pqID, err := age.GenerateHybridIdentity()
	require.NoError(t, err)

	require.NoError(t, um.UserAddRecipient(context.Background(), "admin", []string{pqID.Recipient().String()}))
	require.NoError(t, um.UserRmRecipient(context.Background(), "admin", []string{admin.Recipient.String()}))

	require.True(t, um.state.keyring.Recipients([]string{"admin"}).AllPostQuantum())
	require.Empty(t, um.state.ClassicRecipientUsers())
	signKey, _ := um.state.keyring.SignPubKey("admin")
	require.Equal(t, MhMLDSA65Ed25519Pub, signKey.Code)

	// Only the post-quantum identity can open the audit log now.
	pqIdentity := &Identity{Identity: pqID, pub: newStringPubKey(pqID.Recipient().String())}
	al, err := LoadAuditLog(um.root, Identities{pqIdentity})
	require.NoError(t, err)
	_, err = VerifyChain(al, EmptyKeyring(), nil)
	require.NoError(t, err)

	_, err = LoadAuditLog(um.root, Identities{admin.Identity})
	require.Error(t, err)

	err = um.UserAddRecipient(context.Background(), "admin", []string{admin.Recipient.String()})
	require.ErrorContains(t, err, "age-keygen -pq")
}
