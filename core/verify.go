package core

import (
	"cmp"
	"context"
	"crypto/mldsa"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"runtime"
	"slices"
	"sync/atomic"

	"github.com/hdevalence/ed25519consensus"
	"golang.org/x/sync/errgroup"
	"golang.org/x/text/cases"
)

// Membership is the part of a user that the audit log and the config describe
// identically. Both sides embed it so the two models cannot drift apart in naming or meaning.
type Membership struct {
	Name   string   `json:"name"`
	Groups []string `json:"groups"`
}

// GetName satisfies Named.
func (m Membership) GetName() string {
	return m.Name
}

// Named is implemented by any user representation that carries a name
type Named interface {
	GetName() string
}

// Pathed is implemented by any secret representation that carries a path.
type Pathed interface {
	GetPath() string
}

// BaseState is the shape shared by every representation of "what the
// repository looks like": a user list and a secret list, each looked up by
// name/path through an index built lazily on first lookup.
type BaseState[U Named, S Pathed] struct {
	Users   []U `json:"users"`
	Secrets []S `json:"secrets"`

	// userIdx / secretIdx map a Name / RevealedPath to its position in Users /
	// Secrets. Built lazily, on first lookup, from whatever Users / Secrets
	// hold at that point.
	userIdx   map[string]int
	secretIdx map[string]int

	// secretFoldIdx maps foldKey(RevealedPath) to the path; built with secretIdx.
	secretFoldIdx map[string]string
}

// User returns the entry in Users named name.
func (s *BaseState[U, S]) User(name string) (*U, bool) {
	if s.userIdx == nil {
		s.rebuildUserIndex()
	}

	idx, ok := s.userIdx[name]
	if !ok {
		return nil, false
	}

	return &s.Users[idx], true
}

// Secret returns the entry in Secrets at revealedPath.
func (s *BaseState[U, S]) Secret(revealedPath string) (*S, bool) {
	if s.secretIdx == nil {
		s.rebuildSecretIndex()
	}

	idx, ok := s.secretIdx[revealedPath]
	if !ok {
		return nil, false
	}

	return &s.Secrets[idx], true
}

// rebuildUserIndex rebuilds userIdx from Users. Called after verify and after a
// modification that shifts positions (a user removal).
func (s *BaseState[U, S]) rebuildUserIndex() {
	s.userIdx = make(map[string]int, len(s.Users))
	for i := range s.Users {
		s.userIdx[s.Users[i].GetName()] = i
	}
}

// rebuildSecretIndex rebuilds secretIdx from Secrets. Called after verify and
// after a modification that shifts positions (a secret removal).
func (s *BaseState[U, S]) rebuildSecretIndex() {
	s.secretIdx = make(map[string]int, len(s.Secrets))
	s.secretFoldIdx = make(map[string]string, len(s.Secrets))
	for i := range s.Secrets {
		path := s.Secrets[i].GetPath()
		s.secretIdx[path] = i
		s.secretFoldIdx[foldKey(path)] = path
	}
}

// BuildIndexes (re)builds both lookup indexes from Users and Secrets.
func (s *BaseState[U, S]) BuildIndexes() {
	s.rebuildUserIndex()
	s.rebuildSecretIndex()
}

// SecretAccess is a secret the audit log and the config describe identically:
// the path made sesam-relative, and the access list. The config uses it
// directly, the verified state wraps it in VerifiedSecret.
type SecretAccess struct {
	RevealedPath string   `json:"revealed_path"`
	AccessGroups []string `json:"access_groups"`

	// FileMode is the mode the plaintext is revealed with, in canonical form (zero
	// for DefaultSecretFileMode, see SecretFileMode.Canonical).
	FileMode SecretFileMode `json:"mode,omitzero"`
}

// GetPath satisfies Pathed.
func (sa SecretAccess) GetPath() string {
	return sa.RevealedPath
}

// VerifiedSecret is a secret that has been verified by the audit log.
type VerifiedSecret struct {
	SecretAccess

	// RotationReasons lists why the secret needs rotation, oldest first.
	RotationReasons []RotationReason `json:"rotation_reasons,omitzero"`

	// ChangedAtSeqID is the seq id of the add or of the last seal that changed
	// the content.
	ChangedAtSeqID uint64 `json:"changed_at_seq_id,omitzero"`
}

// RotationReasonKind says how a secret came to need rotation.
type RotationReasonKind string

const (
	// RotationUserKilled: a user that could read the secret was removed.
	RotationUserKilled = RotationReasonKind("user_killed")

	// RotationGroupsCut: a user lost the groups that gave access to the secret.
	RotationGroupsCut = RotationReasonKind("groups_cut")

	// RotationAccessCut: the access list of the secret no longer covers a user.
	RotationAccessCut = RotationReasonKind("access_cut")

	// RotationMarked: someone marked the secret explicitly.
	RotationMarked = RotationReasonKind("marked")
)

// RotationReason is one cause for rotating a secret.
type RotationReason struct {
	// SeqID is the audit entry that caused it.
	SeqID uint64             `json:"seq_id"`
	Kind  RotationReasonKind `json:"kind"`

	// User is who lost access; empty for RotationMarked.
	User string `json:"user,omitzero"`
}

// RotationState is the rotation status derived from a VerifiedSecret.
type RotationState string

const (
	RotationNotNeeded = RotationState("")

	// RotationNeeded the secret had wider access in the past than now.
	RotationNeeded = RotationState("needed")

	// RotationMaybeDone means that the secret was in need for rotation,
	// but the content changed afterwards. Sesam can't know if the content change
	// was a rotation or not, therefore "maybe".
	//
	// Needs to be acknowledged by `sesam r resolve`.
	RotationMaybeDone = RotationState("maybe_done")
)

// RotationState derives the rotation status from the reasons and ChangedAtSeqID.
func (vs *VerifiedSecret) RotationState() RotationState {
	if len(vs.RotationReasons) == 0 {
		return RotationNotNeeded
	}

	for _, r := range vs.RotationReasons {
		if r.SeqID > vs.ChangedAtSeqID {
			return RotationNeeded
		}
	}

	return RotationMaybeDone
}

// VerifiedUser is a user that has been verified by the audit log.
type VerifiedUser struct {
	Membership

	SignPubKey string     `json:"sign_pub_key"`
	Recps      Recipients `json:"recipients"`
}

// VerifiedState is the state of the repo based on the audit log.
// It might differ from the state defined by the config, which can mean:
//
// - Config was edited by user locally (to add new secrets or users declaratively)
// - Something was tampered with (e.g. Eve added herself as admin)
type VerifiedState struct {
	BaseState[VerifiedUser, VerifiedSecret]

	// SealRequiredSeqID tells us the entry that required a seal but didn't have one yet.
	// If a seal was provided, it is set back to 0.
	SealRequiredSeqID uint64 `json:"seal_required_seq_id"`

	// VerifiedUntil tells us until which seq_id we verified.
	// This is useful to update the state which entries that were added later.
	VerifiedUntil uint64 `json:"verified_until"`

	// LastSealRootHash is the RootHash from the most recent seal entry.
	// Compared against disk after replay to detect file substitution.
	LastSealRootHash string `json:"last_seal_root_hash"`

	// initCommit is the commit that introduced the trust anchor
	// (.sesam/audit/init), found by Verify's init-file check. Kept so
	// VerifyHistory does not have to walk all of history a second time for it.
	// Empty when that check did not run (VerifyChain) or nothing is committed.
	initCommit string

	// extensions are parsed from the init entry by verifyInit.
	extensions InitExtensions

	auditLog *AuditLog
	keyring  Keyring
	pluginUI *PluginUI
}

// InitCommit returns the commit that introduced .sesam/audit/init, as verified
// during Verify. Empty when the state was not built by Verify (VerifyChain) or
// nothing was committed yet; callers then have to determine it themselves.
func (s *VerifiedState) InitCommit() string {
	return s.initCommit
}

// Extensions returns the extensions enabled by the verified init entry.
func (s *VerifiedState) Extensions() InitExtensions {
	return s.extensions
}

func (vu *VerifiedUser) IsAdmin() bool {
	return slices.Contains(vu.Groups, "admin")
}

// DeclaredGroups returns the access groups without the implicit "admin" group -
// the set to persist in the config, where admin membership stays implicit.
func (sa *SecretAccess) DeclaredGroups() []string {
	return withoutAdmin(sa.AccessGroups)
}

// UnmarshalJSON restores a state that was written out as JSON. The lookup
// indexes are derived rather than serialized, so they are rebuilt here: a
// decoded state without them answers "no such user" to every question.
func (s *VerifiedState) UnmarshalJSON(data []byte) error {
	type plain VerifiedState

	var decoded plain
	if err := json.Unmarshal(data, &decoded); err != nil {
		return err
	}

	*s = VerifiedState(decoded)
	s.rebuildUserIndex()
	s.rebuildSecretIndex()
	return nil
}

// addUser appends u and records its position in userIdx. The index must already
// be built (verify builds it before any modification runs).
func (s *VerifiedState) addUser(u VerifiedUser) {
	s.userIdx[u.Name] = len(s.Users)
	s.Users = append(s.Users, u)
}

// addSecret appends sec and records its position in secretIdx. The index must
// already be built (verify builds it before any modification runs).
func (s *VerifiedState) addSecret(sec VerifiedSecret) {
	s.secretIdx[sec.RevealedPath] = len(s.Secrets)
	s.secretFoldIdx[foldKey(sec.RevealedPath)] = sec.RevealedPath
	s.Secrets = append(s.Secrets, sec)
}

// renameUser renames the user at oldName to newName. The slice position is
// unchanged, so only the index key moves. oldName must exist and newName must
// not (callers check both).
func (s *VerifiedState) renameUser(oldName, newName string) {
	idx, ok := s.userIdx[oldName]
	if !ok {
		return
	}
	s.Users[idx].Name = newName
	delete(s.userIdx, oldName)
	s.userIdx[newName] = idx
}

// renameSecret repoints the secret at oldPath to newPath. The slice position is
// unchanged, so only the index key moves. oldPath must exist and newPath must
// not (callers check both).
func (s *VerifiedState) renameSecret(oldPath, newPath string) {
	idx, ok := s.secretIdx[oldPath]
	if !ok {
		return
	}
	s.Secrets[idx].RevealedPath = newPath
	delete(s.secretIdx, oldPath)
	s.secretIdx[newPath] = idx
	if s.secretFoldIdx[foldKey(oldPath)] == oldPath {
		delete(s.secretFoldIdx, foldKey(oldPath))
	}
	s.secretFoldIdx[foldKey(newPath)] = newPath
}

// UserExists is BaseState.User
func (s *VerifiedState) UserExists(user string) (*VerifiedUser, bool) {
	return s.User(user)
}

// SecretExists is BaseState.Secret
func (s *VerifiedState) SecretExists(revealedPath string) (*VerifiedSecret, bool) {
	return s.Secret(revealedPath)
}

// SecretPerm returns the permission bits revealedPath is revealed with:
// DefaultSecretFileMode for an unknown secret.
func (s *VerifiedState) SecretPerm(revealedPath string) fs.FileMode {
	if sec, ok := s.Secret(revealedPath); ok {
		return sec.FileMode.Perm()
	}

	return DefaultSecretFileMode.Perm()
}

// secretCaseClash returns a secret other than except whose path equals p when
// case is ignored. Case-insensitive filesystems store both as one file.
func (s *VerifiedState) secretCaseClash(p, except string) (string, bool) {
	if s.secretFoldIdx == nil {
		s.rebuildSecretIndex()
	}

	other, ok := s.secretFoldIdx[foldKey(p)]
	if !ok || other == except {
		return "", false
	}

	return other, true
}

// foldKey returns the full Unicode case folding of s, so paths differing only
// in case (including e.g. ß/SS) share a key.
func foldKey(s string) string {
	return cases.Fold().String(s)
}

// ClassicSignKeyUsers lists the users whose signing key is not hybrid yet.
func (s *VerifiedState) ClassicSignKeyUsers() []string {
	var users []string
	for _, u := range s.Users {
		if key, ok := s.keyring.SignPubKey(u.Name); ok && key.Code != MhMLDSA65Ed25519Pub {
			users = append(users, u.Name)
		}
	}

	slices.Sort(users)
	return users
}

// ClassicRecipientUsers lists the users holding at least one classic
// (not post-quantum) recipient.
func (s *VerifiedState) ClassicRecipientUsers() []string {
	var users []string
	for _, u := range s.Users {
		if slices.ContainsFunc(s.keyring.Recipients([]string{u.Name}), func(r *Recipient) bool { return !r.IsPostQuantum() }) {
			users = append(users, u.Name)
		}
	}

	slices.Sort(users)
	return users
}

// UserHasAccess checks if `user` is in one of `grous` and has therefore access.
func (s *VerifiedState) UserHasAccess(user string, groups []string) bool {
	idx, ok := s.userIdx[user]
	if !ok {
		return false
	}

	return groupsGrant(s.Users[idx].Groups, groups)
}

// groupsGrant reports whether a member of userGroups may read a secret
// restricted to accessGroups.
func groupsGrant(userGroups, accessGroups []string) bool {
	groupMap := groupsToMap(accessGroups)
	for _, group := range userGroups {
		if groupMap[group] {
			return true
		}
	}

	return false
}

// flagLostAccess records a rotation reason on every secret `user` could read
// as a member of `before` but no longer as a member of `after`.
func (s *VerifiedState) flagLostAccess(seqID uint64, kind RotationReasonKind, user string, before, after []string) {
	for i := range s.Secrets {
		sec := &s.Secrets[i]
		if groupsGrant(before, sec.AccessGroups) && !groupsGrant(after, sec.AccessGroups) {
			sec.RotationReasons = append(sec.RotationReasons, RotationReason{SeqID: seqID, Kind: kind, User: user})
		}
	}
}

func (s *VerifiedState) UsersForSecret(revealedPath string) []string {
	idx, ok := s.secretIdx[revealedPath]
	if !ok {
		return nil
	}

	return s.UserForGroups(s.Secrets[idx].AccessGroups)
}

func (s *VerifiedState) AdminUserCount() (adminUsersFound int, adminName string) {
	for _, user := range s.Users {
		if user.IsAdmin() {
			adminUsersFound++
			adminName = user.Name
		}
	}

	return adminUsersFound, adminName
}

// SealerAuthorized reports whether `user` is allowed to seal `revealedPath`,
// i.e. whether the secret exists in the verified state and `user` has
// access to it via group membership. Used by reveal- and integrity-time
// checks to detect substitution attacks where a known signer produces a
// footer for a path they never had access to.
func (s *VerifiedState) SealerAuthorized(user, revealedPath string) bool {
	secret, ok := s.SecretExists(revealedPath)
	if !ok {
		return false
	}
	return s.UserHasAccess(user, secret.AccessGroups)
}

func (s *VerifiedState) UserForGroups(groups []string) []string {
	users := make([]string, 0)
	groupMap := groupsToMap(groups)

outer:
	for _, vuser := range s.Users {
		for _, vgroup := range vuser.Groups {
			if groupMap[vgroup] {
				// user matches one of those groups.
				users = append(users, vuser.Name)
				continue outer
			}
		}
	}

	return users
}

// classicFirst orders rs so that non-pq recipients come before pq ones.
func classicFirst(rs Recipients) Recipients {
	return slices.SortedStableFunc(slices.Values(rs), func(a, b *Recipient) int {
		return cmp.Compare(boolToInt(a.IsPostQuantum()), boolToInt(b.IsPostQuantum()))
	})
}

func boolToInt(b bool) int {
	if b {
		return 1
	}

	return 0
}

// KeyringFromState rebuilds the keyring a state implies. Replay normally fills
// both together; this is for the callers that have a state read back from disk.
func KeyringFromState(state *VerifiedState) (Keyring, error) {
	kr := EmptyKeyring()

	// Hybrid keys go in last, as we would otherwise set the pq flag in keyring.
	// Ordering is not guaranteed mid-migration from non-pq to pq.
	var hybrid []*VerifiedUser
	for idx := range state.Users {
		user := &state.Users[idx]

		signPubKey, err := decodeSignPubKey(user.SignPubKey)
		if err != nil {
			return nil, fmt.Errorf("sign key of %s: %w", user.Name, err)
		}

		if signPubKey.Code == MhMLDSA65Ed25519Pub {
			hybrid = append(hybrid, user)
		} else if err := kr.SetSignPubKey(user.Name, signPubKey); err != nil {
			return nil, fmt.Errorf("keyring entry for %s: %w", user.Name, err)
		}
	}

	for _, user := range hybrid {
		signPubKey, _ := decodeSignPubKey(user.SignPubKey) // decoded fine above
		if err := kr.SetSignPubKey(user.Name, signPubKey); err != nil {
			return nil, fmt.Errorf("keyring entry for %s: %w", user.Name, err)
		}
	}

	// Same for recipients: pq ones go in last, see MemoryKeyring.pqRecipients.
	for _, pq := range []bool{false, true} {
		for idx := range state.Users {
			user := &state.Users[idx]
			for _, recp := range user.Recps {
				if recp.IsPostQuantum() != pq {
					continue
				}

				if _, err := kr.AddRecipient(user.Name, recp); err != nil {
					return nil, fmt.Errorf("recipient of %s: %w", user.Name, err)
				}
			}
		}
	}

	return kr, nil
}

func (s *VerifiedState) RequireAdmin(entry *AuditEntrySigned) (*VerifiedUser, error) {
	adminUser, exists := s.UserExists(entry.ChangedBy)
	if !exists {
		return nil, fmt.Errorf("user %s does not exist at seq_id=%d", entry.ChangedBy, entry.SeqID)
	}

	if !adminUser.IsAdmin() {
		return nil, fmt.Errorf("user %s was not admin at seq_id %d", entry.ChangedBy, entry.SeqID)
	}

	return adminUser, nil
}

// requireUser returns the user `name` or an error naming the attempted
// `action` and seq_id. `action` reads as a verb phrase, e.g. "rename" or
// "remove recipients from".
func (s *VerifiedState) requireUser(name, action string, entry *AuditEntrySigned) (*VerifiedUser, error) {
	user, exists := s.UserExists(name)
	if !exists {
		return nil, fmt.Errorf("user %s to %s does not exist (seq_id=%d)", name, action, entry.SeqID)
	}

	return user, nil
}

// requireSecretAccess returns the secret at `path`, requiring both that it
// exists and that the entry's author may act on it. `action` reads as a verb,
// e.g. "remove" or "change access of". Used by the mutating secret operations;
// secret.add checks non-existence instead and does not use this.
func (s *VerifiedState) requireSecretAccess(path, action string, entry *AuditEntrySigned) (*VerifiedSecret, error) {
	secret, exists := s.SecretExists(path)
	if !exists {
		return nil, fmt.Errorf("cannot %s non-existing secret %q (seq_id=%d)", action, path, entry.SeqID)
	}

	if !s.UserHasAccess(entry.ChangedBy, secret.AccessGroups) {
		return nil, fmt.Errorf(
			"user %s has no access to %q, cannot %s (seq_id=%d)",
			entry.ChangedBy, path, action, entry.SeqID,
		)
	}

	return secret, nil
}

// FeedEntry adds `entry` to audit log, then updates the state by verifying the entry.
func (s *VerifiedState) FeedEntry(signer Signer, entry *AuditEntry) error {
	if _, err := s.auditLog.AddEntry(signer, entry, func() error {
		return verify(s)
	}); err != nil {
		return fmt.Errorf("audit add entry: %w", err)
	}

	return nil
}

func groupsToMap(groups []string) map[string]bool {
	groupMap := make(map[string]bool, len(groups)+1)
	for _, group := range groups {
		groupMap[group] = true
	}
	groupMap["admin"] = true
	return groupMap
}

// normalizeAccessGroups dedupes an access list and guarantees the implicit
// "admin" group is present. This is the access-list counterpart to the implicit
// admin membership baked into groupsToMap.
func normalizeAccessGroups(groups []string) []string {
	groups = Deduplicate(groups)
	if !slices.Contains(groups, "admin") {
		groups = append(groups, "admin")
	}
	return groups
}

// resolveRecipients parses each UserPubKey into a Recipient, preserving its
// Source. It only parses; callers decide whether to add or remove the keys
// from the keyring.
func resolveRecipients(pubKeys []UserPubKey, pluginUI *PluginUI) (Recipients, error) {
	recps := make(Recipients, 0, len(pubKeys))
	for _, pubKey := range pubKeys {
		recp, err := ParseRecipient(pubKey.Key, pluginUI)
		if err != nil {
			return nil, fmt.Errorf("bad public key %v", pubKey)
		}

		recp.Source = pubKey.Source
		recps = append(recps, recp)
	}

	return recps, nil
}

func verifyInit(log *AuditLog, state *VerifiedState, entry *AuditEntrySigned, kr Keyring) error {
	if entry.SeqID != 1 {
		return fmt.Errorf("init at wrong seq_id: %d (!= 1)", entry.SeqID)
	}

	ok, err := entry.HashMatches(log.InitHash)
	if err != nil {
		return fmt.Errorf("checking init hash: %w", err)
	}
	if !ok {
		return fmt.Errorf("audit log has been possibly truncated: init hash %s does not match", log.InitHash)
	}

	initDetail, err := parseDetail[DetailInit](entry)
	if err != nil {
		return fmt.Errorf("parse init detail: %w", err)
	}

	admin := &initDetail.Admin
	if entry.ChangedBy != admin.User {
		return fmt.Errorf("init changed_by (%s) does not match admin user (%s)", entry.ChangedBy, admin.User)
	}

	if !slices.Contains(admin.Groups, "admin") {
		return fmt.Errorf("init admin user %s is not in the admin group", admin.User)
	}

	for _, ext := range initDetail.InitExtensions {
		switch ext.Name {
		case InitExtensionMergeTipHash:
			state.extensions.DisableLegacyMergeVerify = true
		default:
			if ext.Required {
				return fmt.Errorf("repo requires extension %q unknown to this sesam version; please upgrade", ext.Name)
			}
		}
	}

	return registerUser(state, admin, kr)
}

func verifyUserTell(log *AuditLog, state *VerifiedState, entry *AuditEntrySigned, kr Keyring) error {
	tellDetails, err := parseDetail[DetailUserTell](entry)
	if err != nil {
		return fmt.Errorf("parse user.tell detail: %w", err)
	}

	if _, err := state.RequireAdmin(entry); err != nil {
		return err
	}

	if entry.ChangedBy == tellDetails.User {
		return fmt.Errorf("users cannot add themselves (seq_id=%d)", entry.SeqID)
	}

	state.SealRequiredSeqID = entry.SeqID
	return registerUser(state, tellDetails, kr)
}

// MaxUserKeys caps the keys a user can register with in one user.tell. It is
// not enforced again on add-recipients so a diff or preflight check must
// only apply this limit to a user being newly registered, not to one already
// in the verified state.
const MaxUserKeys = 10

// registerUser adds a user's keys to the keyring and state.
// Shared by verifyInit (initial admin) and verifyUserTell.
func registerUser(state *VerifiedState, tell *DetailUserTell, kr Keyring) error {
	if err := ValidUserName(tell.User); err != nil {
		return fmt.Errorf("invalid user name %q: %w", tell.User, err)
	}

	if _, exists := state.UserExists(tell.User); exists {
		return fmt.Errorf("user %s already exists", tell.User)
	}

	signPubKey, err := decodeSignPubKey(tell.SignPubKey)
	if err != nil {
		return err
	}

	if err := kr.SetSignPubKey(tell.User, signPubKey); err != nil {
		// will trigger on duplicate keys.
		return err
	}

	if len(tell.PubKeys) == 0 {
		return fmt.Errorf("user %s needs at least one public key", tell.User)
	}

	if len(tell.PubKeys) > MaxUserKeys {
		return fmt.Errorf("user %s may not have more than %d public keys", tell.User, MaxUserKeys)
	}

	if len(tell.Groups) == 0 {
		return fmt.Errorf("user %s should be in at least one group", tell.User)
	}

	if err := ValidGroupNames(tell.Groups); err != nil {
		return fmt.Errorf("user %s: %w", tell.User, err)
	}

	recps, err := resolveRecipients(tell.PubKeys, state.pluginUI)
	if err != nil {
		return err
	}

	stored := make(Recipients, 0, len(recps))
	for _, recp := range classicFirst(recps) {
		inserted, err := kr.AddRecipient(tell.User, recp)
		if err != nil {
			// will trigger on duplicate keys.
			return err
		}

		if inserted {
			stored = append(stored, recp)
			continue
		}

		// same key listed twice in one tell: keep one entry, latest source wins.
		if idx := slices.IndexFunc(stored, func(r *Recipient) bool {
			return r.Equal(recp)
		}); idx >= 0 {
			stored[idx] = recp
		}
	}

	state.addUser(VerifiedUser{
		Name:       tell.User,
		SignPubKey: tell.SignPubKey,
		Recps:      stored,
		Groups:     Deduplicate(tell.Groups),
	})

	return nil
}

func verifyUserRename(log *AuditLog, state *VerifiedState, entry *AuditEntrySigned, kr Keyring) error {
	if _, err := state.RequireAdmin(entry); err != nil {
		return err
	}

	renameDetails, err := parseDetail[DetailUserRename](entry)
	if err != nil {
		return fmt.Errorf("parse user rename detail: %w", err)
	}

	if err := ValidUserName(renameDetails.NewName); err != nil {
		return fmt.Errorf("invalid new user name %q", renameDetails.NewName)
	}

	if _, exists := state.UserExists(renameDetails.NewName); exists {
		return fmt.Errorf("new user already exists: %s", renameDetails.NewName)
	}

	if _, err := state.requireUser(renameDetails.OldName, "rename", entry); err != nil {
		return err
	}

	kr.RenameUser(renameDetails.OldName, renameDetails.NewName)
	state.renameUser(renameDetails.OldName, renameDetails.NewName)
	return nil
}

func verifyUserRegenerateSignKey(log *AuditLog, state *VerifiedState, entry *AuditEntrySigned, kr Keyring) error {
	if _, err := state.RequireAdmin(entry); err != nil {
		return err
	}

	dursk, err := parseDetail[DetailUserRegenerateSignKey](entry)
	if err != nil {
		return fmt.Errorf("parse detail: %w", err)
	}

	user, err := state.requireUser(dursk.User, "regen sign key", entry)
	if err != nil {
		return err
	}

	signPubKey, err := decodeSignPubKey(dursk.NewSignPubKey)
	if err != nil {
		return err
	}

	if err := kr.SetSignPubKey(dursk.User, signPubKey); err != nil {
		return err
	}

	user.SignPubKey = dursk.NewSignPubKey
	// footers signed with the old key no longer verify
	state.SealRequiredSeqID = entry.SeqID
	return nil
}

func verifyUserChangeGroups(log *AuditLog, state *VerifiedState, entry *AuditEntrySigned, kr Keyring) error {
	if _, err := state.RequireAdmin(entry); err != nil {
		return err
	}

	ucg, err := parseDetail[DetailUserChangeGroups](entry)
	if err != nil {
		return fmt.Errorf("parse user change groups detail: %w", err)
	}

	if len(ucg.NewGroups) == 0 {
		return fmt.Errorf("changing to zero groups is not allowed")
	}

	if err := ValidGroupNames(ucg.NewGroups); err != nil {
		return fmt.Errorf("user %s: %w", ucg.User, err)
	}

	user, err := state.requireUser(ucg.User, "change groups", entry)
	if err != nil {
		return err
	}

	adminUsersFound, adminName := state.AdminUserCount()
	if adminUsersFound == 1 && adminName == user.Name {
		if !slices.Contains(ucg.NewGroups, "admin") {
			return fmt.Errorf(
				"cannot remove the last admin %s from admin (new groups: %v, seq_id=%d)",
				user.Name,
				ucg.NewGroups,
				entry.SeqID,
			)
		}
	}

	newGroups := Deduplicate(ucg.NewGroups)
	state.flagLostAccess(entry.SeqID, RotationGroupsCut, user.Name, user.Groups, newGroups)
	user.Groups = newGroups
	state.SealRequiredSeqID = entry.SeqID
	return nil
}

func verifyUserKill(log *AuditLog, state *VerifiedState, entry *AuditEntrySigned, kr Keyring) error {
	if _, err := state.RequireAdmin(entry); err != nil {
		return err
	}

	killDetails, err := parseDetail[DetailUserKill](entry)
	if err != nil {
		return fmt.Errorf("parse user.kill detail: %w", err)
	}

	user, err := state.requireUser(killDetails.User, "remove", entry)
	if err != nil {
		return err
	}

	// only one admin there:
	// - if the admin is the one we gonna delete: forbid.
	// - if we delete another user: allow.
	adminUsersFound, adminName := state.AdminUserCount()
	if adminUsersFound == 1 && adminName == user.Name {
		return fmt.Errorf("trying to delete last admin user: %s (seq_id=%d)", user.Name, entry.SeqID)
	}

	// Looks good, change state:
	state.flagLostAccess(entry.SeqID, RotationUserKilled, user.Name, user.Groups, nil)
	kr.DeleteUser(user.Name)
	state.SealRequiredSeqID = entry.SeqID
	state.Users = slices.DeleteFunc(state.Users, func(vu VerifiedUser) bool {
		return vu.Name == killDetails.User
	})
	state.rebuildUserIndex() // positions shifted

	return nil
}

func verifyUserAddRecipients(log *AuditLog, state *VerifiedState, entry *AuditEntrySigned, kr Keyring) error {
	if _, err := state.RequireAdmin(entry); err != nil {
		return err
	}

	duar, err := parseDetail[DetailUserAddRecipients](entry)
	if err != nil {
		return fmt.Errorf("parse user.add_recipients detail: %w", err)
	}

	user, err := state.requireUser(duar.User, "add recipients to", entry)
	if err != nil {
		return err
	}

	recps, err := resolveRecipients(duar.PubKeys, state.pluginUI)
	if err != nil {
		return err
	}

	for _, recp := range classicFirst(recps) {
		inserted, err := kr.AddRecipient(duar.User, recp)
		if err != nil {
			// will trigger on duplicate keys.
			return err
		}

		if inserted {
			user.Recps = append(user.Recps, recp)
			continue
		}

		// duplicate for this user: replace the entry so its source stays in sync
		// with the keyring. Replace, don't mutate - the state slice shares
		// *Recipient pointers with the pre-replay copy (see cloneVerifiedUsers),
		// so an in-place change would survive a rollback.
		if idx := slices.IndexFunc(user.Recps, func(r *Recipient) bool {
			return r.Equal(recp)
		}); idx >= 0 {
			user.Recps[idx] = recp
		}
	}

	return nil
}

func verifyUserRmRecipients(log *AuditLog, state *VerifiedState, entry *AuditEntrySigned, kr Keyring) error {
	if _, err := state.RequireAdmin(entry); err != nil {
		return err
	}

	durr, err := parseDetail[DetailUserRmRecipients](entry)
	if err != nil {
		return fmt.Errorf("parse user.rm_recipients detail: %w", err)
	}

	user, err := state.requireUser(durr.User, "remove recipients from", entry)
	if err != nil {
		return err
	}

	toDelete, err := resolveRecipients(durr.PubKeys, state.pluginUI)
	if err != nil {
		return err
	}

	for _, recp := range toDelete {
		if err := kr.RemoveRecipient(user.Name, recp); err != nil {
			// kr.RemoveRecipient already checks that at least one recipient is left
			return err
		}

		user.Recps = slices.DeleteFunc(user.Recps, func(r *Recipient) bool {
			return recp.Equal(r)
		})
	}

	// The removed key still decrypts every object until the next seal.
	state.SealRequiredSeqID = entry.SeqID
	return nil
}

func verifySecretAdd(log *AuditLog, state *VerifiedState, entry *AuditEntrySigned) error {
	scd, err := parseDetail[DetailSecretAdd](entry)
	if err != nil {
		return fmt.Errorf("parse detail: %w", err)
	}

	// double check nobody inserted ../../ or similar into the revealed path.
	if err := validSecretPathFormat(scd.RevealedPath); err != nil {
		return err
	}

	// Reject paths that would let a reveal overwrite sesam's own state or
	// git's (.git/, .sesam/, sesam.yml, ...). This is here to avoid hand-crafted
	// overwrites of things like .git/config which could enable remote code execution.
	if err := IsForbiddenPath(scd.RevealedPath); err != nil {
		return err
	}

	if err := ValidGroupNames(scd.AccessGroups); err != nil {
		return fmt.Errorf("secret %s: %w", scd.RevealedPath, err)
	}

	scd.AccessGroups = normalizeAccessGroups(scd.AccessGroups)

	if err := scd.FileMode.Validate(); err != nil {
		return fmt.Errorf("secret %s: %w", scd.RevealedPath, err)
	}

	_, exists := state.SecretExists(scd.RevealedPath)
	if exists {
		return fmt.Errorf("cannot add already existing secret: %s", scd.RevealedPath)
	}

	if other, clash := state.secretCaseClash(scd.RevealedPath, ""); clash {
		return fmt.Errorf("cannot add %s: differs from secret %s only in case", scd.RevealedPath, other)
	}

	hasAccess := state.UserHasAccess(entry.ChangedBy, scd.AccessGroups)
	if !hasAccess {
		return fmt.Errorf(
			"would add secret that %s has no access to: %s",
			entry.ChangedBy,
			scd.RevealedPath,
		)
	}

	// secret does not exist
	state.addSecret(VerifiedSecret{
		SecretAccess: SecretAccess{
			RevealedPath: scd.RevealedPath,
			AccessGroups: scd.AccessGroups,
			FileMode:     scd.FileMode.Canonical(),
		},
		ChangedAtSeqID: entry.SeqID,
	})

	state.SealRequiredSeqID = entry.SeqID
	return nil
}

func verifySecretChangeAccess(log *AuditLog, state *VerifiedState, entry *AuditEntrySigned) error {
	sca, err := parseDetail[DetailSecretChangeAccess](entry)
	if err != nil {
		return fmt.Errorf("parse detail: %w", err)
	}

	existingSecret, err := state.requireSecretAccess(sca.RevealedPath, "change access of", entry)
	if err != nil {
		return err
	}

	if err := ValidGroupNames(sca.AccessGroups); err != nil {
		return fmt.Errorf("secret %s: %w", sca.RevealedPath, err)
	}

	// Same rule secret.add enforces on the groups it grants: having access
	// before the change is not enough on its own, or the changer could
	// redirect a secret's whole access list to a group they are not part of
	newGroups := normalizeAccessGroups(sca.AccessGroups)
	if !state.UserHasAccess(entry.ChangedBy, newGroups) {
		return fmt.Errorf(
			"would change access of %q to groups that %s has no access to",
			sca.RevealedPath, entry.ChangedBy,
		)
	}

	for _, u := range state.Users {
		if groupsGrant(u.Groups, existingSecret.AccessGroups) && !groupsGrant(u.Groups, newGroups) {
			existingSecret.RotationReasons = append(existingSecret.RotationReasons, RotationReason{
				SeqID: entry.SeqID, Kind: RotationAccessCut, User: u.Name,
			})
		}
	}

	existingSecret.AccessGroups = newGroups
	state.SealRequiredSeqID = entry.SeqID
	return nil
}

func verifySecretChangeFileMode(log *AuditLog, state *VerifiedState, entry *AuditEntrySigned) error {
	scm, err := parseDetail[DetailSecretChangeFileMode](entry)
	if err != nil {
		return fmt.Errorf("parse detail: %w", err)
	}

	existingSecret, err := state.requireSecretAccess(scm.RevealedPath, "change mode of", entry)
	if err != nil {
		return err
	}

	// SecretFileMode's UnmarshalJSON validates already, but a detail fed directly
	// (not parsed from JSON) skips that.
	if err := scm.FileMode.Validate(); err != nil {
		return fmt.Errorf("secret %s: %w", scm.RevealedPath, err)
	}

	existingSecret.FileMode = scm.FileMode.Canonical()
	return nil
}

func verifySecretMove(log *AuditLog, state *VerifiedState, entry *AuditEntrySigned) error {
	scr, err := parseDetail[DetailSecretMove](entry)
	if err != nil {
		return fmt.Errorf("parse detail: %w", err)
	}

	if err := validSecretPathFormat(scr.NewRevealedPath); err != nil {
		return err
	}

	// Same forbidden-path guard as secret.add: a move must not relocate a
	// secret onto .git/, .sesam/, sesam.yml, ... (see verifySecretAdd).
	if err := IsForbiddenPath(scr.NewRevealedPath); err != nil {
		return err
	}

	if _, exists := state.SecretExists(scr.NewRevealedPath); exists {
		return fmt.Errorf("cannot move secret over existing secret: %q", scr.NewRevealedPath)
	}

	if other, clash := state.secretCaseClash(scr.NewRevealedPath, scr.OldRevealedPath); clash {
		return fmt.Errorf("cannot move to %s: differs from secret %s only in case", scr.NewRevealedPath, other)
	}

	if _, err := state.requireSecretAccess(scr.OldRevealedPath, "move", entry); err != nil {
		return err
	}

	// change in state to new name:
	state.renameSecret(scr.OldRevealedPath, scr.NewRevealedPath)
	state.SealRequiredSeqID = entry.SeqID
	return nil
}

func verifySecretRemove(log *AuditLog, state *VerifiedState, entry *AuditEntrySigned) error {
	srd, err := parseDetail[DetailSecretRemove](entry)
	if err != nil {
		return fmt.Errorf("parse detail: %w", err)
	}

	// double check nobody inserted ../../ or similar into the revealed path.
	if err := validSecretPathFormat(srd.RevealedPath); err != nil {
		return err
	}

	if _, err := state.requireSecretAccess(srd.RevealedPath, "remove", entry); err != nil {
		return err
	}

	state.Secrets = slices.DeleteFunc(state.Secrets, func(s VerifiedSecret) bool {
		return s.RevealedPath == srd.RevealedPath
	})
	state.rebuildSecretIndex() // positions shifted

	state.SealRequiredSeqID = entry.SeqID
	return nil
}

func verifyMarkNeedsRotate(log *AuditLog, state *VerifiedState, entry *AuditEntrySigned) error {
	d, err := parseDetail[DetailMarkNeedsRotate](entry)
	if err != nil {
		return fmt.Errorf("parse detail: %w", err)
	}

	secret, err := state.requireSecretAccess(d.RevealedPath, "mark", entry)
	if err != nil {
		return err
	}

	secret.RotationReasons = append(secret.RotationReasons, RotationReason{SeqID: entry.SeqID, Kind: RotationMarked})
	return nil
}

func verifyResolveRotationMarker(log *AuditLog, state *VerifiedState, entry *AuditEntrySigned) error {
	d, err := parseDetail[DetailResolveRotationMarker](entry)
	if err != nil {
		return fmt.Errorf("parse detail: %w", err)
	}

	secret, err := state.requireSecretAccess(d.RevealedPath, "resolve", entry)
	if err != nil {
		return err
	}

	secret.RotationReasons = nil
	return nil
}

// verifyMerge validates the informational OpMerge entry. It records a merge's
// provenance and per-entry resolutions but carries no state of its own; the
// only requirement is that it was authored by an admin (the merging user).
func verifyMerge(log *AuditLog, state *VerifiedState, entry *AuditEntrySigned) error {
	if _, err := state.RequireAdmin(entry); err != nil {
		return err
	}

	d, err := parseDetail[DetailMerge](entry)
	if err != nil {
		return fmt.Errorf("parse merge detail: %w", err)
	}

	if state.extensions.DisableLegacyMergeVerify && d.TheirTipHash == "" {
		return fmt.Errorf("merge entry has no tip hash (required by %s)", InitExtensionMergeTipHash)
	}

	// The last seal's root hash describes neither merged side, so drop the claim
	// rather than carry a wrong one until someone reseals.
	state.LastSealRootHash = ""
	state.SealRequiredSeqID = entry.SeqID
	return nil
}

func verifySeal(log *AuditLog, state *VerifiedState, entry *AuditEntrySigned) error {
	sealDetails, err := parseDetail[DetailSeal](entry)
	if err != nil {
		return fmt.Errorf("parse detail: %w", err)
	}

	for _, path := range sealDetails.ContentChanged {
		secret, ok := state.SecretExists(path)
		if !ok {
			return fmt.Errorf("seal lists unknown secret %q as changed (seq_id=%d)", path, entry.SeqID)
		}

		if !state.SealerAuthorized(entry.ChangedBy, path) {
			return fmt.Errorf("user %s has no access to %q, cannot seal it (seq_id=%d)", entry.ChangedBy, path, entry.SeqID)
		}

		secret.ChangedAtSeqID = entry.SeqID
	}

	state.SealRequiredSeqID = 0
	state.LastSealRootHash = sealDetails.RootHash
	return nil
}

// VerifyChain replays the audit log into a fresh VerifiedState without the
// expensive disk-side checks done by Verify (init-file unchanged across git
// history, root-hash of all .sesam files on disk). This is what callers
// that already trust the file source need - notably the git smudge filter,
// which reads the audit log from the consistent git index and only wants
// per-file sealed_by enforcement.
//
// Use Verify when you also want disk and git-history consistency
// (`sesam reveal`, `sesam verify --all`).
// VerifyChain replays the audit log and returns the derived VerifiedState.
// pluginUI is used to construct plugin.Recipient objects when a user's public
// key is a plugin recipient; the stored *PluginUI travels with each Recipient
// and is consulted at seal-time if the plugin asks for user interaction. Pass
// nil to default to a non-interactive UI (plugins will refuse to prompt).
func VerifyChain(log *AuditLog, kr Keyring, pluginUI *PluginUI) (*VerifiedState, error) {
	return VerifyChainUntil(log, kr, pluginUI, replayToEnd)
}

// VerifyChainUntil is VerifyChain, stopping after seq id `upTo`. Pass 0 to get
// a state that has verified nothing yet and walk it forward with
// [VerifiedState.AdvanceTo].
func VerifyChainUntil(log *AuditLog, kr Keyring, pluginUI *PluginUI, upTo uint64) (*VerifiedState, error) {
	state := VerifiedState{
		auditLog: log,
		keyring:  kr,
		pluginUI: pluginUI,
	}
	if err := verifyUntil(&state, upTo); err != nil {
		return nil, err
	}
	return &state, nil
}

// AdvanceTo verifies the entries between where the state stands and seq id
// `seqID`, leaving the state as of that entry. It only moves forward: a seq id
// already reached is a no-op (a projection cannot be rewound). Several states
// may walk the same log this way, since replay only reads it.
func (s *VerifiedState) AdvanceTo(seqID uint64) error {
	if s.VerifiedUntil >= seqID {
		return nil
	}

	return verifyUntil(s, seqID)
}

// Verify is like VerifyChain but additionally checks the trust-anchor file
// (.sesam/audit/init) and the latest seal's root-hash against the on-disk
// secret footers. See [VerifyChain] for pluginUI semantics. The trust-anchor
// check needs git history and is skipped when g is nil.
func Verify(ctx context.Context, log *AuditLog, kr Keyring, pluginUI *PluginUI, g *Git) (*VerifiedState, error) {
	var initCommit string
	if g != nil {
		var err error
		initCommit, err = verifyInitFileUnchangedWithRepo(ctx, log.SesamDir, g)
		if err != nil {
			return nil, fmt.Errorf("init file check: %w", err)
		}
	}

	// use an fresh empty state:
	state := VerifiedState{
		auditLog:   log,
		keyring:    kr,
		pluginUI:   pluginUI,
		initCommit: initCommit,
	}

	if err := verify(&state); err != nil {
		return nil, err
	}

	// Verify that the latest seal's RootHash matches the signature footers on disk.
	if state.LastSealRootHash != "" {
		sigs, err := readAllSignatures(log.root)
		if err != nil {
			return nil, fmt.Errorf("reading signatures for root hash check: %w (try --verify-mode no-disk)", err)
		}

		ok, err := hashedDataEqual(state.LastSealRootHash, rootHashInput(sigs))
		if err != nil {
			return nil, fmt.Errorf("checking root hash: %w (try --verify-mode no-disk)", err)
		}
		if !ok {
			return nil, fmt.Errorf(
				"root hash mismatch: log says %s does not match disk (try --verify-mode no-disk)",
				state.LastSealRootHash,
			)
		}
	}

	return &state, nil
}

func cloneVerifiedUsers(users []VerifiedUser) []VerifiedUser {
	out := make([]VerifiedUser, len(users))
	for i, u := range users {
		u.Groups = slices.Clone(u.Groups)
		u.Recps = slices.Clone(u.Recps)
		out[i] = u
	}

	return out
}

func cloneVerifiedSecrets(secrets []VerifiedSecret) []VerifiedSecret {
	out := make([]VerifiedSecret, len(secrets))
	for i, s := range secrets {
		s.AccessGroups = slices.Clone(s.AccessGroups)
		s.RotationReasons = slices.Clone(s.RotationReasons)
		out[i] = s
	}

	return out
}

// SigCheck stores the required data for a batched signature check
type SigCheck struct {
	PubKey    SignPublicKey
	SigCode   uint64
	Message   []byte
	Signature []byte
}

// errBatchSignatureRejected signals that batched signature verification failed.
// verify() re-runs the replay serially on this error to pinpoint and describe
// the offending entry.
var errBatchSignatureRejected = errors.New("batched signature verification rejected the audit log")

// verifyBatch verifies all checks in a single batch. Verification is
// all-or-nothing: it reports only whether every signature is valid, not which
// one failed. Serial verification (verifySingle) uses the same ZIP-215 rules,
// so a batch is valid exactly when every signature is valid serially.
func verifyBatch(checks []SigCheck) bool {
	v := ed25519consensus.NewPreallocatedBatchVerifier(len(checks))
	batched := 0
	var mldsaChecks []func() bool
	for _, c := range checks {
		// Add slices the signature into R/s, so a malformed length would panic;
		// reject such a batch instead (the caller falls back to serial).
		if _, err := checkSignature(c.PubKey, c.SigCode, c.Signature); err != nil {
			return false
		}

		switch c.PubKey.Code {
		case MhEd25519Pub:
			v.Add(c.PubKey.Raw, c.Message, c.Signature)
		case MhMLDSA65Ed25519Pub:
			// The Ed25519 half joins the batch; ML-DSA has no batch verification.
			m := compositeMessage(c.Message)
			v.Add(c.PubKey.Raw[mldsa.MLDSA65PublicKeySize:], m, c.Signature[mldsa.MLDSA65SignatureSize:])
			mldsaChecks = append(mldsaChecks, func() bool {
				return verifyHybridMLDSA(c.PubKey.Raw, m, c.Signature)
			})
		default:
			return false
		}
		batched++
	}

	// ed25519consensus reports an empty batch as invalid; treat it as vacuously
	// valid to match the serial path.
	batchOK := make(chan bool, 1)
	go func() { batchOK <- batched == 0 || v.Verify() }()

	// ML-DSA checks are independent of each other and of the batch.
	var failed atomic.Bool
	var g errgroup.Group
	g.SetLimit(runtime.GOMAXPROCS(0))
	for _, check := range mldsaChecks {
		g.Go(func() error {
			if !failed.Load() && !check() {
				failed.Store(true)
			}
			return nil
		})
	}

	_ = g.Wait()
	return <-batchOK && !failed.Load()
}

// entrySigCheck builds the batch-verification input for entry, resolving the
// expected signer's key via the keyring. Any malformed input (bad signature
// codec, unknown signer) yields a zero-valued key or signature, which
// verifyBatch rejects; the serial fallback then reports the precise reason.
func entrySigCheck(entry *AuditEntrySigned, kr Keyring) SigCheck {
	pub, _ := kr.SignPubKey(entry.ChangedBy)

	wholeEntryJSON, err := json.Marshal(entry.AuditEntry)
	if err != nil {
		return SigCheck{PubKey: pub}
	}

	sigRaw, code, err := multicodeDecode(entry.Signature)
	if err != nil {
		return SigCheck{PubKey: pub, Message: wholeEntryJSON}
	}

	return SigCheck{
		PubKey:    pub,
		SigCode:   code,
		Message:   slices.Concat([]byte(SesamDomainSignAuditTag), wholeEntryJSON),
		Signature: sigRaw,
	}
}

// replayToEnd asks for an unbounded replay (up to the last entry in the log).
const replayToEnd = ^uint64(0)

// errReplayBound stops the log iteration at the requested bound. It is not a
// failure, so the replayed state is still committed.
var errReplayBound = errors.New("replay bound reached")

// verify checks the audit-log chain. It first tries the batched signature path
// (one ed25519 batch over all entries) and falls back to serial per-entry
// verification only to name the failing entry when the batch is rejected.
func verify(state *VerifiedState) error {
	return verifyUntil(state, replayToEnd)
}

// verifyUntil is verify, stopping after seq id `upTo`. Entries the state has
// already verified are skipped, so walking a log in steps costs the same as
// verifying it once.
func verifyUntil(state *VerifiedState, upTo uint64) error {
	if err := replay(state, true, upTo); err == nil || !errors.Is(err, errBatchSignatureRejected) {
		return err
	}

	// The batch rejected the log; re-run serially to name the offending entry.
	return replay(state, false, upTo)
}

// replay verifies the audit-log chain. When batched is true, per-entry
// signatures are collected and checked in a single batch after the replay (fast
// path). When false, each signature is verified inline so the failing entry can
// be named (serial path and batch fallback).
func replay(state *VerifiedState, batched bool, upTo uint64) error {
	log := state.auditLog
	kr := state.keyring

	// Replay must be all-or-nothing: a verification error part-way through has
	// to leave the caller's keyring and state exactly as they were. The state is
	// a value reached only through *VerifiedState, so we replay into a deep copy
	// and commit it at the end. The keyring is shared by pointer with the repo
	// and managers, so we cannot swap it - snapshot its contents and restore them
	// in place on error instead.
	snap := kr.Clone()
	newState := *state
	newState.Users = cloneVerifiedUsers(state.Users)
	newState.Secrets = cloneVerifiedSecrets(state.Secrets)
	newState.BuildIndexes()

	var previousEntry *AuditEntrySigned
	var checks []SigCheck
	err := log.Iterate(func(idx int, entry *AuditEntrySigned) error {
		// Without this, a forged entry with a stale seq_id takes the skip below
		// and is never checked. Relies on Iterate starting at the first entry.
		position := uint64(idx) + 1 //nolint:gosec // slice index, never negative.
		if entry.SeqID != position {
			return fmt.Errorf("entry at position %d has seq_id %d", position, entry.SeqID)
		}

		if entry.SeqID <= newState.VerifiedUntil {
			previousEntry = entry
			return nil
		}

		if entry.SeqID > upTo {
			return errReplayBound
		}

		// first do the logical checks & then the signature check.
		// operations like init, tell etc. add keys to the keyring which can be required
		// to verify signatures.
		var err error
		switch entry.Operation {
		case OpInit:
			err = verifyInit(log, &newState, entry, kr)
		case OpUserTell:
			err = verifyUserTell(log, &newState, entry, kr)
		case OpUserChangeGroups:
			err = verifyUserChangeGroups(log, &newState, entry, kr)
		case OpUserAddRecipients:
			err = verifyUserAddRecipients(log, &newState, entry, kr)
		case OpUserRmRecipients:
			err = verifyUserRmRecipients(log, &newState, entry, kr)
		case OpSeal:
			err = verifySeal(log, &newState, entry)
		case OpMerge:
			err = verifyMerge(log, &newState, entry)
		case OpSecretAdd:
			err = verifySecretAdd(log, &newState, entry)
		case OpSecretRemove:
			err = verifySecretRemove(log, &newState, entry)
		case OpSecretChangeAccess:
			err = verifySecretChangeAccess(log, &newState, entry)
		case OpSecretChangeFileMode:
			err = verifySecretChangeFileMode(log, &newState, entry)
		case OpSecretMove:
			err = verifySecretMove(log, &newState, entry)
		case OpMarkNeedsRotate:
			err = verifyMarkNeedsRotate(log, &newState, entry)
		case OpResolveRotationMarker:
			err = verifyResolveRotationMarker(log, &newState, entry)
		case OpUserKill, OpUserRename, OpUserRegenerateSignKey:
			// done later (after the signature check) - these mutate signing
			// keys or the signer's own name, which the signature check needs
			// to see in its pre-change form.
		default:
			err = fmt.Errorf("unknown operation %q at seq_id=%d: written by a newer sesam version? please upgrade", entry.Operation, entry.SeqID)
		}

		if err != nil {
			return err
		}

		// check the signature: batch mode defers the crypto and records the
		// expected signer's key; serial mode verifies inline for precise errors.
		if batched {
			checks = append(checks, entrySigCheck(entry, kr))
		} else {
			signatureUser, err := entry.Verify(kr)
			if err != nil {
				return fmt.Errorf("failed to verify signature on entry %d: %w", entry.SeqID, err)
			}

			if signatureUser != entry.ChangedBy {
				return fmt.Errorf("signature was made by %s, not %s (seq_id=%d)", signatureUser, entry.ChangedBy, entry.SeqID)
			}
		}

		// we verify operations there that need to carry out their keyring changes after verify.
		// example: an admin renames himself as single user -> if keyring was already changed then
		// the verify check would have failed if we'd do it before because entry.ChangedBy is with the old name.
		switch entry.Operation {
		case OpUserKill:
			err = verifyUserKill(log, &newState, entry, kr)
		case OpUserRename:
			err = verifyUserRename(log, &newState, entry, kr)
		case OpUserRegenerateSignKey:
			err = verifyUserRegenerateSignKey(log, &newState, entry, kr)
		}

		if err != nil {
			return err
		}

		if previousEntry != nil {
			ok, err := previousEntry.HashMatches(entry.PreviousHash)
			if err != nil {
				return fmt.Errorf("checking chain at position %d: %w", position, err)
			}
			if !ok {
				return fmt.Errorf(
					"broken chain at position %d: %s does not match previous entry",
					position,
					entry.PreviousHash,
				)
			}
		}

		previousEntry = entry
		newState.VerifiedUntil = entry.SeqID
		return nil
	})
	if err != nil && !errors.Is(err, errReplayBound) {
		// Roll the keyring back to its pre-replay contents (in place, so the
		// repo's and managers' pointers stay valid). newState is simply
		// discarded, leaving the caller's state untouched.
		kr.Restore(snap)
		return err
	}

	// Batch-verify the collected signatures. On rejection, roll back and signal
	// verify() to re-run serially so the failing entry can be named.
	if batched && !verifyBatch(checks) {
		kr.Restore(snap)
		return errBatchSignatureRejected
	}

	*state = newState
	return nil
}

// Clone returns an independent copy of the verified state bound to log and kr
// (a stage's forked audit log and cloned keyring). The user/secret slices are
// deep-copied so staged FeedEntry calls cannot mutate the live view.
func (s *VerifiedState) Clone(log *AuditLog, kr Keyring) *VerifiedState {
	cloned := &VerifiedState{
		Users:             cloneVerifiedUsers(s.Users),
		Secrets:           cloneVerifiedSecrets(s.Secrets),
		SealRequiredSeqID: s.SealRequiredSeqID,
		VerifiedUntil:     s.VerifiedUntil,
		LastSealRootHash:  s.LastSealRootHash,
		auditLog:          log,
		keyring:           kr,
		pluginUI:          s.pluginUI,
		initCommit:        s.initCommit,
		extensions:        s.extensions,
	}
	cloned.BuildIndexes()
	return cloned
}
