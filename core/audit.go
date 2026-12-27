package core

import (
	"bufio"
	"bytes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"filippo.io/age"
	"github.com/google/uuid"
	"github.com/sahib/renameio/v2"
	"golang.org/x/crypto/chacha20poly1305"
)

const (
	sesamInitialHashSeed = "sesam.init"
)

// Repo-relative audit-log paths (relative to the sesam root). base selects the
// sesam-internal directory ("" = live ".sesam"); a stage passes ".sesam-tmp".
func auditLogPath(base string) string  { return filepath.Join(sesamBase(base), "audit", "log.jsonl") }
func auditInitPath(base string) string { return filepath.Join(sesamBase(base), "audit", "init") }

// Operation specifies what Operation a specific entry describes.
// It is unlikely you need to use this directly.
type Operation string

const (
	OpInit         = Operation("init")
	OpUserTell     = Operation("user.tell")
	OpUserKill     = Operation("user.kill")
	OpSecretAdd    = Operation("secret.add")
	OpSecretRemove = Operation("secret.remove")
	OpSeal         = Operation("seal")
	OpMerge        = Operation("merge")

	// Update operations:
	OpUserRename            = Operation("user.rename")
	OpUserChangeGroups      = Operation("user.change_groups")
	OpSecretMove            = Operation("secret.move")
	OpSecretChangeAccess    = Operation("secret.change_access")
	OpSecretChangeFileMode  = Operation("secret.change_file_mode")
	OpUserAddRecipients     = Operation("user.add_recipients")
	OpUserRmRecipients      = Operation("user.rm_recipients")
	OpUserRegenerateSignKey = Operation("user.regenerate_sign_key")
	OpMarkNeedsRotate       = Operation("secret.mark_needs_rotate")
	OpUnmarkNeedsRotate     = Operation("secret.unmark_needs_rotate")
)

// AuditDetail is a type constraint covering all valid detail types.
type AuditDetail interface {
	DetailInit |
		DetailUserTell |
		DetailUserKill |
		DetailSecretAdd |
		DetailSecretRemove |
		DetailSeal |
		DetailSecretMove |
		DetailSecretChangeAccess |
		DetailSecretChangeFileMode |
		DetailUserRename |
		DetailUserChangeGroups |
		DetailUserAddRecipients |
		DetailUserRmRecipients |
		DetailUserRegenerateSignKey |
		DetailMarkNeedsRotate |
		DetailUnmarkNeedsRotate |
		DetailMerge
}

type AuditEntry struct {
	// Operation describes the operation that happened.
	// See above for a full list.
	Operation Operation `json:"operation"`

	// ChangedBy is the user that executed the operation.
	ChangedBy string `json:"changed_by"`

	// ChangedByBeforeMerge records the original author of an entry that was
	// rebased during a merge and re-signed by the merging admin (ChangedBy).
	// Empty for normal, non-merged entries (omitted from JSON so existing
	// entry hashes stay stable).
	ChangedByBeforeMerge string `json:"changed_by_before_merge,omitempty"`

	// Detail are operation specific details.
	Detail            json.RawMessage `json:"detail"`
	unmarshaledDetail any

	// SeqID is a monontonically increasing. First entry is 1.
	SeqID uint64 `json:"seq_id"`

	// PreviousHash is the hash of the json-encoded previous entry.
	// The hash algorithm is encoded via multihash in the hash itself.
	// It also includes the signature of the previous entry.
	PreviousHash string `json:"previous_hash"`

	// Time is when this operation happened (ISO8601, UTC)
	Time time.Time `json:"time"`
}

func (ae *AuditEntry) Sign(signer Signer) (*AuditEntrySigned, error) {
	wholeEntryJSON, err := json.Marshal(ae)
	if err != nil {
		return nil, fmt.Errorf("marshal current entry: %w", err)
	}

	aes := &AuditEntrySigned{
		AuditEntry: *ae,
	}

	aes.Signature, err = signer.Sign(SesamDomainSignAuditTag, wholeEntryJSON)
	if err != nil {
		return nil, fmt.Errorf("failed to sign entry: %w", err)
	}

	return aes, nil
}

func (ae *AuditEntry) RawDetail() any {
	return ae.unmarshaledDetail
}

// AuditEntrySigned contains a regular AuditEntry but includes the signature based on it.
type AuditEntrySigned struct {
	AuditEntry

	// Signature is a signature made by the user in `ChangedBy` of this entry.
	//
	// Signature includes all fields of AuditEntry (encoded as canonical json)
	// Signed by the user that executed the operation.
	//
	// Since an entry also contains a link to the previous entry we indirectly also
	// sign all previous entries.
	Signature string `json:"signature"`
}

// Encrypt encrypts the json representation of `aes` using `aead` and then base64 encodes it.
// The resulting data will include a newline
func (aes *AuditEntrySigned) Encrypt(aead cipher.AEAD) ([]byte, error) {
	sigJSON, err := json.Marshal(aes)
	if err != nil {
		return nil, fmt.Errorf("marshal signed entry: %w", err)
	}

	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("generate nonce: %w", err)
	}

	encData := aead.Seal(nonce, nonce, sigJSON, seqAssociatedData(aes.SeqID))

	base64Buf := make([]byte, base64.RawStdEncoding.EncodedLen(len(encData))+1)
	base64.RawStdEncoding.Encode(base64Buf, encData)
	base64Buf[len(base64Buf)-1] = '\n'
	return base64Buf, nil
}

// decryptEntryLine opens one entry line: nonce prefix, ciphertext, seq id as
// associated data.
func (al *AuditLog) decryptEntryLine(dst, data []byte, seqID uint64) ([]byte, error) {
	nonceSize := al.aead.NonceSize()
	if len(data) > nonceSize {
		plain, err := al.aead.Open(dst, data[:nonceSize], data[nonceSize:], seqAssociatedData(seqID))
		if err == nil {
			return plain, nil
		}
	}

	// Older commits still carry logs in the pre-nonce container.
	return legacyDecryptEntry(dst, al.key, data, seqID)
}

// Reading the pre-nonce audit log container.
//
// Entries used to be sealed with ChaCha20-Poly1305, the nonce derived from the
// seq id and no associated data. Two branches appending at the same seq then
// reused a (key, nonce) pair, so the format moved to XChaCha20-Poly1305 with a
// stored random nonce.
//
// The container carries no version, so the two are told apart by trying the
// current one first - one failed open, and only for entries that are not in it.
// A version field would not retire this path either: entries written before it
// would still carry none, and VerifyHistory decrypts the log at every commit it
// walks, so a pre-nonce log stays readable for as long as its history does.
// See TestLegacyAuditLogStillLoads.
func legacyDecryptEntry(dst []byte, key [32]byte, data []byte, seqID uint64) ([]byte, error) {
	aead, err := chacha20poly1305.New(key[:])
	if err != nil {
		return nil, fmt.Errorf("init legacy aead: %w", err)
	}

	nonce := make([]byte, aead.NonceSize())
	binary.BigEndian.PutUint64(nonce, seqID)

	plain, err := aead.Open(dst, nonce, data, nil)
	if err != nil {
		return nil, fmt.Errorf("not readable as current or legacy format: %w", err)
	}

	return plain, nil
}

///////// DETAILS /////////////

// DetailInit is added on init.
//
// It is the base of audit log and establishes the first admin user.
// The embedded Admin field pins the initial admin's signing pubkey
// to the trust anchor (.sesam/audit/init), preventing log truncation
// attacks: Eve cannot forge a new init entry with herself as admin
// without rewriting git history.
//
// Verification:
//
// - SeqID must be 1.
// - The hash at .sesam/audit/init must be the same as the hash of this entry (including signature).
// - Admin must have valid keys and include the "admin" group.
// - ChangedBy must match Admin.User.
type DetailInit struct {
	// This is uniquely generated per repo.
	// It has no specific purpose beyond debugging
	// and as input for the initial hash.
	InitUUID string `json:"init_uuid"`

	// InitExtensions lists the extensions enabled for this repo. They phase out
	// legacy behavior for repos created by a sesam version that knows them.
	// See verifyInit() for the reader part and InitAuditLog() for the writer.
	InitExtensions []InitExtension `json:"extensions,omitempty"`

	// Admin is the initial admin user established at repo creation.
	// This pins the admin's signing pubkey to the trust anchor.
	Admin DetailUserTell `json:"admin"`
}

// UserPubKey stores a pub key and from which source it was derived
type UserPubKey struct {
	// Actual encoded key material
	Key string `json:"key"`

	// The source where this key was from (e.g. "github:user" or "config")
	Source KeySource `json:"source"`
}

// DetailUserTell describes a newly added user.
//
// Verification:
//
//   - The ChangedBy user must be an admin user.
//   - A user may not add himself.
//   - The user may not exist already.
//   - Adding users should always be followed by a seal in the log (not a hard error, but a warning).
//   - The seal has to result in a different root hash than before (to make sure files really were changed).
//   - PubKeys and SignPubKeys must be valid keys.
//   - Groups may not have duplicates.
//
// The initial admin is established via DetailInit, not via a separate user.tell entry.
//
// Note:
//
// - If a user is changed (different key e.g.) then this is handled as remove and add.
// - The log contains only the security relevant aspects.
type DetailUserTell struct {
	// User to add.
	User string `json:"user"`

	// Groups the user should be added to.
	Groups []string `json:"group"`

	// PubKeys of that user over time.
	PubKeys []UserPubKey `json:"pub_keys"`

	// SignPubKey of that user.
	SignPubKey string `json:"sign_pub_key"`
}

// DetailUserKill describes the operation of removing a user from the repo.
//
// Verification:
//
// - ChangedBy user must be an admin.
// - The user may not be the last "admin" user in the repo.
// - A seal with different RootHash has to follow after this.
type DetailUserKill struct {
	User string `json:"user"`
}

type DetailUserRename struct {
	OldName string `json:"old_name"`
	NewName string `json:"new_name"`
}

type DetailUserChangeGroups struct {
	User      string   `json:"user"`
	NewGroups []string `json:"new_groups"`
}

type DetailSecretMove struct {
	OldRevealedPath string `json:"old_revealed_path"`
	NewRevealedPath string `json:"new_revealed_path"`
}

type DetailSecretChangeAccess struct {
	RevealedPath string   `json:"revealed_path"`
	AccessGroups []string `json:"access_groups"`
}

// DetailSecretChangeFileMode changes the FileMode a secret is revealed with.
//
// Verification:
//
// - The secret must exist and the author must have access to it.
// - FileMode must be a valid SecretFileMode.
// - No seal is required: the mode does not affect the encrypted object.
type DetailSecretChangeFileMode struct {
	RevealedPath string         `json:"revealed_path"`
	FileMode     SecretFileMode `json:"mode"`
}

// DetailMarkNeedsRotate marks a secret as needing rotation.
//
// Verification:
//
// - The secret must exist and the author must have access to it.
type DetailMarkNeedsRotate struct {
	RevealedPath string `json:"revealed_path"`
	Note         string `json:"note,omitempty"`
}

// DetailUnmarkNeedsRotate clears every rotation reason a secret has so far,
// e.g. because it was rotated.
//
// Verification:
//
// - The secret must exist and the author must have access to it.
type DetailUnmarkNeedsRotate struct {
	RevealedPath string `json:"revealed_path"`
	Note         string `json:"note,omitempty"`
}

type DetailUserAddRecipients struct {
	User    string       `json:"user"`
	PubKeys []UserPubKey `json:"pub_keys"`
}

type DetailUserRmRecipients struct {
	User    string       `json:"user"`
	PubKeys []UserPubKey `json:"pub_keys"`
}

type DetailUserRegenerateSignKey struct {
	User          string `json:"user"`
	NewSignPubKey string `json:"new_sign_pub_key"`
}

// DetailSecretAdd describes the operation of adding a new secret. Changing the
// access list of an existing secret is a separate operation
// (DetailSecretChangeAccess), and renaming is DetailSecretRename.
//
// Verification:
//
// - The secret must not already exist (adding an existing secret is an error).
// - "admin" may be part of `AccessGroups`, but is implicitly added anyways.
// - An empty `AccessGroups` is therefore valid and means "admin only".
// - `AccessGroups` should not have duplicates.
// - The author must have access to at least one of the proposed groups.
type DetailSecretAdd struct {
	RevealedPath string   `json:"revealed_path"`
	AccessGroups []string `json:"access_groups"`

	// FileMode is omitted entries written before modes existed.
	FileMode SecretFileMode `json:"mode,omitzero"`
}

// DetailSecretRemove is the act of removing a secret.
//
// Verification:
//
//   - Only users with access to this secret may remove it.
//     (User still could remove it from disk/git though...)
type DetailSecretRemove struct {
	RevealedPath string `json:"revealed_path"`
}

// DetailSeal is the operation of sealing all files.
//
// Verification:
//
// - RootHash is the hash of all encrypted files (sorted by path before hash).
//
// Note:
//
//   - FilesSealed, Sealed, Kept and NoAccess are purely informative.
//   - Every path in NeedsRotationAndChanged must need rotation and be sealable
//     by the author.
type DetailSeal struct {
	// This hash is build from the sorted list of all signature footers after seal.
	RootHash string `json:"root_hash"`

	// FilesSealed is the number of files the root hash covers.
	FilesSealed int `json:"files_sealed"`

	// Sealed, Kept and NoAccess split FilesSealed into re-encrypted, left as-is
	// and preserved without access to it. All zero in older entries; omitzero
	// keeps those entries' bytes stable.
	Sealed   int `json:"sealed,omitzero"`
	Kept     int `json:"kept,omitzero"`
	NoAccess int `json:"no_access,omitzero"`

	// NeedsRotationAndChanged lists the secrets that needed rotation and whose
	// plaintext this seal changed, sorted.
	NeedsRotationAndChanged []string `json:"needs_rotation_and_changed,omitzero"`
}

// MergeAction records what a merge did with one of theirs' entries, or the kind
// of a post-merge advisory.
type MergeAction string

const (
	MergeApplied   = MergeAction("applied")   // kept as-is (only re-attributed to the merger)
	MergeRewritten = MergeAction("rewritten") // applied with a modified detail (delta merge)
	MergeDropped   = MergeAction("dropped")   // discarded (revocation/collision/dedupe)
	MergeFlagged   = MergeAction("flagged")   // post-merge advisory about the end state (e.g. R1)
)

// ConflictResolutionEntry is the user-facing record of a single merge decision:
// what happened to one of theirs' entries, or a post-merge advisory. The
// material subset is persisted inside DetailMerge so `sesam log` can show it.
type ConflictResolutionEntry struct {
	Operation            Operation   `json:"operation,omitempty"` // empty for advisories not tied to an op
	Target               string      `json:"target,omitempty"`    // user name, revealed path or group
	Action               MergeAction `json:"action"`
	Reason               string      `json:"reason,omitempty"`
	ChangedByBeforeMerge string      `json:"changed_by_before_merge,omitempty"`
}

// DetailMerge is the informational OpMerge entry appended at the end of a merge.
// It captures provenance (the three tips), applied/dropped counts and only the
// material conflict decisions - routine applies/dedupes and derivable advisories
// stay out of the append-only log. It carries no state; verifyMerge only checks
// the author is an admin.
type DetailMerge struct {
	BaseSeqID     uint64                    `json:"base_seq_id"`
	OurTipSeqID   uint64                    `json:"our_tip_seq_id"`
	TheirTipSeqID uint64                    `json:"their_tip_seq_id"`
	TheirTipHash  string                    `json:"their_tip_hash,omitempty"`
	Applied       int                       `json:"applied"`
	Dropped       int                       `json:"dropped"`
	Resolutions   []ConflictResolutionEntry `json:"resolutions,omitempty"`
}

// InitExtensionName names an extension as stored in DetailInit.Extensions.
type InitExtensionName string

// InitExtension is one entry of DetailInit.Extensions. A sesam version that does
// not know a required extension refuses the repo; an optional one is ignored.
type InitExtension struct {
	Name     InitExtensionName `json:"name"`
	Required bool              `json:"required"`
}

const (
	// InitExtensionMergeTipHash requires every merge to bind their tip by hash.
	InitExtensionMergeTipHash InitExtensionName = "merge-tip-hash"
)

// InitExtensions is the parsed form of DetailInit.InitExtensions.
type InitExtensions struct {
	DisableLegacyMergeVerify bool
}

// AuditLog records all operations that change the state of the sesam repo.
// It is an append-only log that cannot be rewritten.
//
// We require this audit log for two use cases:
//
// 1. Letting the user audit what has happened in the past (i.e. reading logs)
// 2. Authenticating every change of users, groups and access lists.
//
// The first use case is probably self explanatory.
// Use case 2 needs some explanation. Consider the following example.
//
//  1. Eve is a regular user that has no admin rights, but can push to the git repo.
//  2. Eve could just write herself into sesam.yml as new admin.
//  3. Eve could even replace all encrypted files with ones she controls optionally.
//     (she can't decrypt serets she had no prior access to, but she could try substitute them)
//  3. Eve could then push those changes to a remote and hope another user would re-encrypt the files for
//     her so that she now has admin access to all of them.
//
// This attack vector should be protected by the audit log.
// Eve has three options:
//
//  1. Eve does not add something to the audit log:
//     => verify can reconstruct the user/group/access and would notice that the state in sesam.yml is not the expected state.
//  2. Eve adds according entries to the audit log:
//     => Adding a user requires the signature of an existing admin.
//     => verify would therefore notice a self-signed signature.
//  3. Eve truncates the log and rebuilds it to her liking:
//     => verify needs to check that the log in the previous commit had the same initial root.
//     => For this we write .sesam/audit/init - the hash of the initial log entry.
//     => This hash is then compared to the init of current audit log.
//     => If it matches, we can assume the log did not get truncated.
//     => For added safety, we can also check if .sesam/audit/init was never changed via git.
//     => If no .git/ repo is there we should not just have a hard dependency but print a warning.
//     => This is also the reason why we should not allow git push --force, as this might be used to rewrite history.
//
// In all cases verify would complain about it and warn an user about Eve.
type AuditLog struct {
	Entries []AuditEntrySigned `json:"entries"`

	// SesamDir is the absolute dir in which .sesam resides. Kept for git
	// interop (e.g. the init-file trust-anchor check); file I/O goes via root.
	SesamDir string `json:"-"`

	// root confines audit-log file I/O to the repository. Paths are relative.
	root *os.Root `json:"-"`

	// base is the sesam-internal directory the log/init paths live under.
	// Empty means the live ".sesam"; a stage sets it to its fork dir so the
	// copied log is appended to inside the fork.
	base string `json:"-"`

	// The hash from the .sesam/audit/init file.
	// It should be the same hash as the prev_hash of the 2nd entry.
	InitHash string `json:"-"`

	// file descriptor for adding new entries.
	fd *os.File `json:"-"`

	// encryption support:
	key  [32]byte    `json:"-"`
	aead cipher.AEAD `json:"-"`

	closed bool `json:"-"`

	// writeErr is set once an append failed to reach disk.
	writeErr error `json:"-"`
}

// operationFor returns the operation type for a given detail struct.
func operationFor(detail any) Operation {
	switch detail.(type) {
	case *DetailInit:
		return OpInit
	case *DetailUserTell:
		return OpUserTell
	case *DetailUserKill:
		return OpUserKill
	case *DetailSecretAdd:
		return OpSecretAdd
	case *DetailSecretRemove:
		return OpSecretRemove
	case *DetailSeal:
		return OpSeal
	case *DetailSecretMove:
		return OpSecretMove
	case *DetailSecretChangeAccess:
		return OpSecretChangeAccess
	case *DetailSecretChangeFileMode:
		return OpSecretChangeFileMode
	case *DetailUserRename:
		return OpUserRename
	case *DetailUserChangeGroups:
		return OpUserChangeGroups
	case *DetailUserAddRecipients:
		return OpUserAddRecipients
	case *DetailUserRmRecipients:
		return OpUserRmRecipients
	case *DetailUserRegenerateSignKey:
		return OpUserRegenerateSignKey
	case *DetailMarkNeedsRotate:
		return OpMarkNeedsRotate
	case *DetailUnmarkNeedsRotate:
		return OpUnmarkNeedsRotate
	case *DetailMerge:
		return OpMerge
	default:
		panic(fmt.Sprintf("unknown detail type: %T", detail))
	}
}

// NewAuditEntry creates a new entry with compile-time type safety on the detail.
// The operation is derived from the detail type.
// SeqID, PreviousHash and Time are filled by AuditLog.AddEntry().
func newAuditEntry[T AuditDetail](changedBy string, detail *T) *AuditEntry {
	detailJSON, _ := json.Marshal(detail)
	return &AuditEntry{
		Operation:         operationFor(detail),
		ChangedBy:         changedBy,
		Time:              time.Now().UTC(),
		Detail:            detailJSON,
		unmarshaledDetail: detail,
	}
}

// ParseDetail unmarshals the detail into the given type.
// The result is cached so repeated calls don't re-unmarshal.
func parseDetail[T AuditDetail](e *AuditEntrySigned) (*T, error) {
	if e.unmarshaledDetail != nil {
		if d, ok := e.unmarshaledDetail.(*T); ok {
			return d, nil
		}

		return nil, fmt.Errorf("entry %d: detail is %T, not *%T", e.SeqID, e.unmarshaledDetail, *new(T))
	}

	var d T
	if err := json.Unmarshal(e.Detail, &d); err != nil {
		return nil, fmt.Errorf("unmarshal detail for seq %d: %w", e.SeqID, err)
	}

	e.unmarshaledDetail = &d
	return &d, nil
}

// Hash computes the current hash of the entry when all fields (including signature) are set.
func (aes *AuditEntrySigned) Hash() string {
	// include signature:
	sigJSON, _ := json.Marshal(aes)
	return hashData(sigJSON)
}

// HashMatches reports whether this entry hashes to `stored`, using whichever
// algorithm `stored` declares.
func (aes *AuditEntrySigned) HashMatches(stored string) (bool, error) {
	sigJSON, err := json.Marshal(aes)
	if err != nil {
		return false, err
	}

	return hashedDataEqual(stored, sigJSON)
}

func (aes *AuditEntrySigned) String() string {
	sigJSON, _ := json.MarshalIndent(aes, "", "  ")
	return string(sigJSON)
}

func (aes *AuditEntrySigned) Verify(kr Keyring) (string, error) {
	// do not include signature:
	wholeEntryJSON, err := json.Marshal(aes.AuditEntry)
	if err != nil {
		return "", err
	}

	return kr.Verify(SesamDomainSignAuditTag, wholeEntryJSON, aes.Signature, aes.ChangedBy)
}

// newAuditAEAD builds the audit log's AEAD. XChaCha20's 24 byte nonce makes
// random nonces safe without having to count how many entries share a key.
func newAuditAEAD(key []byte) (cipher.AEAD, error) {
	return chacha20poly1305.NewX(key)
}

// seqAssociatedData binds an entry line to its position in the log.
func seqAssociatedData(seqID uint64) []byte {
	return binary.BigEndian.AppendUint64(nil, seqID)
}

// newAuditKey returns a fresh symmetric key for the audit log.
func newAuditKey() [32]byte {
	var key [32]byte
	rand.Read(key[:])
	return key
}

// encryptAuditKey wraps key for recps using age, base64-encodes the result,
// and appends a newline. The return value is a complete line-1 for log.jsonl.
func encryptAuditKey(key [32]byte, recps Recipients) ([]byte, error) {
	buf := &bytes.Buffer{}
	w, err := age.Encrypt(buf, recps.AgeRecipients()...)
	if err != nil {
		return nil, fmt.Errorf("encrypt audit key for recipients: %w", err)
	}
	if _, err := w.Write(key[:]); err != nil {
		return nil, fmt.Errorf("write wrapped audit key: %w", err)
	}
	if err := w.Close(); err != nil {
		return nil, fmt.Errorf("finalize age stream: %w", err)
	}
	encoded := base64.RawStdEncoding.EncodeToString(buf.Bytes())
	return []byte(encoded + "\n"), nil
}

// writeEncryptedLog writes a complete audit log to w.
func writeEncryptedLog(w io.Writer, key [32]byte, recps Recipients, entries []AuditEntrySigned) error {
	line1, err := encryptAuditKey(key, recps)
	if err != nil {
		return fmt.Errorf("encrypt audit key: %w", err)
	}
	if _, err := w.Write(line1); err != nil {
		return fmt.Errorf("write key line: %w", err)
	}

	aead, err := newAuditAEAD(key[:])
	if err != nil {
		return fmt.Errorf("init aead: %w", err)
	}

	for idx := range entries {
		b64EntryData, err := entries[idx].Encrypt(aead)
		if err != nil {
			return fmt.Errorf("encrypt entry %d: %w", idx, err)
		}
		if _, err := w.Write(b64EntryData); err != nil {
			return fmt.Errorf("write entry %d: %w", idx, err)
		}
	}

	return nil
}

// WriteEncrypted serializes the whole log to w as an encrypted .jsonl (key line
// for recps + encrypted entries), reusing the log's current symmetric key.
func (al *AuditLog) WriteEncrypted(w io.Writer, recps Recipients) error {
	return writeEncryptedLog(w, al.key, recps, al.Entries)
}

// WriteAuditKey rewrites the log with the same symmetric key but a new recipient
// set. The update is atomic: a tmp file is written and then renamed into place.
// SetBase points the log's paths at base (a stage's fork dir). Only affects
// path-based reopens; an already-open fd keeps writing to its inode.
func (al *AuditLog) SetBase(base string) { al.base = base }

// Fork returns an independent copy of the log bound to base (a stage's fork
// dir). The in-memory entries are copied (so appends on the fork never touch
// the live slice) and a fresh append fd is opened on the already-copied log
// file at base. The symmetric key is reused; a new AEAD is derived to avoid
// sharing cipher state. The caller is responsible for having materialized the
// log file at base beforehand (Repo.materializeFork byte-copies it).
func (al *AuditLog) Fork(root *os.Root, base string) (*AuditLog, error) {
	aead, err := newAuditAEAD(al.key[:])
	if err != nil {
		return nil, fmt.Errorf("derive aead for fork: %w", err)
	}

	fd, err := root.OpenFile(auditLogPath(base), os.O_APPEND|os.O_SYNC|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open forked audit log: %w", err)
	}

	return &AuditLog{
		Entries:  append([]AuditEntrySigned(nil), al.Entries...),
		SesamDir: al.SesamDir,
		root:     root,
		base:     base,
		InitHash: al.InitHash,
		fd:       fd,
		key:      al.key,
		aead:     aead,
	}, nil
}

func (al *AuditLog) WriteAuditKey(recps Recipients) error {
	logPath := auditLogPath(al.base)

	newLine1, err := encryptAuditKey(al.key, recps)
	if err != nil {
		return err
	}

	tmp, err := renameio.NewPendingFile(logPath, renameio.WithRoot(al.root), renameio.WithTempDir(sesamTmpDir(al.base)), renameio.WithPermissions(0o600))
	if err != nil {
		return fmt.Errorf("create tmp audit log: %w", err)
	}
	defer func() {
		_ = tmp.Cleanup()
	}()

	if _, err := tmp.Write(newLine1); err != nil {
		return fmt.Errorf("write key line: %w", err)
	}

	// Stream entry lines verbatim - same symmetric key, no re-encryption needed.
	if _, err := al.fd.Seek(0, io.SeekStart); err != nil {
		return fmt.Errorf("seek log: %w", err)
	}
	br := bufio.NewReader(al.fd)
	if _, err := br.ReadString('\n'); err != nil {
		return fmt.Errorf("skip key line: %w", err)
	}
	if _, err := io.Copy(tmp, br); err != nil {
		return fmt.Errorf("copy entry lines: %w", err)
	}

	if err := tmp.CloseAtomicallyReplace(); err != nil {
		return fmt.Errorf("replace audit log: %w", err)
	}

	_ = al.fd.Close()
	al.fd, err = al.root.OpenFile(logPath, os.O_APPEND|os.O_SYNC|os.O_RDWR, 0o600)
	return err
}

func (al *AuditLog) RotateKey(signer Signer, recps Recipients) error {
	newKey := newAuditKey()

	newAead, err := newAuditAEAD(newKey[:])
	if err != nil {
		return fmt.Errorf("init aead with new key: %w", err)
	}

	logPath := auditLogPath(al.base)

	tmp, err := renameio.NewPendingFile(logPath, renameio.WithRoot(al.root), renameio.WithTempDir(sesamTmpDir(al.base)), renameio.WithPermissions(0o600))
	if err != nil {
		return fmt.Errorf("create tmp audit log: %w", err)
	}
	defer func() {
		_ = tmp.Cleanup()
	}()

	if err := writeEncryptedLog(tmp, newKey, recps, al.Entries); err != nil {
		return err
	}

	if err := tmp.CloseAtomicallyReplace(); err != nil {
		_ = al.Close()
		return fmt.Errorf("swap rotated log into place: %w", err)
	}

	newFd, err := al.root.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_SYNC|os.O_RDWR, 0o600)
	if err != nil {
		_ = al.Close()
		return fmt.Errorf("reopen rotated audit log: %w", err)
	}

	al.key = newKey
	al.aead = newAead
	_ = al.fd.Close()
	al.fd = newFd
	return nil
}

// InitAuditLog initializes an empty audit log on repo init.
// It creates the first init entry which also establishes the initial admin user.
func InitAuditLog(root *os.Root, signer Signer, recps Recipients, admin DetailUserTell) (*AuditLog, error) {
	logPath := auditLogPath("")
	initPath := auditInitPath("")

	if err := root.MkdirAll(filepath.Dir(initPath), 0o700); err != nil {
		return nil, err
	}

	fd, err := root.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_SYNC|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}

	al := &AuditLog{
		SesamDir: root.Name(),
		root:     root,
		fd:       fd,
	}

	// Generate the symmetric key and write it as line 1 of the log.
	al.key = newAuditKey()
	line1, err := encryptAuditKey(al.key, recps)
	if err != nil {
		closeLogged(fd)
		return nil, fmt.Errorf("encrypt audit key: %w", err)
	}
	if _, err := fd.Write(line1); err != nil {
		closeLogged(fd)
		return nil, fmt.Errorf("write audit key line: %w", err)
	}
	if err := fd.Sync(); err != nil {
		closeLogged(fd)
		return nil, fmt.Errorf("sync audit log: %w", err)
	}

	al.aead, err = newAuditAEAD(al.key[:])
	if err != nil {
		return nil, err
	}

	initEntry := newAuditEntry(signer.UserName(), &DetailInit{
		InitUUID: uuid.New().String(),
		Admin:    admin,
		InitExtensions: []InitExtension{
			{
				Name: InitExtensionMergeTipHash,
				// Optional: older versions keep working, they just verify merges laxer.
				Required: false,
			},
		},
	})

	signedEntry, err := al.AddEntry(signer, initEntry, nil)
	if err != nil {
		closeLogged(al.fd)
		return nil, fmt.Errorf("failed to init log: %w", err)
	}

	initHash := signedEntry.Hash()
	if err := renameio.WriteFile(
		initPath,
		[]byte(initHash),
		0o600,
		renameio.WithRoot(root),
		renameio.WithTempDir(SesamTmpDir()),
	); err != nil {
		closeLogged(al.fd)
		return nil, fmt.Errorf("failed to write init file: %w", err)
	}

	al.InitHash = initHash
	return al, nil
}

func (al *AuditLog) Close() error {
	if al.closed {
		return nil
	}

	// attempt to kill the security relevant memory:
	al.aead = nil
	al.key = [32]byte{}
	al.closed = true
	if al.fd == nil {
		return nil
	}

	return al.fd.Close()
}

// AddEntry will add another signed entry to the audit log.
// This action is non-reversible, not even via code - make sure that the data added is correct!
//
// The `verify` function is called before append the log to the file on disk, use this to make
// sure that the log verifies as correctly by calling state.Update().
func (al *AuditLog) AddEntry(signer Signer, e *AuditEntry, verify func() error) (*AuditEntrySigned, error) {
	if al.closed {
		return nil, os.ErrClosed
	}
	if al.writeErr != nil {
		return nil, fmt.Errorf("audit log unusable after a failed write: %w", al.writeErr)
	}

	e.SeqID = uint64(len(al.Entries)) + 1

	if len(al.Entries) > 0 {
		// Compute hash of previous entry:
		e.PreviousHash = al.Entries[len(al.Entries)-1].Hash()
	} else {
		// use a fixed hash, just so we don't have to deal with that value being sometimes empty.
		e.PreviousHash = hashData([]byte(sesamInitialHashSeed))
	}

	aes, err := e.Sign(signer)
	if err != nil {
		return nil, fmt.Errorf("failed to sign entry: %w", err)
	}

	al.Entries = append(al.Entries, *aes)

	if verify != nil {
		if err := verify(); err != nil {
			// The caller reports err; the entry itself (keys, signature) is just noise.
			slog.Debug("verify failed - revert last entry", slog.Uint64("seq", aes.SeqID), slog.Any("op", aes.Operation), slog.Any("err", err))
			al.Entries = al.Entries[:len(al.Entries)-1] // pop failed entry off.
			return aes, err
		}
	}

	// In-memory logs (no fd) - e.g. the merge planning log - keep entries only
	// in al.Entries; encryption and persistence are the caller's responsibility.
	// This lets merge reuse the sign/verify/rechain machinery without writing to
	// disk mid-plan.
	if al.fd == nil {
		return aes, nil
	}

	if err := al.persist(aes); err != nil {
		// The verified state already counts this entry, so later entries
		// would chain onto one that is not on disk. Refuse them instead;
		// the caller rolls back.
		al.Entries = al.Entries[:len(al.Entries)-1]
		al.writeErr = err
		return nil, err
	}

	return aes, nil
}

// persist appends one entry to the log file, cutting off a partial write.
func (al *AuditLog) persist(aes *AuditEntrySigned) error {
	b64EntryData, err := aes.Encrypt(al.aead)
	if err != nil {
		return fmt.Errorf("encrypt entry: %w", err)
	}

	info, err := al.fd.Stat()
	if err != nil {
		return fmt.Errorf("stat audit log: %w", err)
	}

	if _, err := al.fd.Write(b64EntryData); err != nil {
		_ = al.fd.Truncate(info.Size())
		return fmt.Errorf("append entry to log: %w", err)
	}

	if err := al.fd.Sync(); err != nil {
		_ = al.fd.Truncate(info.Size())
		return fmt.Errorf("sync audit log: %w", err)
	}

	return nil
}

// AsJSON encodes the audit log as JSON to the specified writer
func (al *AuditLog) AsJSON(w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(al)
}

func (al *AuditLog) Iterate(fn func(idx int, entry *AuditEntrySigned) error) error {
	if al.closed {
		return os.ErrClosed
	}

	for idx := 0; idx < len(al.Entries); idx++ {
		if err := fn(idx, &al.Entries[idx]); err != nil {
			return err
		}
	}

	return nil
}

func loadAuditKey(data []byte, ids Identities) ([]byte, error) {
	r, err := age.Decrypt(bytes.NewReader(data), ids.AgeIdentities()...)
	if err != nil {
		return nil, fmt.Errorf("decrypt audit key (no matching identity?): %w", err)
	}

	key, err := io.ReadAll(r)
	if err != nil {
		return nil, fmt.Errorf("read decrypted audit key: %w", err)
	}

	if len(key) != chacha20poly1305.KeySize {
		return nil, fmt.Errorf("audit key is not %d byte", chacha20poly1305.KeySize)
	}

	return key, nil
}

// LoadAuditLogFromPath opens an audit log file at `logPath` with `ids`.
//
// It does not protect against path traversal!
// Avoid using this function, it's only there to allow git integration (where paths are in some random tmp folder we don't control).
//
// Note that this does not load the init hash file as it assuems that it's not accessible.
func LoadAuditLogFromPath(logPath string, ids Identities) (*AuditLog, error) {
	//nolint:gosec // see comment
	fd, err := os.Open(logPath)
	if err != nil {
		return nil, err
	}

	al, err := loadAuditLogFromFd(fd, ids)
	if err != nil {
		closeLogged(fd)
		return nil, err
	}

	al.fd = fd
	return al, nil
}

// loadAuditLogFile parses a log.jsonl file and returns the populated AuditLog.
// The returned struct has fd=nil; callers that need to append must open their own fd.
func loadAuditLogFile(root *os.Root, logPath string, ids Identities) (*AuditLog, error) {
	fd, err := root.Open(logPath)
	if err != nil {
		return nil, err
	}

	defer closeLogged(fd)

	return loadAuditLogFromFd(fd, ids)
}

func loadAuditLogFromFd(fd *os.File, ids Identities) (*AuditLog, error) {
	info, err := fd.Stat()
	if err != nil {
		return nil, err
	}

	// Reject audit logs bigger than 512M.
	if info.Size() > 512*1024*1024 {
		return nil, fmt.Errorf("audit log too big (> 512M). Please consider opening a bug report")
	}

	return loadAuditLogFromReader(fd, ids)
}

func loadAuditLogFromReader(rd io.Reader, ids Identities) (*AuditLog, error) {
	al := &AuditLog{}

	scanner := bufio.NewScanner(rd)
	scanner.Buffer(make([]byte, 1024*1024), 1024*1024)

	// Line 1: base64-encoded age-encrypted key.
	if !scanner.Scan() {
		return nil, fmt.Errorf("audit log is empty (missing key line)")
	}

	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("scanning audit log failed: %w", err)
	}

	keyB64 := scanner.Bytes()
	keyRaw := make([]byte, base64.RawStdEncoding.DecodedLen(len(keyB64)))
	n, err := base64.RawStdEncoding.Decode(keyRaw, keyB64)
	if err != nil {
		return nil, fmt.Errorf("base64 decode key line: %w", err)
	}
	key, err := loadAuditKey(keyRaw[:n], ids)
	if err != nil {
		return nil, fmt.Errorf("failed to load audit key: %w", err)
	}
	copy(al.key[:], key)
	al.aead, err = newAuditAEAD(key)
	if err != nil {
		return nil, fmt.Errorf("init aead: %w", err)
	}

	// Lines 2+: encrypted entries, each prefixed with its own nonce.
	decBuf := make([]byte, 64*1024)   // base64 decode target, grown as needed
	plainBuf := make([]byte, 16*1024) // AEAD plaintext target, grown by Open
	lineNumber := 0
	for scanner.Scan() {
		lineNumber++
		entryB64 := scanner.Bytes()

		needed := base64.RawStdEncoding.DecodedLen(len(entryB64))
		if needed > len(decBuf) {
			decBuf = make([]byte, needed*2)
		}
		n, err := base64.RawStdEncoding.Decode(decBuf, entryB64)
		if err != nil {
			return nil, fmt.Errorf("base64 decode line %d: %w", lineNumber, err)
		}

		jsonData, err := al.decryptEntryLine(plainBuf[:0], decBuf[:n], uint64(len(al.Entries)+1))
		if err != nil {
			return nil, fmt.Errorf("decrypt line %d: %w", lineNumber, err)
		}

		var entry AuditEntrySigned
		if err := json.Unmarshal(jsonData, &entry); err != nil {
			return nil, fmt.Errorf("failed to unmarshal line %d: %w", lineNumber, err)
		}
		al.Entries = append(al.Entries, entry)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("scan log: %w", err)
	}

	return al, nil
}

// LoadAuditLog reads the audit log from disk and gives you a handle to operate on it.
// It does NOT verify the log yet. Call Verify() for that.
func LoadAuditLog(root *os.Root, ids Identities) (*AuditLog, error) {
	return LoadAuditLogAt(root, "", ids)
}

// LoadAuditLogAt is LoadAuditLog but reads from the sesam-internal directory
// base ("" = live ".sesam"). A stage passes its fork dir (".sesam-tmp") so the
// returned handle reads/appends the copied log inside the fork.
func LoadAuditLogAt(root *os.Root, base string, ids Identities) (*AuditLog, error) {
	logPath := auditLogPath(base)
	initPath := auditInitPath(base)

	al, err := loadAuditLogFile(root, logPath, ids)
	if err != nil {
		return nil, err
	}

	al.SesamDir = root.Name()
	al.root = root
	al.base = base

	initData, err := readFileLimitedRoot(root, initPath, 256)
	if err != nil {
		return nil, err
	}
	al.InitHash = strings.TrimSpace(string(initData))

	al.fd, err = root.OpenFile(logPath, os.O_APPEND|os.O_SYNC|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}

	return al, nil
}

// BuildRootHash will produce a combined hash ("Root Hash") out of all
// hashes of encrypted files. It serves as general integrity protection
// (a bit similar like a merkle tree, just not with hierarchy)
//
// Side effect: This will sort `sigs`
func buildRootHash(sigs []*secretFooter) string {
	return hashData(rootHashInput(sigs))
}

func rootHashInput(sigs []*secretFooter) []byte {
	sort.Slice(sigs, func(i, j int) bool {
		return sigs[i].RevealedPath < sigs[j].RevealedPath
	})

	b := bytes.NewBuffer(nil)
	for _, sig := range sigs {
		b.WriteString(sig.CipherTextHash)
		b.WriteByte('\n')
	}

	return b.Bytes()
}

// ShowAuditLog decrypts the audit log at path and writes it as JSON to w.
// In-repo paths are read through root; an absolute path (e.g. git's extracted
// blob temp file) is opened directly. sesamDir is not used for key lookup.
func ShowAuditLog(root *os.Root, ids Identities, path string, w io.Writer) (bool, error) {
	fd, err := openForShow(root, path)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return true, err
	}
	defer closeLogged(fd)

	info, err := fd.Stat()
	if err != nil {
		return true, err
	}

	// Reject audit logs bigger than 512M.
	if info.Size() > 512*1024*1024 {
		return true, fmt.Errorf("audit log too big (> 512M). Please consider opening a bug report")
	}

	al, err := loadAuditLogFromReader(fd, ids)
	if err != nil {
		return true, err
	}

	return true, al.AsJSON(w)
}
