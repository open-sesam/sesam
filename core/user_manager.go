package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"os"
	"slices"
	"strings"
)

type UserManager struct {
	root     *os.Root
	signer   Signer
	log      *AuditLog
	state    *VerifiedState
	signUser *VerifiedUser
	secMgr   *SecretManager

	// base is the sesam-internal directory the signkeys live under. Empty
	// means the live ".sesam"; a stage sets it to its fork dir so signing-key
	// writes/removes land in the fork.
	base string

	// batch is set between BeginKeyBatch and EndKeyBatch.
	batch *keyBatch
}

// keyBatch collects the key work a batch of user operations defers to its end:
// in between, the recipients may mix post-quantum and classic keys, which age
// cannot encrypt to. Only the end state has to be uniform.
type keyBatch struct {
	wasPQ  bool            // all recipients were post-quantum before the batch
	rotate bool            // a recipient left: the audit log needs a new key
	write  bool            // a recipient joined: the audit key needs re-encrypting
	regen  map[string]bool // users whose signing key must follow their recipients
}

// SetBase points the manager's signkey paths at base (a stage's fork dir).
func (um *UserManager) SetBase(base string) { um.base = base }

// BuildUserManager wires a UserManager. root confines all file I/O to the
// repository.
func BuildUserManager(
	root *os.Root,
	signer Signer,
	log *AuditLog,
	state *VerifiedState,
	secMgr *SecretManager,
) (*UserManager, error) {
	vu, exists := state.UserExists(signer.UserName())
	if !exists {
		// How did we get here? Well, better double check than crash.
		return nil, errors.New("signing user does not exist - bug?")
	}

	return &UserManager{
		root:     root,
		signer:   signer,
		log:      log,
		state:    state,
		signUser: vu,
		secMgr:   secMgr,
	}, nil
}

// BeginKeyBatch defers audit-key writes and signing-key regeneration of the
// following user operations to EndKeyBatch.
func (um *UserManager) BeginKeyBatch() {
	um.batch = &keyBatch{
		wasPQ: AllRecipients(um.state.keyring).AllPostQuantum(),
		regen: make(map[string]bool),
	}
}

// EndKeyBatch checks that the recipients are uniform again and carries out the
// key work the batch deferred.
func (um *UserManager) EndKeyBatch() error {
	batch := um.batch
	um.batch = nil
	if batch == nil {
		return nil
	}

	allRecps := AllRecipients(um.state.keyring)
	if err := checkRecipientKind(allRecps, nil); err != nil {
		return fmt.Errorf("%w (non-pq keys: %s)", err, strings.Join(um.state.ClassicRecipientUsers(), ", "))
	}

	switch {
	case batch.rotate:
		if err := um.log.RotateKey(um.signer, allRecps); err != nil {
			return err
		}
	case batch.write:
		if err := um.log.WriteAuditKey(allRecps); err != nil {
			return err
		}
	}

	users := slices.Sorted(maps.Keys(batch.regen))
	for _, user := range users {
		if _, exists := um.state.UserExists(user); !exists {
			continue
		}
		if err := um.UserRegenerateSignKey(user); err != nil {
			return err
		}
	}

	if !batch.wasPQ && allRecps.AllPostQuantum() {
		slog.Warn("switched to post-quantum keys: older versions of the secrets in git history stay encrypted to the non-pq keys, so rotate the secret values")
	}

	return nil
}

// checkRecipientKind refuses added recipients whose kind (post-quantum or
// classic) differs from the existing ones, as age cannot encrypt a file to
// both. With no added recipients it checks existing on its own.
func checkRecipientKind(existing, added Recipients) error {
	all := slices.Concat(existing, added)
	if len(all) == 0 || all.AllPostQuantum() || !slices.ContainsFunc(all, (*Recipient).IsPostQuantum) {
		return nil
	}

	if len(added) == 0 {
		return errors.New("the repository would mix post-quantum and non-pq keys, which age cannot encrypt to; give every user keys of one kind")
	}

	if existing.AllPostQuantum() {
		hint := "generate one with `age-keygen -pq`"
		for _, r := range added {
			if repo := ForgeProfileRepo(r.Source); repo != "" {
				hint += " and publish it as age.pub in " + repo
				break
			}
			if strings.HasPrefix(string(r.Source), "keyserver:") {
				hint += " and register it at " + geomysKeyserverURL
				break
			}
		}

		return fmt.Errorf(
			"%s is not post-quantum, but every key in this repository is - age cannot encrypt to both kinds; %s",
			strings.Join(classicRecipients(added), ", "), hint,
		)
	}

	return fmt.Errorf(
		"this repository still uses non-pq keys, and age cannot encrypt to post-quantum and non-pq keys at once; " +
			"switch all users together by declaring post-quantum keys for everyone in sesam.yml and running `sesam config apply`",
	)
}

// classicRecipients abbreviates the classic recipients of rs for error messages.
func classicRecipients(rs Recipients) []string {
	var out []string
	for _, r := range rs {
		if !r.IsPostQuantum() {
			out = append(out, r.Abbrev())
		}
	}

	return out
}

func (um *UserManager) UserTell(
	ctx context.Context,
	user string, pubKeySpecs []string,
	groups []string,
) error {
	if err := ValidUserName(user); err != nil {
		return fmt.Errorf("invalid user name: %w", err)
	}

	if err := ValidGroupNames(groups); err != nil {
		return err
	}

	if !um.signUser.IsAdmin() {
		return fmt.Errorf("need to be admin for telling users")
	}

	if _, exists := um.state.UserExists(user); exists {
		// Updating an existing user is orchestrated by the repo layer (change
		// groups + add recipients); this low-level call only ever creates.
		return fmt.Errorf("re-adding user not yet supported")
	}

	if len(pubKeySpecs) == 0 {
		return fmt.Errorf("cannot create user %q without a recipient", user)
	}

	recps, err := ParseAndResolveRecipients(ctx, um.root, pubKeySpecs, um.state.pluginUI)
	if err != nil {
		return err
	}

	// audit key needs to be accessible by all recipients, including the new user.
	// FeedEntry hasn't run yet so the new user isn't in the keyring; add explicitly.
	if err := um.writeAuditKeyWith(recps); err != nil {
		return err
	}

	newUserSigner, err := GenerateSignKeyAt(
		um.root,
		um.base,
		user,
		recps.AgeRecipients(),
	)
	if err != nil {
		return fmt.Errorf("failed to generate signing key: %w", err)
	}

	newUserSignKeyStr := newUserSigner.PublicKey().String()
	if err := um.state.FeedEntry(
		um.signer,
		newAuditEntry(um.signer.UserName(), &DetailUserTell{
			User:       user,
			Groups:     groups,
			PubKeys:    recps.UserPubKeys(),
			SignPubKey: newUserSignKeyStr,
		}),
	); err != nil {
		return err
	}

	return nil
}

func (um *UserManager) ShowUser(user string, dst io.Writer) (bool, error) {
	u, ok := um.state.UserExists(user)
	if ok {
		// convert u to json
		enc := json.NewEncoder(dst)
		enc.SetIndent("", "  ")
		return true, enc.Encode(u)
	}

	return false, nil
}

func (um *UserManager) UserKill(user string) error {
	if !um.signUser.IsAdmin() {
		return fmt.Errorf("need to be admin for killing users")
	}

	if err := um.state.FeedEntry(
		um.signer,
		newAuditEntry(um.signer.UserName(), &DetailUserKill{
			User: user,
		}),
	); err != nil {
		return err
	}

	if err := um.root.RemoveAll(signKeyPath(um.base, user)); err != nil {
		return err
	}

	// audit log needs to be re-encrypted with a fresh key to keep out the deleted user.
	return um.rotateAuditKey()
}

// writeAuditKeyWith re-encrypts the audit key to all recipients plus added
// ones (not yet in the keyring), or defers it to EndKeyBatch.
func (um *UserManager) writeAuditKeyWith(added Recipients) error {
	if um.batch != nil {
		um.batch.write = true
		return nil
	}

	existing := AllRecipients(um.state.keyring)
	if err := checkRecipientKind(existing, added); err != nil {
		return err
	}

	return um.log.WriteAuditKey(slices.Concat(existing, added))
}

// rotateAuditKey gives the audit log a fresh key for the current recipients,
// or defers it to EndKeyBatch.
func (um *UserManager) rotateAuditKey() error {
	if um.batch != nil {
		um.batch.rotate = true
		return nil
	}

	return um.log.RotateKey(um.signer, AllRecipients(um.state.keyring))
}

// regenSignKey follows a change of user's recipients, or defers it to EndKeyBatch.
func (um *UserManager) regenSignKey(user string) error {
	if um.batch != nil {
		um.batch.regen[user] = true
		return nil
	}

	return um.UserRegenerateSignKey(user)
}

func (um *UserManager) UserRename(oldName, newName string) error {
	if !um.signUser.IsAdmin() {
		return fmt.Errorf("need to be admin for renaming users")
	}

	if err := um.state.FeedEntry(
		um.signer,
		newAuditEntry(um.signer.UserName(), &DetailUserRename{
			OldName: oldName,
			NewName: newName,
		}),
	); err != nil {
		return err
	}

	if err := um.root.Rename(
		signKeyPath(um.base, oldName),
		signKeyPath(um.base, newName),
	); err != nil {
		return err
	}

	// Renamed ourselves: the log only accepts the new name from here on.
	if oldName == um.signer.UserName() {
		um.signer = renamedSigner{Signer: um.signer, name: newName}
		um.secMgr.Signer = um.signer
	}

	return nil
}

// UserChangeGroups records the user's new group set and returns it. When
// additive, the caller-supplied groups are merged with the user's current
// membership instead of replacing it; the returned set is what both the audit
// log and the config must reflect.
func (um *UserManager) UserChangeGroups(user string, groups []string, additive bool) ([]string, error) {
	if !um.signUser.IsAdmin() {
		return nil, fmt.Errorf("need to be admin for changing a user groups")
	}

	if additive {
		if vu, ok := um.state.UserExists(user); ok {
			groups = unionGroups(vu.Groups, groups)
		}
	}

	if err := um.state.FeedEntry(
		um.signer,
		newAuditEntry(um.signer.UserName(), &DetailUserChangeGroups{
			User:      user,
			NewGroups: groups,
		}),
	); err != nil {
		return nil, err
	}

	return groups, nil
}

func (um *UserManager) UserAddRecipient(ctx context.Context, user string, pubKeySpecs []string) error {
	if !um.signUser.IsAdmin() {
		return fmt.Errorf("need to be admin for adding recipients an user")
	}

	recps, err := ParseAndResolveRecipients(ctx, um.root, pubKeySpecs, um.state.pluginUI)
	if err != nil {
		return err
	}

	if um.batch == nil {
		if err := checkRecipientKind(AllRecipients(um.state.keyring), recps); err != nil {
			return err
		}
	}

	if err := um.state.FeedEntry(
		um.signer,
		newAuditEntry(um.signer.UserName(), &DetailUserAddRecipients{
			User:    user,
			PubKeys: recps.UserPubKeys(),
		}),
	); err != nil {
		return err
	}

	// make sure new recipients can also decrypt the log.
	if err := um.writeAuditKeyWith(nil); err != nil {
		return err
	}

	signRecps := um.state.keyring.Recipients([]string{user})
	if len(signRecps) == 0 {
		return fmt.Errorf("found no recipients for user: %s", user)
	}

	return um.regenSignKey(user)
}

func (um *UserManager) UserRmRecipient(ctx context.Context, user string, pubKeySpecs []string) error {
	if !um.signUser.IsAdmin() {
		return fmt.Errorf("need to be admin for removing recipients from a user")
	}

	toDeleteRecps, err := ParseAndResolveRecipients(ctx, um.root, pubKeySpecs, um.state.pluginUI)
	if err != nil {
		return err
	}

	// Checked here, not in verify: logs may already hold such an entry.
	if len(toDeleteRecps) == 0 {
		return fmt.Errorf("no recipients to remove from %s", user)
	}

	if err := um.state.FeedEntry(
		um.signer,
		newAuditEntry(um.signer.UserName(), &DetailUserRmRecipients{
			User:    user,
			PubKeys: toDeleteRecps.UserPubKeys(),
		}),
	); err != nil {
		return err
	}

	if err := um.rotateAuditKey(); err != nil {
		return err
	}

	// recipient changed, so the recipients for the private sign key changed.
	// as admin user we might not have access to it, so we have to give the user
	// a new signing key. It's cheap, so not a problem really.
	return um.regenSignKey(user)
}

func (um *UserManager) UserRegenerateSignKey(user string) error {
	if !um.signUser.IsAdmin() {
		return fmt.Errorf("only admins can regenerate signing keys")
	}

	// Validate up front: GenerateSignKeyAt writes a key file, so bail before any
	// disk I/O if the user is unknown (otherwise the empty recipient list fails
	// later with a confusing "no recipients" error).
	if _, exists := um.state.UserExists(user); !exists {
		return fmt.Errorf("user %s does not exist", user)
	}

	newRecps := um.state.keyring.Recipients([]string{user})
	if !newRecps.AllPostQuantum() {
		slog.Warn(
			"the signing key file is encrypted to non-pq recipients, so it is only as quantum-safe as those",
			slog.String("user", user),
		)
	}

	signer, err := GenerateSignKeyAt(
		um.root,
		um.base,
		user,
		newRecps.AgeRecipients(),
	)
	if err != nil {
		return fmt.Errorf("failed to generate signing key: %w", err)
	}

	signKeyStr := signer.PublicKey().String()

	if err := um.state.FeedEntry(
		um.signer,
		newAuditEntry(um.signer.UserName(), &DetailUserRegenerateSignKey{
			User:          user,
			NewSignPubKey: signKeyStr,
		}),
	); err != nil {
		return err
	}

	// Our own key was replaced: the log only accepts the new one from here on.
	if user == um.signer.UserName() {
		um.signer = signer
		um.secMgr.Signer = signer
	}

	return nil
}

// InitAdminUser has to be called on init to create the initial user.
func InitAdminUser(root *os.Root, user string, recps Recipients) (Signer, *AuditLog, error) {
	signer, err := GenerateSignKeyAt(
		root,
		"",
		user,
		recps.AgeRecipients(),
	)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to generate signing key: %w", err)
	}

	signKeyStr := signer.PublicKey().String()
	auditLog, err := InitAuditLog(root, signer, recps, DetailUserTell{
		User:       signer.UserName(),
		Groups:     []string{"admin"},
		PubKeys:    recps.UserPubKeys(),
		SignPubKey: signKeyStr,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("failed to init audit log: %w", err)
	}

	return signer, auditLog, nil
}
