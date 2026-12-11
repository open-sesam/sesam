package core

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"filippo.io/age"
	"filippo.io/age/agessh"
	"filippo.io/age/plugin"
	"filippo.io/age/tag"
	"golang.org/x/crypto/ssh"
)

// SupportedForges lists the forge prefixes (`<forge>:<user>`), sorted.
var SupportedForges = slices.Sorted(maps.Keys(forges))

// KeySource records where a public key originally came from. It is
// stored alongside the key itself in the audit log so that a later
// `verify --forge` can refetch and compare against the recorded value.
//
// Valid values are either KeySourceManual (the key was given verbatim
// in the config) or one of the spec forms understood by
// ResolveRecipient (e.g. "github:alice", "https://example.com/k.pub",
// "file://keys/k.pub").
type KeySource string

// KeySourceManual marks a key that was provided directly as raw key
// material in the config, rather than resolved from a forge id, URL,
// or file path. All other source values describe a specific way how
// the key was retrieved and (potentially) could be retrieved again.
const KeySourceManual KeySource = "manual"

// Recipient is the public part of an Identity.
// It is called "Recipient" because it references a person that
// is later to decrypt a secret.
type Recipient struct {
	age.Recipient
	comparablePublicKey
	Source KeySource `json:"-"`
}

func (r *Recipient) MarshalJSON() ([]byte, error) {
	return json.Marshal(UserPubKey{
		Key:    r.String(),
		Source: r.Source,
	})
}

func (r *Recipient) UnmarshalJSON(data []byte) error {
	var pub UserPubKey
	if err := json.Unmarshal(data, &pub); err != nil {
		return err
	}

	// Decoding never talks to the user; plugins only run on Wrap.
	parsed, err := ParseRecipient(pub.Key, NewNonInteractivePluginUI())
	if err != nil {
		return err
	}

	*r = *parsed
	r.Source = pub.Source
	return nil
}

type FileKeyWrapper struct {
	r   age.Recipient
	key []byte
}

func (fkw *FileKeyWrapper) Wrap(fileKey []byte) ([]*age.Stanza, error) {
	fkw.key = fileKey
	return fkw.r.Wrap(fileKey)
}

func (fkw *FileKeyWrapper) WrapWithLabels(fileKey []byte) (s []*age.Stanza, labels []string, err error) {
	fkw.key = fileKey
	rwl, ok := fkw.r.(age.RecipientWithLabels)
	if !ok {
		s, err = fkw.r.Wrap(fileKey)
		return s, nil, err
	}

	// age refuses to mix post-quantum and non-pq recipients; sesam allows it
	// while users migrate one by one. Such a file is only as strong as its
	// weakest stanza. This is here for easier migration purposes, since we warn
	// in `sesam verify` and other places anyways (otherwise we'd need to turn
	// all users to pq keys in one change)
	s, labels, err = rwl.WrapWithLabels(fileKey)
	return s, slices.DeleteFunc(labels, func(l string) bool { return l == "postquantum" }), err
}

func (fkw *FileKeyWrapper) ReadKey() []byte {
	key := fkw.key
	fkw.key = nil
	return key
}

// Recipients is a helper to manage several recipients
type Recipients []*Recipient

func (rs Recipients) AgeRecipients() []age.Recipient {
	ageRecps := make([]age.Recipient, 0, len(rs))
	for _, recp := range rs {
		ageRecps = append(ageRecps, &FileKeyWrapper{
			r: recp.Recipient,
		})
	}

	return ageRecps
}

// AllPostQuantum reports whether rs is non-empty and every recipient is
// post-quantum.
func (rs Recipients) AllPostQuantum() bool {
	for _, r := range rs {
		if !r.IsPostQuantum() {
			return false
		}
	}

	return len(rs) > 0
}

func (rs Recipients) UserPubKeys() []UserPubKey {
	upks := make([]UserPubKey, 0, len(rs))
	for _, recp := range rs {
		upks = append(upks, UserPubKey{
			Key:    recp.String(),
			Source: recp.Source,
		})
	}

	return upks
}

// IsPostQuantum reports whether r is a hybrid ML-KEM recipient: native
// (age1pq1…) or tagged for hardware keys (age1tagpq1…).
// shortcut: other plugin recipients count as classic; asking a plugin for its
// labels means running it, revisit once PQ plugins exist.
func (r *Recipient) IsPostQuantum() bool {
	if _, ok := r.Recipient.(*age.HybridRecipient); ok {
		return true
	}

	return strings.HasPrefix(r.String(), "age1tagpq1")
}

// Abbrev shortens long keys (post-quantum ones are ~1.9 KB) for messages.
func (r *Recipient) Abbrev() string {
	s := r.String()
	if len(s) <= 40 {
		return s
	}

	return s[:24] + "…" + s[len(s)-8:]
}

// Spec is how a recipient would be written in a config: the spec it was
// resolved from (a forge id, a URL, a file path), or the key material itself
// when it was given verbatim or its source is unset (a zero-value Source
// has no spec form to fall back to besides the material itself).
func (r *Recipient) Spec() string {
	if r.Source == KeySourceManual || r.Source == "" {
		return r.String()
	}

	return string(r.Source)
}

// CanonicalKeySpec returns spec in the form the audit log records a key given
// verbatim: an SSH key loses its comment (user@host). Any other spec, and an
// SSH key that does not parse, is returned as is.
func CanonicalKeySpec(spec string) string {
	if !strings.HasPrefix(spec, "ssh-") {
		return spec
	}

	canonical, err := canonicalSSHKey(spec)
	if err != nil {
		return spec
	}

	return canonical
}

// canonicalSSHKey re-marshals an authorized_keys line without its comment.
func canonicalSSHKey(key string) (string, error) {
	sshPub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(key))
	if err != nil {
		return "", err
	}

	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub))), nil
}

// Specs is Spec over the whole list, deduplicated - one forge id can have
// produced several recorded keys, and a config declares it once.
func (rs Recipients) Specs() []string {
	specs := make([]string, 0, len(rs))
	for _, recp := range rs {
		if spec := recp.Spec(); !slices.Contains(specs, spec) {
			specs = append(specs, spec)
		}
	}

	return specs
}

func (rs Recipients) Strings() []string {
	strs := make([]string, 0, len(rs))
	for _, recp := range rs {
		strs = append(strs, recp.String())
	}

	return strs
}

// Equal reports whether rs and o hold the same recipients, ignoring order.
// Duplicates count: an incoming DetailUserTell is not validated for uniqueness,
// and a "found somewhere" check would let [K1,K1] equal [K1,K2]
func (rs Recipients) Equal(o Recipients) bool {
	if len(rs) != len(o) {
		return false
	}

	used := make([]bool, len(o))
	for _, a := range rs {
		found := false
		for i, b := range o {
			if used[i] || !a.Equal(b) {
				continue
			}
			used[i], found = true, true
			break
		}

		if !found {
			return false
		}
	}

	return true
}

func forgeIdToUser(arg string) string {
	_, user, _ := strings.Cut(arg, ":")
	return strings.TrimSpace(user)
}

// forgeURLs are the per-forge URL templates; %[1]s is the user name.
type forgeURLs struct {
	// agePub is an age.pub in the user's profile repository - a sesam
	// convention, not a forge feature. Must answer 404 when missing.
	agePub string
	keys   string // the user's SSH keys
	// profileRepo names the profile repository in hints.
	profileRepo string
}

// Forges host no age keys, so `<forge>:<user>` first looks for an age.pub in
// the user's profile repository and falls back to the user's SSH keys.
// Variables for tests.
var (
	forges = map[string]forgeURLs{
		"github": {
			agePub:      "https://raw.githubusercontent.com/%[1]s/%[1]s/HEAD/age.pub",
			keys:        "https://github.com/%[1]s.keys",
			profileRepo: "github.com/%[1]s/%[1]s",
		},
		"gitlab": {
			// The raw web URL redirects to a sign-in page for a missing
			// project; the API answers 404.
			agePub:      "https://gitlab.com/api/v4/projects/%[1]s%%2F%[1]s/repository/files/age.pub/raw",
			keys:        "https://gitlab.com/%[1]s.keys",
			profileRepo: "gitlab.com/%[1]s/%[1]s",
		},
		"codeberg": {
			agePub:      "https://codeberg.org/%[1]s/.profile/raw/HEAD/age.pub",
			keys:        "https://codeberg.org/%[1]s.keys",
			profileRepo: "codeberg.org/%[1]s/.profile",
		},
	}
	forgeHTTPClient *http.Client
)

// forgeProfileRepo names where a user of a `<forge>:<user>` source publishes
// their age.pub, or "" for other sources.
func forgeProfileRepo(source KeySource) string {
	forge, user, ok := strings.Cut(string(source), ":")
	urls, known := forges[forge]
	if !ok || !known {
		return ""
	}

	return fmt.Sprintf(urls.profileRepo, strings.TrimSpace(user))
}

// errLinkNotFound reports a key link answered with 404.
var errLinkNotFound = errors.New("not found")

// maxKeyMaterialSize bounds the bytes we accept from a single forge
// fetch or local key file. Forge endpoints can return several keys at
// once (one per line), which is why this is generous.
const maxKeyMaterialSize = 32 * 1024

// ResolveRecipient handles special recipient spec forms (forge ids
// like "github:user", "https://..." links, and "file://..." paths).
// All other inputs are returned verbatim and recorded as
// KeySourceManual.
//
// The returned source records the spec form so that the caller can
// store it in the audit log alongside the resolved key material.
//
// file:// paths are read through root and must be relative (i.e.
// sesam-relative), so the key file lives inside the repository and
// every other admin can resolve the same spec.
func ResolveRecipient(ctx context.Context, root *os.Root, pubKeySpec string) ([]string, KeySource, error) {
	forge, _, _ := strings.Cut(pubKeySpec, ":")
	urls, isForge := forges[forge]

	var forgeURL string
	switch {
	case isForge:
		user := url.QueryEscape(forgeIdToUser(pubKeySpec))
		keys, err := resolveLink(ctx, fmt.Sprintf(urls.agePub, user), forgeHTTPClient)
		if !errors.Is(err, errLinkNotFound) {
			return keys, KeySource(pubKeySpec), err
		}
		forgeURL = fmt.Sprintf(urls.keys, user)
	case strings.HasPrefix(pubKeySpec, "keyserver:"):
		ks, err := defaultKeyserver()
		if err != nil {
			return nil, "", err
		}

		key, err := ks.Lookup(ctx, forgeIdToUser(pubKeySpec), forgeHTTPClient)
		if err != nil {
			return nil, "", err
		}

		return []string{key}, KeySource(pubKeySpec), nil
	case strings.HasPrefix(pubKeySpec, "https://"):
		forgeURL = pubKeySpec
	case strings.HasPrefix(pubKeySpec, "file://"):
		// Relative so the file lives in the repo and other admins can
		// resolve the same spec; root confines the read to the repo.
		path := strings.TrimPrefix(pubKeySpec, "file://")
		if filepath.IsAbs(path) {
			return nil, "", fmt.Errorf("file:// recipient path must be relative to the repository: %s", pubKeySpec)
		}
		if root == nil {
			return nil, "", fmt.Errorf("cannot resolve %s without a repository root", pubKeySpec)
		}

		fd, err := root.Open(path)
		if err != nil {
			return nil, "", fmt.Errorf("failed to open %s: %w", pubKeySpec, err)
		}

		defer closeLogged(fd)

		data, err := io.ReadAll(io.LimitReader(fd, maxKeyMaterialSize))
		if err != nil {
			return nil, "", fmt.Errorf("failed to read %s: %w", pubKeySpec, err)
		}

		// Like the forge/https branch: one key per line, trailing
		// newlines trimmed (age rejects keys with a trailing '\n').
		return splitByLine(string(data)), KeySource(pubKeySpec), nil
	default:
		// pass through, assume it was directly specified in the config.
		return []string{pubKeySpec}, KeySourceManual, nil
	}

	keys, err := resolveLink(ctx, forgeURL, forgeHTTPClient)
	return keys, KeySource(pubKeySpec), err
}

// splitByLine returns one key per line, dropping blank lines and comments.
func splitByLine(s string) []string {
	lines := []string{}
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if len(line) == 0 || strings.HasPrefix(line, "#") {
			continue
		}
		lines = append(lines, line)
	}

	return lines
}

const maxKeyRedirects = 5

// httpsOnlyRedirect makes sure that redirects do not degrade to http only
func httpsOnlyRedirect(req *http.Request, via []*http.Request) error {
	if req.URL.Scheme != "https" {
		return fmt.Errorf("refused redirect to non-https url: %s", req.URL.Redacted())
	}

	if len(via) >= maxKeyRedirects {
		return fmt.Errorf("refused to follow more than %d redirects", maxKeyRedirects)
	}

	return nil
}

// resolveLink downloads the public-key material at the given https URL.
func resolveLink(ctx context.Context, url string, client ...*http.Client) ([]string, error) {
	data, err := fetchLink(ctx, url, client...)
	if err != nil {
		return nil, err
	}

	return splitByLine(string(data)), nil
}

// fetchLink downloads at most maxKeyMaterialSize bytes from an https URL.
// A 404 is reported as errLinkNotFound.
func fetchLink(ctx context.Context, url string, client ...*http.Client) ([]byte, error) {
	if !strings.HasPrefix(url, "https://") {
		// we should not download public keys over http:// or whatever.
		// https is not ideal either, so links should be noted in the docs to be difficult from a security perspective.
		return nil, fmt.Errorf("unsupported protocol scheme: %s", url)
	}

	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to build request: %w", err)
	}

	// A caller-supplied client is copied, not modified: the redirect policy
	// has to hold for it as well, and the client is not ours to change.
	hc := &http.Client{Timeout: 30 * time.Second}
	if len(client) > 0 && client[0] != nil {
		copied := *client[0]
		hc = &copied
	}
	hc.CheckRedirect = httpsOnlyRedirect

	resp, err := hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("failed to download %s: %w", url, err)
	}
	defer closeLogged(resp.Body)

	if resp.StatusCode == http.StatusNotFound {
		return nil, fmt.Errorf("%s: %w", url, errLinkNotFound)
	}

	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("%s failed with code %d", url, resp.StatusCode)
	}

	tr := io.LimitReader(resp.Body, maxKeyMaterialSize)
	buf := bytes.Buffer{}
	_, err = io.Copy(&buf, tr)
	return buf.Bytes(), err
}

// errUnknownRecipientType marks key types age cannot encrypt to. Forges list
// all of a user's keys, so ParseRecipients skips these instead of failing.
var errUnknownRecipientType = errors.New("unknown recipient type")

// PrivateKeyError reports that a recipient spec resolved to private key
// material rather than a public one.
type PrivateKeyError struct {
	Kind string
}

func (e *PrivateKeyError) Error() string {
	return fmt.Sprintf(
		"this is a private key (%s), not a public one - "+
			"use the recipient from its »# public key:« line instead",
		e.Kind,
	)
}

// ParseRecipient turns a public key string into a recipient age can use to
// encrypt. Accepts X25519 (`age1…`), hybrid (`age1pq1…`), tagged P-256
// (`age1tag1…`, `age1tagpq1…`), age plugin recipients
// (`age1yubikey1…`, `age1tpm1…`, …) and SSH public keys. pluginUI is required
// when arg may be a plugin recipient; pass NewInteractivePluginUI() when in
// doubt - it is invoked only if a plugin actually prompts during Wrap.
// This function does not resolve forge-ids or links.
func ParseRecipient(arg string, pluginUI *PluginUI) (*Recipient, error) {
	var r age.Recipient
	var s string
	var err error

	// NOTE: Code based on age cli.
	switch {
	case strings.HasPrefix(arg, "age1pq1"):
		hr, err := age.ParseHybridRecipient(arg)
		if err != nil {
			return nil, err
		}

		r, s = hr, hr.String()
	case strings.HasPrefix(arg, "age1tag1") || strings.HasPrefix(arg, "age1tagpq1"):
		// Native P-256 (or hybrid) recipients for hardware/KMS keys: wrapping
		// needs no plugin binary, only the identity side does.
		tr, err := tag.ParseRecipient(arg)
		if err != nil {
			return nil, err
		}

		r, s = tr, tr.String()
	case strings.HasPrefix(arg, "age1"):
		// X25519 (HRP "age") and plugin recipients (HRP "age1<name>") share
		// the `age1` literal prefix. Try X25519 first; on HRP mismatch fall
		// through to plugin parsing so e.g. `age1yubikey1…` resolves.
		xr, xerr := age.ParseX25519Recipient(arg)
		if xerr == nil {
			r, s = xr, xr.String()
			break
		}
		pr, perr := parsePluginRecipient(arg, pluginUI)
		if perr != nil {
			return nil, fmt.Errorf("not a recognized age recipient: %w", errors.Join(xerr, perr))
		}
		r, s = pr.Recipient, pr.String()
	case strings.HasPrefix(arg, "ssh-"):
		// e.g. ssh-mldsa44-ed25519 is sign-only; age cannot encrypt to it.
		if typ := strings.Fields(arg)[0]; typ != "ssh-rsa" && typ != "ssh-ed25519" {
			return nil, fmt.Errorf("%w: %s", errUnknownRecipientType, typ)
		}

		// ssh keys have no stringer sadly. Incoming ssh keys might contain comments (like user@host) or options.
		// which can making comparison hard. Parse it therefore and re-marshal to strip that kind of stops.
		canonical, err := canonicalSSHKey(arg)
		if err != nil {
			return nil, err
		}

		sr, err := agessh.ParseRecipient(arg)
		if err != nil {
			return nil, err
		}

		r, s = sr, canonical
	default:
		// A private key where a public one belongs is an easy mistake: it is
		// the same file `sesam init -i` takes. Name it, and do not echo the
		// value - it would put the secret in the terminal and the logs.
		switch kind := IdentityType(arg); kind {
		case "empty":
			return nil, errors.New("empty recipient")
		case "unknown":
			return nil, errUnknownRecipientType
		default:
			return nil, &PrivateKeyError{Kind: kind}
		}
	}

	spk := newStringPubKey(s)
	return &Recipient{
		Recipient:           r,
		comparablePublicKey: spk,
		Source:              KeySourceManual,
	}, err
}

// PluginName returns the age plugin that encrypting to r runs (`age1<name>1…`).
// Native recipients, age1tag1 and age1tagpq1 included, need none.
func (r *Recipient) PluginName() (string, bool) {
	pr, ok := r.Recipient.(*plugin.Recipient)
	if !ok {
		return "", false
	}
	return pr.Name(), true
}

func parsePluginRecipient(arg string, pluginUI *PluginUI) (*Recipient, error) {
	if pluginUI == nil {
		return nil, fmt.Errorf("plugin recipient requires a PluginUI; pass NewInteractivePluginUI()")
	}

	pr, err := plugin.NewRecipient(arg, pluginUI.ClientUI())
	if err != nil {
		return nil, err
	}
	return &Recipient{
		Recipient:           pr,
		comparablePublicKey: newStringPubKey(pr.String()),
	}, nil
}

// ParseRecipients parses one or more newline-separated recipient keys.
// Key types age cannot encrypt to are skipped with a warning, unless no usable
// key remains.
func ParseRecipients(recps []string, pluginUI *PluginUI) (Recipients, error) {
	var recipients Recipients
	var skipped error

	for _, recp := range recps {
		recp, err := ParseRecipient(recp, pluginUI)
		if errors.Is(err, errUnknownRecipientType) {
			slog.Warn("skipping unsupported recipient key", slog.Any("err", err))
			skipped = err
			continue
		}
		if err != nil {
			return nil, err
		}

		recipients = append(recipients, recp)
	}

	if len(recipients) == 0 && skipped != nil {
		return nil, skipped
	}

	return recipients, nil
}

func ParseAndResolveRecipients(ctx context.Context, root *os.Root, pubKeySpecs []string, pluginUI *PluginUI) (Recipients, error) {
	recps := make(Recipients, 0, len(pubKeySpecs))
	for idx, pubKeySpec := range pubKeySpecs {
		rawPubKeys, source, err := ResolveRecipient(ctx, root, pubKeySpec)
		if err != nil {
			return nil, fmt.Errorf("failed to resolve recipient %s (#%d): %w", pubKeySpec, idx, err)
		}

		if len(rawPubKeys) == 0 {
			return nil, fmt.Errorf("recipient %q (#%d) holds no public key", pubKeySpec, idx)
		}

		// The spec is what the user typed, so it is normally safe to quote
		// back - except when source is KeySourceManual, where the spec IS the
		// material (a forge id, URL or file:// path is a reference to it, and
		// safe to echo even then). Quoting it back on a PrivateKeyError would
		// undo the redaction ParseRecipient just went to the trouble of doing.
		subRecps, err := ParseRecipients(rawPubKeys, pluginUI)
		if err != nil {
			var privKeyErr *PrivateKeyError
			if source == KeySourceManual && errors.As(err, &privKeyErr) {
				return nil, fmt.Errorf("failed to parse recipient #%d: %w", idx, err)
			}
			return nil, fmt.Errorf("failed to parse recipient %q (#%d): %w", pubKeySpec, idx, err)
		}

		for _, recp := range subRecps {
			// The same key via two specs would be recorded twice; first spec wins.
			if slices.ContainsFunc(recps, func(r *Recipient) bool { return recp.Equal(r) }) {
				continue
			}

			recp.Source = source
			recps = append(recps, recp)
		}
	}

	return recps, nil
}
