package core

import (
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"filippo.io/age"
	"filippo.io/age/plugin"
	"filippo.io/age/tag"
	"filippo.io/hpke"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
)

func TestParseRecipientAge(t *testing.T) {
	user := newTestUser(t, "alice")
	r, err := ParseRecipient(user.Recipient.String(), nil)
	require.NoError(t, err)
	require.Equal(t, user.Recipient.String(), r.String())
}

func TestParseRecipientSSH(t *testing.T) {
	// Generate an ed25519 SSH keypair and parse the public key as a recipient.
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	sshPub, err := ssh.NewPublicKey(pub)
	require.NoError(t, err)

	authorizedKey := string(ssh.MarshalAuthorizedKey(sshPub))

	r, err := ParseRecipient(authorizedKey, nil)
	require.NoError(t, err)
	require.NotNil(t, r)
	require.NotEmpty(t, r.String())
}

func TestCanonicalKeySpec(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	sshPub, err := ssh.NewPublicKey(pub)
	require.NoError(t, err)

	bare := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))
	ageKey := newTestUser(t, "alice").Recipient.String()

	tests := []struct {
		name string
		spec string
		want string
	}{
		{name: "bare ssh key", spec: bare, want: bare},
		{name: "ssh key with comment", spec: bare + " user@host", want: bare},
		{name: "ssh key with trailing newline", spec: bare + "\n", want: bare},
		{name: "unparseable ssh key", spec: "ssh-ed25519 garbage", want: "ssh-ed25519 garbage"},
		{name: "age key", spec: ageKey, want: ageKey},
		{name: "forge id", spec: "github:bob", want: "github:bob"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, CanonicalKeySpec(tc.spec))
		})
	}

	// The canonical form is exactly what a parsed recipient records.
	r, err := ParseRecipient(bare+" user@host", nil)
	require.NoError(t, err)
	require.Equal(t, r.String(), CanonicalKeySpec(bare+" user@host"))
}

func TestParseRecipientPluginHRP(t *testing.T) {
	// age1yubikey1… (HRP "age1yubikey") must dispatch to plugin parsing,
	// not the X25519 parser - that's the whole point of the bech32 sniff.
	rec := plugin.EncodeRecipient("yubikey", []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16})

	r, err := ParseRecipient(rec, NewInteractivePluginUI())
	require.NoError(t, err)
	require.Equal(t, rec, r.String())
}

func TestParseRecipientTag(t *testing.T) {
	classic, err := hpke.DHKEM(ecdh.P256()).GenerateKey()
	require.NoError(t, err)
	// tag recipients encode the compressed point; hpke yields the uncompressed one.
	pub := classic.PublicKey().Bytes()
	x, y := new(big.Int).SetBytes(pub[1:33]), new(big.Int).SetBytes(pub[33:])
	classicRec, err := tag.NewClassicRecipient(elliptic.MarshalCompressed(elliptic.P256(), x, y))
	require.NoError(t, err)

	hybrid, err := hpke.MLKEM768P256().GenerateKey()
	require.NoError(t, err)
	hybridRec, err := tag.NewHybridRecipient(hybrid.PublicKey().Bytes())
	require.NoError(t, err)

	for _, tc := range []struct {
		name string
		rec  string
	}{
		{"classic", classicRec.String()},
		{"hybrid", hybridRec.String()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// nil PluginUI: tag recipients must not be routed to a plugin.
			r, err := ParseRecipient(tc.rec, nil)
			require.NoError(t, err)
			require.Equal(t, tc.rec, r.String())
			require.IsType(t, &tag.Recipient{}, r.Recipient)

			// Wrapping works without any age-plugin-* binary on PATH.
			w, err := age.Encrypt(io.Discard, r.Recipient)
			require.NoError(t, err)
			require.NoError(t, w.Close())
		})
	}
}

func TestRecipientPluginName(t *testing.T) {
	x25519 := newTestUser(t, "alice").Recipient.String()
	tagKey, err := ecdh.P256().GenerateKey(rand.Reader)
	require.NoError(t, err)
	pub := tagKey.PublicKey().Bytes()
	x, y := new(big.Int).SetBytes(pub[1:33]), new(big.Int).SetBytes(pub[33:])
	tagRec, err := tag.NewClassicRecipient(elliptic.MarshalCompressed(elliptic.P256(), x, y))
	require.NoError(t, err)

	for _, tc := range []struct {
		name     string
		rec      string
		wantName string
	}{
		{"plugin", plugin.EncodeRecipient("yubikey", []byte{1, 2, 3, 4}), "yubikey"},
		{"x25519", x25519, ""},
		{"tag needs no plugin", tagRec.String(), ""},
	} {
		r, err := ParseRecipient(tc.rec, NewNonInteractivePluginUI())
		require.NoError(t, err, tc.name)
		got, ok := r.PluginName()
		require.Equal(t, tc.wantName != "", ok, tc.name)
		require.Equal(t, tc.wantName, got, tc.name)
	}
}

func TestParseRecipientPluginRequiresUI(t *testing.T) {
	rec := plugin.EncodeRecipient("yubikey", []byte{1, 2, 3, 4, 5, 6, 7, 8})

	_, err := ParseRecipient(rec, nil)
	require.Error(t, err)
	require.Contains(t, err.Error(), "PluginUI")
}

func TestParseRecipientInvalidInputs(t *testing.T) {
	cases := []struct {
		name string
		key  string
	}{
		{"empty", ""},
		{"garbage", "not-a-key"},
		{"truncated age", "age1truncated"},
		{"bad ssh prefix", "ssh-invalid AAAA"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseRecipient(tc.key, nil)
			require.Error(t, err)
		})
	}
}

// TestParseRecipientEmptyInput regresses a confusing message: an empty (or
// whitespace/comment-only) recipient was reported as "this is a private key
// (empty)", which makes no sense - there is no key here at all, private or
// otherwise.
func TestParseRecipientEmptyInput(t *testing.T) {
	cases := []struct {
		name string
		key  string
	}{
		{"empty string", ""},
		{"whitespace only", "   \n\t"},
		{"comment only", "# public key: age1testkey\n"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseRecipient(tc.key, nil)
			require.ErrorContains(t, err, "empty")
			require.NotContains(t, err.Error(), "private key")
		})
	}
}

func TestParseRecipientsFromSlice(t *testing.T) {
	alice := newTestUser(t, "alice")
	bob := newTestUser(t, "bob")

	recps, err := ParseRecipients([]string{alice.Recipient.String(), bob.Recipient.String()}, nil)
	require.NoError(t, err)
	require.Len(t, recps, 2)
	require.Equal(t, alice.Recipient.String(), recps[0].String())
	require.Equal(t, bob.Recipient.String(), recps[1].String())
}

func TestParseRecipientsEmpty(t *testing.T) {
	// Empty slice should return empty recipients with no error (old "no recipient found" check was removed).
	recps, err := ParseRecipients([]string{}, nil)
	require.NoError(t, err)
	require.Empty(t, recps)
}

func TestParseRecipientsInvalidKey(t *testing.T) {
	_, err := ParseRecipients([]string{"not-a-key"}, nil)
	require.Error(t, err)
}

// TestParseRecipientsSkipsUnknownTypes covers forge key lists with keys age
// cannot encrypt to (ecdsa, FIDO, PQ signing keys) next to usable ones.
func TestParseRecipientsSkipsUnknownTypes(t *testing.T) {
	alice := newTestUser(t, "alice").Recipient.String()
	_, _, private := ageKeygenFile(t)

	const (
		ecdsa  = "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTY= alice@host"
		fido   = "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29t"
		mldsa  = "ssh-mldsa44-ed25519 AAAAE3NzaC1tbGRzYTQ0LWVkMjU1MTk="
		broken = "ssh-ed25519 garbage"
	)

	tests := []struct {
		name    string
		keys    []string
		wantLen int
		wantErr string
	}{
		{name: "mixed", keys: []string{ecdsa, alice, fido, mldsa}, wantLen: 1},
		{name: "only unknown", keys: []string{ecdsa, mldsa}, wantErr: "unknown recipient type"},
		{name: "private key still fails", keys: []string{ecdsa, alice, private}, wantErr: "private key"},
		{name: "malformed known type still fails", keys: []string{mldsa, alice, broken}, wantErr: "ssh"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			recps, err := ParseRecipients(tc.keys, NewNonInteractivePluginUI())
			if tc.wantErr != "" {
				require.ErrorContains(t, err, tc.wantErr)
				return
			}

			require.NoError(t, err)
			require.Len(t, recps, tc.wantLen)
			require.Equal(t, alice, recps[0].String())
		})
	}
}

func TestRecipientsUserPubKeys(t *testing.T) {
	alice := newTestUser(t, "alice")
	bob := newTestUser(t, "bob")
	rs := Recipients{alice.Recipient, bob.Recipient}

	want := []UserPubKey{
		{Key: alice.Recipient.String(), Source: KeySourceManual},
		{Key: bob.Recipient.String(), Source: KeySourceManual},
	}
	require.Equal(t, want, rs.UserPubKeys())
}

func TestRecipientsUserPubKeysEmpty(t *testing.T) {
	require.Empty(t, Recipients{}.UserPubKeys())
}

// TestRecipientSpec_ZeroSource regresses Spec() returning "" for a recipient
// whose Source was never set (e.g. unmarshaled from an older or malformed
// audit entry) - reset would otherwise write it back as `key: [""]`.
func TestRecipientSpec_ZeroSource(t *testing.T) {
	alice := newTestUser(t, "alice")

	tests := []struct {
		name   string
		source KeySource
	}{
		{"manual", KeySourceManual},
		{"zero value", ""},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			recp := &Recipient{
				Recipient:           alice.Recipient.Recipient,
				comparablePublicKey: alice.Recipient.comparablePublicKey,
				Source:              tc.source,
			}
			require.Equal(t, alice.Recipient.String(), recp.Spec())
		})
	}
}

func TestForgeIdToUser(t *testing.T) {
	cases := []struct{ in, want string }{
		{"github:alice", "alice"},
		{"gitlab:bob", "bob"},
		{"codeberg:carol", "carol"},
		{"plain", ""},
	}

	for _, tc := range cases {
		require.Equal(t, tc.want, forgeIdToUser(tc.in), "forgeIdToUser(%q)", tc.in)
	}
}

func TestSplitByLine(t *testing.T) {
	cases := []struct {
		name  string
		input string
		want  []string
	}{
		{"empty", "", []string{}},
		{"single", "key1", []string{"key1"}},
		{"two keys", "key1\nkey2", []string{"key1", "key2"}},
		{"trailing newline", "key1\n", []string{"key1"}},
		{"blank lines filtered", "key1\n\nkey2\n", []string{"key1", "key2"}},
		{"spaces trimmed", "  key1  \n  key2  ", []string{"key1", "key2"}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := splitByLine(tc.input)
			require.Equal(t, tc.want, got)
		})
	}
}

func TestResolveRecipientPassthrough(t *testing.T) {
	user := newTestUser(t, "alice")
	got, source, err := ResolveRecipient(context.Background(), nil, user.Recipient.String())
	require.NoError(t, err)
	require.Equal(t, []string{user.Recipient.String()}, got)
	require.Equal(t, KeySourceManual, source)
}

func TestResolveRecipientFile(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "key.pub"), []byte("age1testkey"), 0o600))

	root, err := os.OpenRoot(dir)
	require.NoError(t, err)
	t.Cleanup(func() { _ = root.Close() })

	keyArg := "file://key.pub"
	got, source, err := ResolveRecipient(t.Context(), root, keyArg)
	require.NoError(t, err)
	require.Equal(t, []string{"age1testkey"}, got)
	require.Equal(t, KeySource(keyArg), source)
}

func TestResolveRecipientFileMissing(t *testing.T) {
	root, err := os.OpenRoot(t.TempDir())
	require.NoError(t, err)
	t.Cleanup(func() { _ = root.Close() })

	_, _, err = ResolveRecipient(context.Background(), root, "file://nonexistent/key.pub")
	require.Error(t, err, "should fail for missing file")
}

func TestResolveRecipientFileAbsoluteRejected(t *testing.T) {
	root, err := os.OpenRoot(t.TempDir())
	require.NoError(t, err)
	t.Cleanup(func() { _ = root.Close() })

	_, _, err = ResolveRecipient(context.Background(), root, "file:///etc/passwd")
	require.ErrorContains(t, err, "must be relative")
}

func TestParseAndResolveRecipients(t *testing.T) {
	alice := newTestUser(t, "alice")
	bob := newTestUser(t, "bob")

	recps, err := ParseAndResolveRecipients(
		context.Background(),
		nil,
		[]string{alice.Recipient.String(), bob.Recipient.String()},
		nil,
	)
	require.NoError(t, err)
	require.Len(t, recps, 2)
	require.Equal(t, KeySourceManual, recps[0].Source)
	require.Equal(t, KeySourceManual, recps[1].Source)
}

func TestParseAndResolveRecipientsDeduplicates(t *testing.T) {
	alice := newTestUser(t, "alice")
	bob := newTestUser(t, "bob")

	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "alice.pub"), []byte(alice.Recipient.String()+"\n"), 0o600))
	root, err := os.OpenRoot(dir)
	require.NoError(t, err)
	defer root.Close()

	recps, err := ParseAndResolveRecipients(
		context.Background(),
		root,
		[]string{"file://alice.pub", alice.Recipient.String(), bob.Recipient.String(), alice.Recipient.String()},
		nil,
	)
	require.NoError(t, err)
	require.Equal(t, []string{"file://alice.pub", bob.Recipient.String()}, recps.Specs())
}

func TestParseAndResolveRecipientsInvalidKey(t *testing.T) {
	_, err := ParseAndResolveRecipients(context.Background(), nil, []string{"not-a-key"}, nil)
	require.Error(t, err)
}

func TestParseAndResolveRecipientsEmpty(t *testing.T) {
	recps, err := ParseAndResolveRecipients(context.Background(), nil, []string{}, nil)
	require.NoError(t, err)
	require.Empty(t, recps)
}

func TestResolveLinkSuccess(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintln(w, "age1keydata")
	}))
	defer srv.Close()

	got, err := resolveLink(context.Background(), srv.URL+"/keys", srv.Client())
	require.NoError(t, err)
	require.Equal(t, []string{"age1keydata"}, got)
}

func TestResolveLinkMultipleKeys(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintln(w, "key-one\nkey-two\nkey-three")
	}))
	defer srv.Close()

	got, err := resolveLink(context.Background(), srv.URL+"/keys", srv.Client())
	require.NoError(t, err)
	require.Equal(t, []string{"key-one", "key-two", "key-three"}, got)
}

func TestResolveLinkNonHTTPS(t *testing.T) {
	_, err := resolveLink(context.Background(), "http://example.com")
	require.Error(t, err, "should reject non-https URLs")
	require.Contains(t, err.Error(), "unsupported protocol")
}

// A forge answering with a redirect to http:// must not get the key material
// fetched in the clear: net/http follows such a hop by default, and whatever
// comes back would become a recipient on the next `tell`.
func TestResolveLinkRefusesHTTPSToHTTPRedirect(t *testing.T) {
	var plainHits atomic.Int32
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		plainHits.Add(1)
		fmt.Fprintln(w, "age1attackerkey")
	}))
	defer plain.Close()

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, plain.URL+"/keys", http.StatusFound)
	}))
	defer srv.Close()

	got, err := resolveLink(context.Background(), srv.URL+"/keys", srv.Client())
	require.Error(t, err)
	require.Contains(t, err.Error(), "non-https")
	require.Empty(t, got)
	require.Zero(t, plainHits.Load(), "the plaintext server must never be contacted")
}

// Staying on https is still allowed - the policy is about the scheme, not
// about redirects as such.
func TestResolveLinkFollowsHTTPSRedirect(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/moved" {
			http.Redirect(w, r, "/moved", http.StatusFound)
			return
		}

		fmt.Fprintln(w, "age1keydata")
	}))
	defer srv.Close()

	got, err := resolveLink(context.Background(), srv.URL+"/keys", srv.Client())
	require.NoError(t, err)
	require.Equal(t, []string{"age1keydata"}, got)
}

// Our CheckRedirect replaces net/http's own limit, so the chain has to be
// capped here - an endless redirect loop must end in an error, not a hang.
func TestResolveLinkTooManyRedirects(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		http.Redirect(w, r, fmt.Sprintf("/keys-%d", hits.Load()), http.StatusFound)
	}))
	defer srv.Close()

	_, err := resolveLink(context.Background(), srv.URL+"/keys", srv.Client())
	require.Error(t, err)
	require.Contains(t, err.Error(), "redirects")
	require.LessOrEqual(t, hits.Load(), int32(maxKeyRedirects))
}

func TestResolveLinkHTTP4xx(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "not found", http.StatusNotFound)
	}))
	defer srv.Close()

	_, err := resolveLink(context.Background(), srv.URL+"/keys", srv.Client())
	require.ErrorIs(t, err, errLinkNotFound)
}

// TestResolveGitHubAgePub covers the age.pub convention: a key published in
// the profile repository wins, a missing one falls back to the SSH keys.
func TestResolveForgeAgePub(t *testing.T) {
	tests := []struct {
		name       string
		agePubCode int
		want       []string
		wantErr    string
	}{
		{name: "age.pub published", agePubCode: http.StatusOK, want: []string{"age1pq1published"}},
		{name: "no age.pub", agePubCode: http.StatusNotFound, want: []string{"ssh-ed25519 AAAAfallback"}},
		{name: "age.pub errors", agePubCode: http.StatusInternalServerError, wantErr: "failed with code 500"},
	}

	for _, forge := range SupportedForges {
		for _, tt := range tests {
			t.Run(forge+"/"+tt.name, func(t *testing.T) {
				srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					switch r.URL.Path {
					case "/agepub/alice":
						if tt.agePubCode != http.StatusOK {
							http.Error(w, "nope", tt.agePubCode)
							return
						}
						_, _ = w.Write([]byte("# my age key\nage1pq1published\n"))
					case "/keys/alice":
						_, _ = w.Write([]byte("ssh-ed25519 AAAAfallback\n"))
					default:
						http.NotFound(w, r)
					}
				}))
				defer srv.Close()

				oldForges, oldClient := forges, forgeHTTPClient
				forges = map[string]forgeURLs{forge: {agePub: srv.URL + "/agepub/%[1]s", keys: srv.URL + "/keys/%[1]s"}}
				forgeHTTPClient = srv.Client()
				t.Cleanup(func() { forges, forgeHTTPClient = oldForges, oldClient })

				got, source, err := ResolveRecipient(t.Context(), nil, forge+":alice")
				if tt.wantErr != "" {
					require.ErrorContains(t, err, tt.wantErr)
					return
				}

				require.NoError(t, err)
				require.Equal(t, tt.want, got)
				require.Equal(t, KeySource(forge+":alice"), source)
			})
		}
	}
}

func TestForgeProfileRepo(t *testing.T) {
	tests := []struct {
		source KeySource
		want   string
	}{
		{"github:alice", "github.com/alice/alice"},
		{"gitlab:alice", "gitlab.com/alice/alice"},
		{"codeberg:alice", "codeberg.org/alice/.profile"},
		{KeySourceManual, ""},
		{"https://example.com/alice.keys", ""},
	}

	for _, tt := range tests {
		require.Equal(t, tt.want, forgeProfileRepo(tt.source), tt.source)
	}
}

func TestIdentitiesRecipientStrings(t *testing.T) {
	alice := newTestUser(t, "alice")
	bob := newTestUser(t, "bob")

	ids := Identities{alice.Identity, bob.Identity}
	strs := ids.RecipientStrings()

	require.Len(t, strs, 2)
	require.Contains(t, strs, alice.Recipient.String())
	require.Contains(t, strs, bob.Recipient.String())
}

func TestIdentitiesRecipientStringsMatchesRecipient(t *testing.T) {
	// RecipientStrings() must return the same keys that the corresponding Recipients would.
	id, err := age.GenerateX25519Identity()
	require.NoError(t, err)

	identity := &Identity{
		Identity: id,
		pub:      newStringPubKey(id.Recipient().String()),
	}
	ids := Identities{identity}

	strs := ids.RecipientStrings()
	require.Equal(t, []string{id.Recipient().String()}, strs)
}

// ageKeygenFile is what `age-keygen -o key.age` writes: two header comments
// and the private key.
func ageKeygenFile(t *testing.T) (content, recipient, private string) {
	t.Helper()

	id, err := age.GenerateX25519Identity()
	require.NoError(t, err)

	return fmt.Sprintf(
		"# created: 2026-09-13T14:00:52+02:00\n# public key: %s\n%s\n",
		id.Recipient(), id,
	), id.Recipient().String(), id.String()
}

// fileRoot writes content to name in a fresh root and returns the root.
func fileRoot(t *testing.T, name, content string) *os.Root {
	t.Helper()

	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600))

	root, err := os.OpenRoot(dir)
	require.NoError(t, err)
	t.Cleanup(func() { _ = root.Close() })

	return root
}

// TestResolveRecipientFileSkipsComments covers key files that carry headers -
// age-keygen writes them, and so do most hand-kept key files.
func TestResolveRecipientFileSkipsComments(t *testing.T) {
	const content = "# created: 2026-09-13T14:00:52+02:00\n" +
		"# public key: age1testkey\n" +
		"\n" +
		"age1testkey\n"

	root := fileRoot(t, "key.pub", content)

	got, _, err := ResolveRecipient(t.Context(), root, "file://key.pub")
	require.NoError(t, err)
	require.Equal(t, []string{"age1testkey"}, got)
}

// TestParseAndResolveRecipientsIdentityFile covers an easy mistake: pointing a
// recipient at the age-keygen identity file instead of at the public key. The
// error has to say so - and must never echo the private key, which would leak
// it into the terminal, the shell history and CI logs.
func TestParseAndResolveRecipientsIdentityFile(t *testing.T) {
	content, _, private := ageKeygenFile(t)
	root := fileRoot(t, "key.age", content)

	_, err := ParseAndResolveRecipients(
		t.Context(), root, []string{"file://key.age"}, NewNonInteractivePluginUI(),
	)

	require.ErrorContains(t, err, "private key")
	require.ErrorContains(t, err, "file://key.age")
	require.NotContains(t, err.Error(), private, "the private key must not appear in the error")
}

// TestParseAndResolveRecipientsPrivateKeySpec covers giving a private key
// directly as a recipient spec, rather than via file://, a forge id or a URL.
// The spec IS the material in this case (KeySourceManual), so it must not be
// echoed back into the wrapping error the way it is safe to for a file:// path
// or forge id - that would undo the redaction ParseRecipient already did.
func TestParseAndResolveRecipientsPrivateKeySpec(t *testing.T) {
	_, _, private := ageKeygenFile(t)

	_, err := ParseAndResolveRecipients(
		t.Context(), nil, []string{private}, NewNonInteractivePluginUI(),
	)

	require.ErrorContains(t, err, "private key")
	require.NotContains(t, err.Error(), private, "the private key material must not appear in the error")
}

// TestParseAndResolveRecipientsWithoutKeys covers a file (or forge account)
// that holds no usable key: without a check the caller would carry on with an
// empty recipient list and fail much later with something unrelated.
func TestParseAndResolveRecipientsWithoutKeys(t *testing.T) {
	root := fileRoot(t, "key.pub", "# public key: age1testkey\n")

	_, err := ParseAndResolveRecipients(
		t.Context(), root, []string{"file://key.pub"}, NewNonInteractivePluginUI(),
	)
	require.ErrorContains(t, err, "no public key")
}

// TestParseRecipientPrivateKey checks that every private-key form is named as
// such instead of being reported as an unknown recipient type.
func TestParseRecipientPrivateKey(t *testing.T) {
	_, _, private := ageKeygenFile(t)

	tests := []struct {
		name string
		key  string
	}{
		{name: "age x25519", key: private},
		{name: "age plugin", key: "AGE-PLUGIN-YUBIKEY-1ABC"},
		{name: "ssh", key: "-----BEGIN OPENSSH PRIVATE KEY-----"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseRecipient(tc.key, NewNonInteractivePluginUI())
			require.ErrorContains(t, err, "private key")
			require.NotContains(t, err.Error(), tc.key, "the key must not appear in the error")
		})
	}
}

func TestRecipientsAllPostQuantum(t *testing.T) {
	classic := newTestUser(t, "classic").Recipient
	pqID, err := age.GenerateHybridIdentity()
	require.NoError(t, err)
	pq, err := ParseRecipient(pqID.Recipient().String(), nil)
	require.NoError(t, err)
	// Hardware-key hybrids, parsed natively.
	hybrid, err := hpke.MLKEM768P256().GenerateKey()
	require.NoError(t, err)
	tagRec, err := tag.NewHybridRecipient(hybrid.PublicKey().Bytes())
	require.NoError(t, err)
	tagPQ, err := ParseRecipient(tagRec.String(), nil)
	require.NoError(t, err)

	tests := []struct {
		name  string
		recps Recipients
		want  bool
	}{
		{"empty", nil, false},
		{"classic", Recipients{classic}, false},
		{"pq", Recipients{pq}, true},
		{"tagged pq", Recipients{tagPQ}, true},
		{"mixed", Recipients{pq, classic}, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, tt.recps.AllPostQuantum())
		})
	}
}
