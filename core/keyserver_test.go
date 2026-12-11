package core

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	vrf "filippo.io/mostly-harmless/vrf-r255"
	"filippo.io/torchwood"
	"github.com/stretchr/testify/require"
	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/sumdb/tlog"
)

// testKeyserverLog signs a one-entry log holding (email, pubkey) and returns
// the lookup proof for it plus a policy trusting the log key.
func testKeyserverLog(t *testing.T, vrfKey *vrf.PrivateKey, email, pubkey string) (string, torchwood.Policy) {
	t.Helper()

	const origin = "keyserver.example.com"
	skey, vkey, err := note.GenerateKey(rand.Reader, origin)
	require.NoError(t, err)
	signer, err := note.NewSigner(skey)
	require.NoError(t, err)
	verifier, err := note.NewVerifier(vkey)
	require.NoError(t, err)

	vrfProof := vrfKey.Prove([]byte(email))
	pubHash := sha256.Sum256([]byte(pubkey))
	entry := slices.Concat(vrfProof.Hash(), pubHash[:])

	var hashes []tlog.Hash
	reader := tlog.HashReaderFunc(func(idx []int64) ([]tlog.Hash, error) {
		out := make([]tlog.Hash, 0, len(idx))
		for _, i := range idx {
			out = append(out, hashes[i])
		}
		return out, nil
	})

	stored, err := tlog.StoredHashes(0, entry, reader)
	require.NoError(t, err)
	hashes = append(hashes, stored...)

	treeHash, err := tlog.TreeHash(1, reader)
	require.NoError(t, err)
	checkpoint := torchwood.Checkpoint{Origin: origin, Tree: tlog.Tree{N: 1, Hash: treeHash}}
	signed, err := note.Sign(&note.Note{Text: checkpoint.String()}, signer)
	require.NoError(t, err)

	recordProof, err := tlog.ProveRecord(1, 0, reader)
	require.NoError(t, err)

	proof := torchwood.FormatProofWithExtraData(0, vrfProof.Bytes(), recordProof, signed)
	policy := torchwood.ThresholdPolicy(2, torchwood.OriginPolicy(origin), torchwood.SingleVerifierPolicy(verifier))
	return string(proof), policy
}

func TestKeyserverLookup(t *testing.T) {
	const email = "alice@example.com"
	const logged = "age1pq1logged"

	tests := []struct {
		name    string
		query   string // email passed to Lookup
		served  string // pubkey the server answers with
		email   string // email the server answers with
		status  int
		otherKS bool // the client trusts a different VRF key
		wantErr string
	}{
		{name: "proven key", query: email, served: logged, email: email},
		{name: "query is normalized", query: "  Alice@Example.com ", served: logged, email: email},
		{name: "swapped key", query: email, served: "age1pq1swapped", email: email, wantErr: "not proven to be in the transparency log"},
		{name: "other email", query: email, served: logged, email: "bob@example.com", wantErr: "does not match the request"},
		{name: "foreign vrf key", query: email, served: logged, email: email, otherKS: true, wantErr: "vrf proof does not match"},
		{name: "not registered", query: email, status: http.StatusNotFound, wantErr: "no key registered for alice@example.com"},
		{name: "not an email", query: "alice", wantErr: "not an email address"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			vrfKey := vrf.GenerateKey()
			proof, policy := testKeyserverLog(t, vrfKey, email, logged)

			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if tt.status != 0 {
					http.Error(w, "nope", tt.status)
					return
				}
				require.Equal(t, "/api/lookup", r.URL.Path)
				require.Equal(t, email, r.URL.Query().Get("email"))
				_ = json.NewEncoder(w).Encode(map[string]string{"email": tt.email, "pubkey": tt.served, "proof": proof})
			}))
			defer srv.Close()

			trusted := vrfKey.PublicKey()
			if tt.otherKS {
				trusted = vrf.GenerateKey().PublicKey()
			}

			ks := &keyserver{url: srv.URL, vrfKey: trusted, policy: policy}
			got, err := ks.Lookup(t.Context(), tt.query, srv.Client())
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				return
			}

			require.NoError(t, err)
			require.Equal(t, logged, got)
		})
	}
}

func TestGeomysKeyserverTrustParses(t *testing.T) {
	ks, err := geomysKeyserver()
	require.NoError(t, err)
	require.Equal(t, geomysKeyserverURL, ks.url)
}

func TestResolveRecipientKeyserver(t *testing.T) {
	vrfKey := vrf.GenerateKey()
	proof, policy := testKeyserverLog(t, vrfKey, "alice@example.com", "age1pq1logged")
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"email": "alice@example.com", "pubkey": "age1pq1logged", "proof": proof})
	}))
	defer srv.Close()

	oldKS, oldClient := defaultKeyserver, forgeHTTPClient
	defaultKeyserver = func() (*keyserver, error) {
		return &keyserver{url: srv.URL, vrfKey: vrfKey.PublicKey(), policy: policy}, nil
	}
	forgeHTTPClient = srv.Client()
	t.Cleanup(func() { defaultKeyserver, forgeHTTPClient = oldKS, oldClient })

	keys, source, err := ResolveRecipient(t.Context(), nil, "keyserver:alice@example.com")
	require.NoError(t, err)
	require.Equal(t, []string{"age1pq1logged"}, keys)
	require.Equal(t, KeySource("keyserver:alice@example.com"), source)
}
