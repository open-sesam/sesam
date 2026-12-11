package core

import (
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"

	vrf "filippo.io/mostly-harmless/vrf-r255"
	"filippo.io/torchwood"
	"golang.org/x/mod/sumdb/tlog"
)

// keyserver is an age keyserver backed by a transparency log
// (https://words.filippo.io/keyserver-tlog/): every key it hands out comes
// with a proof that it is in a public, witnessed, append-only log.
type keyserver struct {
	url    string
	vrfKey *vrf.PublicKey
	policy torchwood.Policy
}

const (
	geomysKeyserverURL    = "https://keyserver.geomys.org"
	geomysKeyserverVRFKey = "mKPsDHDcVB95iPXW4Yc7+HPfi3xOw/bHFvfWw6CAMBs="
)

//go:embed keyserver_policy.txt
var geomysKeyserverPolicy []byte

// defaultKeyserver is used by `keyserver:<email>`. Variable for tests.
var defaultKeyserver = geomysKeyserver

func geomysKeyserver() (*keyserver, error) {
	policy, err := torchwood.ParsePolicy(geomysKeyserverPolicy)
	if err != nil {
		return nil, fmt.Errorf("keyserver policy: %w", err)
	}

	rawVRFKey, err := base64.StdEncoding.DecodeString(geomysKeyserverVRFKey)
	if err != nil {
		return nil, fmt.Errorf("keyserver vrf key: %w", err)
	}

	vrfKey, err := vrf.NewPublicKey(rawVRFKey)
	if err != nil {
		return nil, fmt.Errorf("keyserver vrf key: %w", err)
	}

	return &keyserver{url: geomysKeyserverURL, vrfKey: vrfKey, policy: policy}, nil
}

// Lookup fetches the age public key registered for email and checks that the
// log holds exactly this (email, key) pair. It does not prove the key is the
// latest one registered for email; the owner has to monitor the log for that.
func (ks *keyserver) Lookup(ctx context.Context, email string, client *http.Client) (string, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	if !strings.Contains(email, "@") {
		return "", fmt.Errorf("keyserver: %q is not an email address", email)
	}

	data, err := fetchLink(ctx, ks.url+"/api/lookup?email="+url.QueryEscape(email), client)
	if errors.Is(err, errLinkNotFound) {
		return "", fmt.Errorf("keyserver: no key registered for %s", email)
	}
	if err != nil {
		return "", err
	}

	var result struct {
		Email  string `json:"email"`
		Pubkey string `json:"pubkey"`
		Proof  string `json:"proof"`
	}
	if err := json.Unmarshal(data, &result); err != nil {
		return "", fmt.Errorf("keyserver: bad response: %w", err)
	}

	if result.Email != email || result.Pubkey == "" {
		return "", fmt.Errorf("keyserver: response for %q does not match the request for %q", result.Email, email)
	}

	// The log entry is vrf(email) || sha256(pubkey); the VRF hides the email
	// from log readers but binds the entry to it.
	rawVRFProof, err := torchwood.ProofExtraData([]byte(result.Proof))
	if err != nil {
		return "", fmt.Errorf("keyserver: vrf proof: %w", err)
	}

	vrfProof, err := vrf.NewProof(rawVRFProof)
	if err != nil {
		return "", fmt.Errorf("keyserver: vrf proof: %w", err)
	}

	vrfHash, err := ks.vrfKey.Verify(vrfProof, []byte(email))
	if err != nil {
		return "", fmt.Errorf("keyserver: vrf proof does not match %s: %w", email, err)
	}

	pubHash := sha256.Sum256([]byte(result.Pubkey))
	entry := slices.Concat(vrfHash, pubHash[:])
	if err := torchwood.VerifyProof(ks.policy, tlog.RecordHash(entry), []byte(result.Proof)); err != nil {
		return "", fmt.Errorf("keyserver: key for %s is not proven to be in the transparency log: %w", email, err)
	}

	return result.Pubkey, nil
}
