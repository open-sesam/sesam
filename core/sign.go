package core

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha512"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"filippo.io/age"
	"github.com/hdevalence/ed25519consensus"
	"github.com/sahib/renameio/v2"
)

type SignDomain []byte

// Signer is similar to Identity (private part) but is used for signing only.
type Signer interface {
	Sign(domain SignDomain, data []byte) (string, error)
	PublicKey() SignPublicKey
	UserName() string
}

// SignPublicKey is a signing public key tagged with its multicodec code,
// which specifies the algorithm.
type SignPublicKey struct {
	Code uint64
	Raw  []byte
}

// signAlgorithm describes a signing algorithm, keyed by its public key code
// in signAlgorithms.
type signAlgorithm struct {
	sigCode uint64
	pubSize int
	sigSize int
	verify  func(pub, msg, sig []byte) bool
}

var (
	// See: https://en.wikipedia.org/wiki/Domain_separation
	SesamDomainSignSecretTag = SignDomain("sesam.secret.v1:")
	SesamDomainSignAuditTag  = SignDomain("sesam.audit.v1:")
)

var signAlgorithms = map[uint64]signAlgorithm{
	MhEd25519Pub: {
		sigCode: MhEdDSA,
		pubSize: ed25519.PublicKeySize,
		sigSize: ed25519.SignatureSize,
		// ZIP-215 rules, same as verifyBatch, so batch and serial always agree.
		verify: func(pub, msg, sig []byte) bool { return ed25519consensus.Verify(pub, msg, sig) },
	},
	MhMLDSA65Ed25519Pub: {
		sigCode: MhMLDSA65Ed25519Sig,
		pubSize: mldsa.MLDSA65PublicKeySize + ed25519.PublicKeySize,
		sigSize: mldsa.MLDSA65SignatureSize + ed25519.SignatureSize,
		verify:  verifyHybrid,
	},
}

// Hybrid ML-DSA-65 + Ed25519 signatures follow the construction of
// draft-ietf-lamps-pq-composite-sigs: both halves sign the same message
// representative, and both must verify. Keys, seeds and signatures are the
// ML-DSA part followed by the Ed25519 part.
const (
	compositePrefix = "CompositeAlgorithmSignatures2025"
	compositeLabel  = "COMPSIG-MLDSA65-Ed25519-SHA512"
)

func compositeMessage(msg []byte) []byte {
	digest := sha512.Sum512(msg)
	return slices.Concat([]byte(compositePrefix), []byte(compositeLabel), []byte{0}, digest[:])
}

// verifyHybrid expects lengths already checked by checkSignatureShape.
func verifyHybrid(pub, msg, sig []byte) bool {
	m := compositeMessage(msg)
	return verifyHybridMLDSA(pub, m, sig) &&
		ed25519consensus.Verify(pub[mldsa.MLDSA65PublicKeySize:], m, sig[mldsa.MLDSA65SignatureSize:])
}

// verifyHybridMLDSA checks only the ML-DSA half against the composite message m.
func verifyHybridMLDSA(pub, m, sig []byte) bool {
	pk, err := mldsa.NewPublicKey(mldsa.MLDSA65(), pub[:mldsa.MLDSA65PublicKeySize])
	if err != nil {
		return false
	}

	opts := &mldsa.Options{Context: compositeLabel}
	return mldsa.Verify(pk, m, sig[:mldsa.MLDSA65SignatureSize], opts) == nil
}

// checkSignature looks up key's algorithm and checks that sigCode and
// all lengths fit it, so the verify functions never see malformed input.
func checkSignature(key SignPublicKey, sigCode uint64, sig []byte) (signAlgorithm, error) {
	alg, ok := signAlgorithms[key.Code]
	if !ok {
		return alg, fmt.Errorf("unsupported signing key code 0x%x", key.Code)
	}
	if sigCode != alg.sigCode {
		return alg, fmt.Errorf("signature code 0x%x does not fit signing key code 0x%x", sigCode, key.Code)
	}
	if len(key.Raw) != alg.pubSize || len(sig) != alg.sigSize {
		return alg, fmt.Errorf("signing key (%d) or signature (%d) has unexpected length", len(key.Raw), len(sig))
	}

	return alg, nil
}

// verifySignature checks sig over msg (domain already prepended) with key.
func verifySignature(key SignPublicKey, sigCode uint64, msg, sig []byte) error {
	alg, err := checkSignature(key, sigCode, sig)
	if err != nil {
		return err
	}
	if !alg.verify(key.Raw, msg, sig) {
		return errors.New("signature mismatch")
	}

	return nil
}

type ed25519Signer struct {
	pub  ed25519.PublicKey
	priv ed25519.PrivateKey
	user string
}

// hybridSigner signs with ML-DSA-65 and Ed25519 at once (see compositeMessage).
type hybridSigner struct {
	ml   *mldsa.PrivateKey
	ed   ed25519.PrivateKey
	pub  SignPublicKey
	user string
}

func (es *ed25519Signer) Sign(domain SignDomain, data []byte) (string, error) {
	// Concat, not append: the domain tags are package-level slices, and one
	// byte of spare capacity in one of them would have parallel Seal workers
	// write their data into the same backing array.
	sig, err := es.priv.Sign(rand.Reader, slices.Concat([]byte(domain), data), &ed25519.Options{})
	if err != nil {
		return "", err
	}

	return MulticodeEncode(sig, MhEdDSA), nil
}

func (es *ed25519Signer) PublicKey() SignPublicKey {
	return SignPublicKey{Code: MhEd25519Pub, Raw: es.pub}
}

func (es *ed25519Signer) UserName() string {
	return es.user
}

// newHybridSigner builds a signer from the 64 byte seed (ML-DSA seed followed
// by the Ed25519 seed); a nil seed generates a fresh key.
func newHybridSigner(seed []byte, user string) (*hybridSigner, error) {
	if seed == nil {
		seed = make([]byte, mldsa.PrivateKeySize+ed25519.SeedSize)
		_, _ = rand.Read(seed)
	}
	if len(seed) != mldsa.PrivateKeySize+ed25519.SeedSize {
		return nil, fmt.Errorf("hybrid signing key has unexpected length %d", len(seed))
	}

	ml, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed[:mldsa.PrivateKeySize])
	if err != nil {
		return nil, err
	}

	ed := ed25519.NewKeyFromSeed(seed[mldsa.PrivateKeySize:])
	return &hybridSigner{
		ml: ml,
		ed: ed,
		pub: SignPublicKey{
			Code: MhMLDSA65Ed25519Pub,
			Raw:  slices.Concat(ml.PublicKey().Bytes(), ed.Public().(ed25519.PublicKey)),
		},
		user: user,
	}, nil
}

func (hs *hybridSigner) Sign(domain SignDomain, data []byte) (string, error) {
	// Concat, not append - see ed25519Signer.Sign.
	m := compositeMessage(slices.Concat([]byte(domain), data))
	mlSig, err := hs.ml.Sign(rand.Reader, m, &mldsa.Options{Context: compositeLabel})
	if err != nil {
		return "", err
	}

	return MulticodeEncode(slices.Concat(mlSig, ed25519.Sign(hs.ed, m)), MhMLDSA65Ed25519Sig), nil
}

func (hs *hybridSigner) PublicKey() SignPublicKey {
	return hs.pub
}

func (hs *hybridSigner) UserName() string {
	return hs.user
}

// seed is the private key form written to the signkey file.
func (hs *hybridSigner) seed() []byte {
	return slices.Concat(hs.ml.Bytes(), hs.ed.Seed())
}

// String returns the multicode form stored in the audit log.
func (k SignPublicKey) String() string {
	return MulticodeEncode(k.Raw, k.Code)
}

// Equal reports whether both keys are the same key of the same algorithm.
func (k SignPublicKey) Equal(other SignPublicKey) bool {
	return k.Code == other.Code && bytes.Equal(k.Raw, other.Raw)
}

// IsPostQuantum reports whether the key's algorithm is post-quantum secure.
func (k SignPublicKey) IsPostQuantum() bool {
	return k.Code == MhMLDSA65Ed25519Pub
}

// renamedSigner signs with the same key under a user's new name.
type renamedSigner struct {
	Signer
	name string
}

// lazySigner decrypts the sign key on the first signature, so read-only
// commands never unlock it (Matters most for plugin identities, where every call costs a touch or a request)
type lazySigner struct {
	user string
	pub  SignPublicKey
	load func() (Signer, error)
}

func (rs renamedSigner) UserName() string {
	return rs.name
}

func (ls *lazySigner) Sign(domain SignDomain, data []byte) (string, error) {
	signer, err := ls.load()
	if err != nil {
		return "", err
	}
	return signer.Sign(domain, data)
}

// PublicKey is the key registered in the audit log; Sign fails if the key
// file holds a different one.
func (ls *lazySigner) PublicKey() SignPublicKey {
	return ls.pub
}

func (ls *lazySigner) UserName() string {
	return ls.user
}

// LazyUserSignKey is LoadUserSignKey, deferred until the first Sign call.
// root must stay open until then.
func LazyUserSignKey(root *os.Root, user string, userIdentity age.Identity, kr Keyring) (Signer, error) {
	pub, ok := kr.SignPubKey(user)
	if !ok {
		return nil, fmt.Errorf("the audit log has no sign key registered for %s", user)
	}

	return &lazySigner{
		user: user,
		pub:  pub,
		load: sync.OnceValues(func() (Signer, error) {
			signer, err := LoadUserSignKey(root, user, userIdentity, kr)
			if err != nil {
				return nil, fmt.Errorf("failed to load sign key for %s: %w", user, err)
			}
			return signer, nil
		}),
	}, nil
}

// CheckSignKey unlocks a lazily loaded sign key now, reporting whether its
// key file still holds the key the audit log registered. Eager signers were
// checked when they were loaded.
func CheckSignKey(s Signer) error {
	ls, ok := s.(*lazySigner)
	if !ok {
		return nil
	}
	_, err := ls.load()
	return err
}

// LoadUserSignKey is LoadSignKey plus a check against the key kr registered for
// user. The key file itself is not signed, so anyone who can push could replace
// it with their own key encrypted to user.
func LoadUserSignKey(root *os.Root, user string, userIdentity age.Identity, kr Keyring) (Signer, error) {
	signer, err := LoadSignKey(root, user, userIdentity)
	if err != nil {
		return nil, err
	}

	if want, ok := kr.SignPubKey(user); !ok || !want.Equal(signer.PublicKey()) {
		return nil, fmt.Errorf(
			"%s does not hold the sign key the audit log registered for %s (restore it from git history)",
			signKeyPath("", user), user,
		)
	}

	return signer, nil
}

// LoadSignKey will load a signer specific to a user and decrypt it via `userIdentity`
func LoadSignKey(root *os.Root, user string, userIdentity age.Identity) (Signer, error) {
	if err := ValidUserName(user); err != nil {
		return nil, fmt.Errorf("invalid user name: %w", err)
	}

	signKeyPath := signKeyPath("", user)

	cryptedSignPrivKeyFd, err := root.Open(signKeyPath)
	if err != nil {
		return nil, fmt.Errorf("failed to load sign key %s: %w", signKeyPath, err)
	}

	defer closeLogged(cryptedSignPrivKeyFd)

	dr, err := age.Decrypt(io.LimitReader(cryptedSignPrivKeyFd, 16*1024), userIdentity)
	if err != nil {
		return nil, fmt.Errorf("failed to decrypt header of signing key: %w", err)
	}

	signingKeyEncoded, err := io.ReadAll(dr)
	if err != nil {
		return nil, fmt.Errorf("failed to decrypt signing key: %w", err)
	}

	signPrivKeyRaw, code, err := multicodeDecode(string(bytes.TrimSpace(signingKeyEncoded)))
	if err != nil {
		return nil, fmt.Errorf("failed to decode sign key %s: %w", signKeyPath, err)
	}
	switch code {
	case MhMLDSA65Ed25519Priv:
		return newHybridSigner(signPrivKeyRaw, user)
	case MhEd25519Priv:
	default:
		return nil, fmt.Errorf("unsupported multihash code 0x%x for signing key (upgrade sesam?)", code)
	}

	// ed25519 priv keys should always be 64 bytes.
	if l := len(signPrivKeyRaw); l != 64 {
		return nil, fmt.Errorf("signing key has an unexpected length (%d) and not 64", l)
	}

	signPrivKey := ed25519.PrivateKey(signPrivKeyRaw)
	return &ed25519Signer{
		pub:  signPrivKey.Public().(ed25519.PublicKey),
		priv: signPrivKey,
		user: user,
	}, nil
}

// signKeyPath returns the repo-relative path of a user's signing key. base is
// the sesam-internal directory ("" defaults to ".sesam"); a stage passes
// ".sesam-tmp" so the key is written into the fork instead of the live tree.
func signKeyPath(base, user string) string {
	return filepath.Join(sesamBase(base), "signkeys", user+".age")
}

// GenerateSignKeyAt will generate a new hybrid signing key only accessible to
// `userRecipient`, written to signKeyPath(base, user)
func GenerateSignKeyAt(root *os.Root, base, user string, userRecipient []age.Recipient) (Signer, error) {
	if err := ValidUserName(user); err != nil {
		return nil, fmt.Errorf("invalid user name: %w", err)
	}

	signer, err := newHybridSigner(nil, user)
	if err != nil {
		return nil, fmt.Errorf("failed to generate signing key %s: %w", user, err)
	}

	privMh := MulticodeEncode(signer.seed(), MhMLDSA65Ed25519Priv)
	if err := writeSignKeyAt(root, base, user, userRecipient, privMh); err != nil {
		return nil, fmt.Errorf("failed to write signkey for %s: %w", user, err)
	}

	return signer, nil
}

func writeSignKeyAt(root *os.Root, base, user string, userRecipient []age.Recipient, privMh string) error {
	signKeyPath := signKeyPath(base, user)
	if err := root.MkdirAll(filepath.Dir(signKeyPath), 0o700); err != nil {
		return fmt.Errorf("failed to mkdir signing key dir: %w", err)
	}

	ageBuf := &bytes.Buffer{}
	wc, err := age.Encrypt(ageBuf, userRecipient...)
	if err != nil {
		return fmt.Errorf("failed to encrypt signing key: %w", err)
	}

	if _, err := wc.Write([]byte(privMh)); err != nil {
		return fmt.Errorf("failed to encrypt signing key: %w", err)
	}

	if err := wc.Close(); err != nil {
		return fmt.Errorf("failed to close encrypted writer: %w", err)
	}

	if err := renameio.WriteFile(signKeyPath, ageBuf.Bytes(), 0o600, renameio.WithRoot(root), renameio.WithTempDir(sesamTmpDir(base))); err != nil {
		return fmt.Errorf("failed to write signing key %s: %w", signKeyPath, err)
	}

	return nil
}

// PruneOrphanSignKeys removes signing-key files under base whose user is not in
// `keep`, returning the pruned user names. Used by merge finalize to align the
// signkey tree with the merged audit log (dropping a renamed-away or killed
// user's key). It never creates keys - a missing key for a kept user is left
// for the caller to surface.
func PruneOrphanSignKeys(root *os.Root, base string, keep map[string]bool) ([]string, error) {
	dir := filepath.Join(sesamBase(base), "signkeys")

	var pruned []string
	err := fs.WalkDir(root.FS(), filepath.ToSlash(dir), func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return err
		}
		if d.IsDir() || !strings.HasSuffix(p, ".age") {
			return nil
		}

		user := strings.TrimSuffix(filepath.Base(p), ".age")
		if keep[user] {
			return nil
		}

		if err := root.Remove(p); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("remove orphan signkey %s: %w", p, err)
		}
		pruned = append(pruned, user)
		return nil
	})

	return pruned, err
}

// readAllSignatures finds all .sesam files under .sesam/objects/ and parses their signature footers.
func readAllSignatures(root *os.Root) ([]*secretFooter, error) {
	return readAllSignaturesForDir(root, SesamObjectsDir())
}

func readAllSignaturesForDir(root *os.Root, objectsDir string) ([]*secretFooter, error) {
	var sigs []*secretFooter
	if _, err := root.Stat(objectsDir); os.IsNotExist(err) {
		// might happen if we're in the init phase
		return sigs, nil
	}

	err := fs.WalkDir(root.FS(), filepath.ToSlash(objectsDir), func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}

		if d.IsDir() || !strings.HasSuffix(path, ".sesam") {
			return nil
		}

		fd, err := root.Open(path)
		if err != nil {
			return fmt.Errorf("failed to open signature json %s: %w", path, err)
		}
		defer closeLogged(fd)

		_, sigDesc, err := readFooter(fd)
		if err != nil {
			return err
		}

		sigs = append(sigs, sigDesc)
		return nil
	})

	return sigs, err
}
