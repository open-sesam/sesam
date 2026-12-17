package core

import (
	"bytes"
	"crypto/hmac"
	"encoding/json"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/sahib/renameio/v2"
	"golang.org/x/crypto/hkdf"

	"filippo.io/age"
)

// maxFooterSize bounds the footer search at the end of an object. Footer v1
// had 4 KiB; v2 has room for post-quantum signatures (~4.5 KiB base64).
const maxFooterSize = 16 * 1024

type secretFooter struct {
	RevealedPath    string `json:"path"`
	CipherTextHash  string `json:"cipher_text_hash"`
	HMACContentHash string `json:"hmac_content_hash"`
	RecipientsHash  string `json:"recipients_hash"`
	Signature       string `json:"signature"`
	SealedBy        string `json:"sealed_by"`
	Version         int    `json:"version"`
}

// footerFormatVersion is written to every new footer. It versions the footer
// layout only; the hash algorithm is self-describing via the multihash prefix
// on each stored hash (see hasherForStored), not tied to this number.
// v2 footers may exceed the 4 KiB window older sesam versions search.
const footerFormatVersion = 2

// recipientsHash digests the recipients' public keys, order-independent, so
// Seal can detect a changed recipient set (e.g. a user told into a group)
// without decrypting the object. It is folded into the footer signature, so a
// forged hash is caught by verification.
func recipientsHash(newHash func() hash.Hash, recipients Recipients) []byte {
	keys := make([]string, 0, len(recipients))
	for _, r := range recipients {
		keys = append(keys, r.String())
	}
	slices.Sort(keys)

	h := newHash()
	for _, k := range keys {
		_, _ = h.Write([]byte(k))
		_, _ = h.Write([]byte{0}) // separate entries so a||b != ab
	}
	return h.Sum(nil)
}

func readAgeEncryptionKey(r io.Reader, ageIds []age.Identity) ([]byte, error) {
	hdrBytes, err := age.ExtractHeader(r)
	if err != nil {
		return nil, fmt.Errorf("failed to extract age header: %w", err)
	}

	ageKey, err := age.DecryptHeader(hdrBytes, ageIds...)
	if err != nil {
		return nil, fmt.Errorf("failed to decrypt age header: %w", err)
	}

	return ageKey, nil
}

func keyContentHash(newHash func() hash.Hash, ageKey, contentHash []byte) []byte {
	const info = "sesam.contenthash.v1"

	// derive actual key from the age encryption key:
	finalKey := make([]byte, 32)
	keyReader := hkdf.New(newHash, ageKey, nil, []byte(info))

	_, _ = io.ReadFull(keyReader, finalKey)
	hm := hmac.New(newHash, finalKey)
	_, _ = hm.Write(contentHash)
	hmacContentHash := hm.Sum(nil)
	return hmacContentHash
}

// sealSecret encrypts the plaintext at revealedPath to `destPath` (both
// repo-relative) for `recipients`, recording `sealedByUser` in the footer. The
// destination directory is created if missing; the write goes through a
// renameio temp file confined to the root so the final destination is replaced
// atomically. Hashes are written with the default algorithm.
func sealSecret(
	sm *SecretManager,
	revealedPath string,
	recipients Recipients,
	destPath, sealedByUser string,
) (*secretFooter, error) {
	rd, err := sm.root.Open(revealedPath)
	if err != nil {
		return nil, fmt.Errorf("failed to open secret: %w", err)
	}
	defer closeLogged(rd)

	return sealReaderTo(sm, rd, revealedPath, recipients, destPath, sealedByUser)
}

// sealReaderTo is sealSecret with the plaintext read from rd.
func sealReaderTo(
	sm *SecretManager,
	rd io.Reader,
	revealedPath string,
	recipients Recipients,
	destPath, sealedByUser string,
) (*secretFooter, error) {
	if err := sm.root.MkdirAll(filepath.Dir(destPath), 0o700); err != nil {
		return nil, err
	}

	wc, err := renameio.NewPendingFile(destPath, renameio.WithRoot(sm.root), renameio.WithTempDir(sesamTmpDir(sm.base)), renameio.WithPermissions(0o600))
	if err != nil {
		return nil, fmt.Errorf("failed to open encrypted file in repo: %w", err)
	}

	defer func() {
		_ = wc.Cleanup()
	}()

	ss, err := SealStream(rd, wc.File, revealedPath, recipients, sm.Identities.AgeIdentities(), sm.Signer, sealedByUser)
	if err != nil {
		return nil, err
	}

	return ss, wc.CloseAtomicallyReplace()
}

// SealStream is sealSecret without the destination handling, for the merge
// driver's %A temp file. `dst` must be readable: with a recipient that is not a
// FileKeyWrapper the age key is read back from it.
func SealStream(
	rd io.Reader,
	dst io.ReadWriteSeeker,
	revealedPath string,
	recipients Recipients,
	ageIds []age.Identity,
	signer Signer,
	sealedByUser string,
) (*secretFooter, error) {
	rcps := recipients.AgeRecipients()
	if len(rcps) == 0 {
		return nil, fmt.Errorf("empty recipients not allowed")
	}

	newHash, err := newHasher(defaultHashCode)
	if err != nil {
		return nil, err
	}

	// use the stream to compute the hash, what is written to wc, is also written to the hash:
	ciphertextHash := newHash()
	contentHash := newHash()
	mw := io.MultiWriter(dst, ciphertextHash)

	encW, err := age.Encrypt(mw, rcps...)
	if err != nil {
		return nil, fmt.Errorf("failed to start encryption: %w", err)
	}

	_, err = io.Copy(encW, io.TeeReader(rd, contentHash))
	if err != nil {
		return nil, fmt.Errorf("failed to encrypt secret %s: %w", revealedPath, err)
	}

	if err := encW.Close(); err != nil {
		return nil, fmt.Errorf("failed to close encrypted writer: %w", err)
	}

	// NOTE: We use the path as well to make sure files cannot just be moved around.
	_, _ = ciphertextHash.Write([]byte(revealedPath))
	_, _ = contentHash.Write([]byte(revealedPath))

	if _, err := dst.Seek(0, io.SeekStart); err != nil {
		return nil, fmt.Errorf("failed to seek back to crypt file: %w", err)
	}

	// AgeRecipients() wraps recipients in a FileKeyWrapper, which captures the
	// age file key during encryption so we can read it back here without
	// decrypting the ciphertext again. Any other recipient type falls back to
	// reading the key from the encrypted file below.
	fkw, ok := rcps[0].(*FileKeyWrapper)
	var ageKey []byte
	if !ok {
		// that's more of a programmer error, but fall back to reading it from file.
		ageKey, err = readAgeEncryptionKey(dst, ageIds)
		if err != nil {
			return nil, fmt.Errorf("failed to read age key: %w", err)
		}
	} else {
		ageKey = fkw.ReadKey()
	}

	hmacContentHash := keyContentHash(newHash, ageKey, contentHash.Sum(nil))
	ciphertextHashBytes := ciphertextHash.Sum(nil)
	recipientsHashBytes := recipientsHash(newHash, recipients)
	sig, err := signer.Sign(
		SesamDomainSignSecretTag,
		slices.Concat(ciphertextHashBytes, hmacContentHash, recipientsHashBytes),
	)
	if err != nil {
		return nil, fmt.Errorf("failed to compute signature for %s: %w", revealedPath, err)
	}

	ss := secretFooter{
		RevealedPath:    revealedPath,
		CipherTextHash:  MulticodeEncode(ciphertextHashBytes, defaultHashCode),
		Signature:       sig,
		SealedBy:        sealedByUser,
		HMACContentHash: MulticodeEncode(hmacContentHash, defaultHashCode),
		RecipientsHash:  MulticodeEncode(recipientsHashBytes, defaultHashCode),
		Version:         footerFormatVersion,
	}

	if _, err := dst.Seek(0, io.SeekEnd); err != nil {
		return nil, fmt.Errorf("failed to seek back to crypt file: %w", err)
	}

	// Write signature to buffer, delimited by newline:
	if _, err := dst.Write([]byte("\n")); err != nil {
		return nil, err
	}

	sigJSONBytes, err := json.Marshal(ss)
	if err != nil {
		return nil, err
	}

	if len(sigJSONBytes) >= maxFooterSize { // the reader also needs the newline before it
		// This might in theory happen for very very long paths and/or exceedingly long users.
		// If this ever becomes a real use case/problem we could go and make this dynamic.
		return nil, fmt.Errorf("footer bigger than %d bytes: %d - please file a bug", maxFooterSize, len(sigJSONBytes))
	}

	if _, err := dst.Write(sigJSONBytes); err != nil {
		return nil, err
	}

	return &ss, nil
}

// cipherTextMatches hashes the ciphertext in ageRd (as returned by readFooter)
// and compares it with the footer's CipherTextHash.
func cipherTextMatches(ageRd io.Reader, footer *secretFooter, revealedPath string) (bool, error) {
	newHash, _, err := hasherForStored(footer.CipherTextHash)
	if err != nil {
		return false, err
	}

	h := newHash()
	if _, err := io.Copy(h, ageRd); err != nil {
		return false, err
	}
	_, _ = h.Write([]byte(revealedPath))

	return hashEqual(footer.CipherTextHash, h.Sum(nil))
}

// readFooter seeks to the footer & parses it.
// It returns a reader that sees only the age content and the parsed signature.
func readFooter(fd io.ReadSeeker) (io.ReadSeeker, *secretFooter, error) {
	fileSize, err := fd.Seek(0, io.SeekEnd)
	if err != nil {
		return nil, nil, err
	}

	readBack := min(fileSize, maxFooterSize)
	footerPageOffset, err := fd.Seek(-readBack, io.SeekEnd)
	if err != nil {
		return nil, nil, err
	}

	footerBuf := make([]byte, fileSize-footerPageOffset)
	if _, err := io.ReadFull(fd, footerBuf); err != nil {
		return nil, nil, err
	}

	idx := bytes.LastIndexByte(footerBuf, '\n')
	if idx < 0 {
		return nil, nil, fmt.Errorf("contains no signature footer or footer too big")
	}

	var ss secretFooter
	if err := json.Unmarshal(footerBuf[idx+1:], &ss); err != nil {
		return nil, nil, err
	}

	if ss.Version > footerFormatVersion {
		return nil, nil, fmt.Errorf("footer version %d is newer than supported (%d) - please upgrade sesam", ss.Version, footerFormatVersion)
	}

	// move file cursor back to start for decryption.
	if _, err := fd.Seek(0, io.SeekStart); err != nil {
		return nil, nil, err
	}

	jsonTrailerSize := fileSize - (footerPageOffset + int64(idx))
	ageSize := fileSize - jsonTrailerSize

	// cap max reading size:
	return struct {
		io.Reader
		io.Seeker
	}{
		Seeker: fd,
		Reader: io.LimitReader(fd, ageSize),
	}, &ss, nil
}

// revealSecret decrypts the secret at `revealedPath` and verifies its
// detached signature. No error is only returned if the reveal has been
// fully successful. The plaintext gets the secret's mode.
func revealSecret(sm *SecretManager, revealedPath string) error {
	return revealSecretToPath(sm, revealedPath, revealedPath, sm.State.SecretPerm(revealedPath))
}

func revealSecretToPath(sm *SecretManager, revealedPath, dstPath string, perm fs.FileMode) error {
	if err := NoSymlinks(sm.root, dstPath); err != nil {
		return fmt.Errorf("refusing to reveal: %w", err)
	}

	if err := sm.root.MkdirAll(filepath.Dir(dstPath), 0o700); err != nil {
		return fmt.Errorf("failed to create revealed dir: %w", err)
	}

	// Write revealed file to a temp file first, so we can get rid of it later easily:
	dstFd, err := renameio.NewPendingFile(dstPath, renameio.WithRoot(sm.root), renameio.WithTempDir(sesamTmpDir(sm.base)), renameio.WithPermissions(perm))
	if err != nil {
		return fmt.Errorf("failed to create revealed file: %w", err)
	}

	defer func() {
		// This will be a no-op when reaching CloseAtomicallyReplace() down.
		_ = dstFd.Cleanup()
	}()

	if err := sm.Reveal(revealedPath, dstFd); err != nil {
		return err
	}

	// Chmod explicitly: the declared mode is meant literally, not filtered by the umask.
	_ = dstFd.Chmod(perm)
	return dstFd.CloseAtomicallyReplace()
}

// BadSealerError is returned by revealStreamAndVerify when the
// footer's signature is cryptographically valid but the named sealer is
// not in the access list for that path. The decryption itself
// succeeded, so callers may choose to accept the plaintext anyway -
// the git smudge filter does this so `git checkout` keeps working
// against history written before the auth-check shipped.
type BadSealerError struct {
	SealedBy string
	Path     string
}

func (e *BadSealerError) Error() string {
	return fmt.Sprintf("sealer %s was not authorized to seal %s", e.SealedBy, e.Path)
}

// revealStreamAndVerify decrypts the stream in `srcFd`, then validates the footer.
// The result is piped to `dstFd`. For decryption the identities in `ageIds` are used.
// For verification `kr` checks if the signature fits to the encrypted content and
// using `authorize` we can check if the user was actually allowed to seal this file
// (to avoid having users overwrite secrets they have no access to).
//
// Authorization failure is returned as a typed *BadSealerError so callers
// can distinguish "decryption succeeded, policy says no" from cryptographic
// failures and apply different policies.
func RevealStreamAndVerify(
	srcFd io.ReadSeeker,
	dstFd io.Writer,
	ageIds []age.Identity,
	kr Keyring,
	authorize func(user, path string) bool,
	expectedPath string,
) (*secretFooter, error) {
	cipherTextHash, contentHashBytes, footer, err := RevealStream(srcFd, dstFd, ageIds)
	if err != nil {
		return nil, err
	}

	if expectedPath != "" && footer.RevealedPath != expectedPath {
		return nil, fmt.Errorf("secret footer path %q does not match expected path %q", footer.RevealedPath, expectedPath)
	}

	// Verify the signature, but check before if hashes are the same at all as quick check:
	ok, err := hashEqual(footer.CipherTextHash, cipherTextHash)
	if err != nil {
		return nil, fmt.Errorf("failed to check ciphertext hash for %s: %w", footer.RevealedPath, err)
	}
	if !ok {
		return nil, fmt.Errorf("encrypted file changed for %s", footer.RevealedPath)
	}

	recipientsHashBytes, _, err := multicodeDecode(footer.RecipientsHash)
	if err != nil {
		return nil, fmt.Errorf("failed to decode recipients hash for %s: %w", footer.RevealedPath, err)
	}

	sealer, err := kr.Verify(
		SesamDomainSignSecretTag,
		slices.Concat(cipherTextHash, contentHashBytes, recipientsHashBytes),
		footer.Signature,
		footer.SealedBy,
	)
	if err != nil {
		return nil, fmt.Errorf("signature verification failed for %s: %w", footer.RevealedPath, err)
	}

	if authorize != nil && !authorize(sealer, footer.RevealedPath) {
		return nil, &BadSealerError{SealedBy: sealer, Path: footer.RevealedPath}
	}

	return footer, nil
}

func RevealStream(srcFd io.ReadSeeker, dstFd io.Writer, ageIds []age.Identity) ([]byte, []byte, *secretFooter, error) {
	ageRd, sigDesc, err := readFooter(srcFd)
	if err != nil {
		return nil, nil, nil, err
	}

	ageKey, err := readAgeEncryptionKey(srcFd, ageIds)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("failed to read age key: %w", err)
	}

	// set back to start so age.Decrypt works.
	if _, err := ageRd.Seek(0, io.SeekStart); err != nil {
		return nil, nil, nil, fmt.Errorf("seek to start failed: %w", err)
	}

	// The stored hash prefix tells us which algorithm the secret was sealed with.
	newHash, _, err := hasherForStored(sigDesc.CipherTextHash)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("bad footer for %s: %w", sigDesc.RevealedPath, err)
	}

	// Setup hashing parallel to decrypting:
	cipherTextHash := newHash()
	tr := io.TeeReader(ageRd, cipherTextHash)

	// Reuse the file key: unwrapping the header again costs another
	// asymmetric decryption (or plugin round trip) per secret.
	encR, err := age.Decrypt(tr, age.NewInjectedFileKeyIdentity(ageKey))
	if err != nil {
		return nil, nil, nil, fmt.Errorf("failed to decrypt %s: %w", sigDesc.RevealedPath, err)
	}

	contentHash := newHash()

	// Kick-off the decrypting and hashing:
	_, err = io.Copy(dstFd, io.TeeReader(encR, contentHash))
	if err != nil {
		return nil, nil, nil, fmt.Errorf("failed to copy decrypted secret back in place: %w", err)
	}

	// Finish hashses (includes path to make sure it is non-movable)
	_, _ = cipherTextHash.Write([]byte(sigDesc.RevealedPath))
	_, _ = contentHash.Write([]byte(sigDesc.RevealedPath))

	hmacContentHash := keyContentHash(newHash, ageKey, contentHash.Sum(nil))
	return cipherTextHash.Sum(nil), hmacContentHash, sigDesc, nil
}

// PruneOrphanObjects removes sealed object files under base whose revealed path
// is not in `keep`, returning the pruned revealed paths. Used by merge finalize
// to drop objects for secrets removed on the merged branch.
func PruneOrphanObjects(root *os.Root, base string, keep map[string]bool) ([]string, error) {
	dir := filepath.ToSlash(sesamObjectsDir(base))

	var pruned []string
	err := fs.WalkDir(root.FS(), dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return err
		}
		if d.IsDir() || !strings.HasSuffix(p, ".sesam") {
			return nil
		}

		revealed := strings.TrimSuffix(strings.TrimPrefix(filepath.ToSlash(p), dir+"/"), ".sesam")
		if keep[revealed] {
			return nil
		}

		if err := root.Remove(p); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("remove orphan object %s: %w", p, err)
		}
		pruned = append(pruned, revealed)
		return nil
	})

	return pruned, err
}
