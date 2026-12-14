package repo

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"path"
	"path/filepath"

	"opensesam.org/sesam/core"
)

// RevertedSecrets lists the secrets whose content `sesam apply` cannot bring
// back when rev is reverted: removed are those rev deleted (a moved secret
// counts at its old path), changed those whose plaintext rev changed. A secret
// rev only re-encrypted is left out, and so is one ids cannot decrypt. Paths
// are relative to the vault. Both are nil when rev has no parent.
func RevertedSecrets(ctx context.Context, sesamDir string, ids core.Identities, rev string) (removed, changed []string, err error) {
	g, err := core.OpenGit(ctx, sesamDir)
	if err != nil {
		return nil, nil, err
	}

	prefix, err := core.SesamGitPrefix(g, sesamDir)
	if err != nil {
		return nil, nil, err
	}

	if _, err := g.ResolveCommit(ctx, rev+"^"); err != nil {
		return nil, nil, nil
	}

	objects := path.Join(prefix, filepath.ToSlash(core.SesamObjectsDir()))
	out, err := g.Output(ctx,
		"diff", "--name-status", "-z", "--no-renames", "--diff-filter=DM", rev+"^", rev, "--", ":/"+objects)
	if err != nil {
		return nil, nil, fmt.Errorf("diff objects of %s: %w", rev, err)
	}

	objs, err := g.Objects(ctx)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = objs.Close() }()

	removed, changed = []string{}, []string{}

	// -z --name-status: status and path alternate, NUL separated.
	fields := bytes.Split(bytes.TrimSuffix(out, []byte{0}), []byte{0})
	for i := 0; i+1 < len(fields); i += 2 {
		status, p := string(fields[i]), string(fields[i+1])

		rel, err := filepath.Rel(filepath.FromSlash(prefix), filepath.FromSlash(p))
		if err != nil {
			continue
		}

		revealed, ok := core.RevealedPath(rel)
		if !ok {
			continue
		}

		switch status {
		case "D":
			removed = append(removed, revealed)
		case "M":
			if contentChanged(objs, ids, rev, p) {
				changed = append(changed, revealed)
			}
		}
	}

	return removed, changed, nil
}

// contentChanged reports whether the object at p decrypts to different
// plaintext in rev than in its parent. False when either does not decrypt.
func contentChanged(objs *core.GitObjects, ids core.Identities, rev, p string) bool {
	before, ok := plaintextSum(objs, ids, rev+"^:"+p)
	if !ok {
		return false
	}

	after, ok := plaintextSum(objs, ids, rev+":"+p)
	return ok && !bytes.Equal(before, after)
}

// plaintextSum decrypts the object blob names into a hash, so the plaintext
// itself is never held.
func plaintextSum(objs *core.GitObjects, ids core.Identities, blob string) ([]byte, bool) {
	data, ok, err := objs.ReadBlob(blob)
	if err != nil || !ok {
		return nil, false
	}

	sum := sha256.New()
	if _, _, _, err := core.RevealStream(bytes.NewReader(data), sum, ids.AgeIdentities()); err != nil {
		return nil, false
	}

	return sum.Sum(nil), true
}

// RevertedSecrets is RevertedSecrets for this vault, with its identities.
func (v *View) RevertedSecrets(ctx context.Context, rev string) (removed, changed []string, err error) {
	return RevertedSecrets(ctx, v.sesamDir, v.identities, rev)
}
