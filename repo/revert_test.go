package repo

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// TestRevertedSecrets: of the secrets a commit touched, only those it removed
// or whose plaintext it changed need restoring; a re-encryption alone does not.
func TestRevertedSecrets(t *testing.T) {
	admin := writeTestIdentity(t, "admin")
	bob := writeTestIdentity(t, "bob")
	carol := writeTestIdentity(t, "carol")

	dir, r := bootstrapRepo(t, admin)
	gitCommitAll(t, dir, "init")
	root := testGit(t, dir, "rev-parse", "HEAD")

	tellUser(t, r, bob, "dev")
	writeRepoFile(t, dir, "changed", "old")
	writeRepoFile(t, dir, "resealed", "same")
	writeRepoFile(t, dir, "removed", "gone")
	require.NoError(t, r.Update(func(s *Stage) error {
		if err := s.SecretAdd(t.Context(), []string{"changed", "removed"}, []string{"admin"}, 0, nil, false, false); err != nil {
			return err
		}
		if err := s.SecretAdd(t.Context(), []string{"resealed"}, []string{"dev"}, 0, nil, false, false); err != nil {
			return err
		}
		_, err := s.Seal(t.Context(), SealOpts{})
		return err
	}))
	gitCommitAll(t, dir, "base")

	// carol joins dev, so "resealed" is encrypted to her too.
	tellUser(t, r, carol, "dev")
	writeRepoFile(t, dir, "changed", "new")
	require.NoError(t, r.Update(func(s *Stage) error {
		if err := s.SecretRemove([]string{"removed"}); err != nil {
			return err
		}
		_, err := s.Seal(t.Context(), SealOpts{})
		return err
	}))
	gitCommitAll(t, dir, "change")
	rev := testGit(t, dir, "rev-parse", "HEAD")

	touched := testGit(t, dir, "diff", "--name-only", rev+"^", rev, "--", ".sesam/objects")
	require.Contains(t, touched, "resealed.sesam", "the test needs a re-encrypted secret")

	removed, changed, err := r.RevertedSecrets(t.Context(), rev)
	require.NoError(t, err)
	require.Equal(t, []string{"removed"}, removed)
	require.Equal(t, []string{"changed"}, changed)

	t.Run("root commit", func(t *testing.T) {
		removed, changed, err := r.RevertedSecrets(t.Context(), root)
		require.NoError(t, err)
		require.Nil(t, removed)
		require.Nil(t, changed)
	})
}
