package config

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"opensesam.org/sesam/core"
)

// TestSecretChangeGroups_ReplacesAccess rewrites the access list of an existing
// secret in place, leaving the entry's other content alone.
func TestSecretChangeGroups_ReplacesAccess(t *testing.T) {
	_, main := buildConfig(t, false, "token.txt")

	cr, err := loadConfig(t, main)
	require.NoError(t, err)
	require.NoError(t, cr.SecretChangeGroups("token.txt", []string{"dev", "ops"}))
	require.NoError(t, cr.Save())

	require.Equal(t, []string{"dev", "ops"}, accessFor(t, main, "token.txt"))
}

// TestSecretChangeGroups_AddsAccessKeyWhenAbsent covers the branch where the
// secret has no access: key yet — it is created rather than replaced.
func TestSecretChangeGroups_AddsAccessKeyWhenAbsent(t *testing.T) {
	dir := t.TempDir()
	main := filepath.Join(dir, "sesam.yml")
	require.NoError(t, os.WriteFile(main, []byte("secrets:\n  - path: token.txt\n"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "token.txt"), []byte("x"), 0o644))

	cr, err := loadConfig(t, main)
	require.NoError(t, err)
	require.NoError(t, cr.SecretChangeGroups("token.txt", []string{"dev"}))
	require.NoError(t, cr.Save())

	require.Equal(t, []string{"dev"}, accessFor(t, main, "token.txt"))
}

// TestSecretChangeGroups_PreservesComment keeps the entry's head comment when
// only its access list is rewritten.
func TestSecretChangeGroups_PreservesComment(t *testing.T) {
	dir := t.TempDir()
	main := filepath.Join(dir, "sesam.yml")
	body := `secrets:
  # keep me
  - path: token.txt
    access:
      - group1
`
	require.NoError(t, os.WriteFile(main, []byte(body), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "token.txt"), []byte("x"), 0o644))

	cr, err := loadConfig(t, main)
	require.NoError(t, err)
	require.NoError(t, cr.SecretChangeGroups("token.txt", []string{"group2"}))
	require.NoError(t, cr.Save())

	out, err := os.ReadFile(main)
	require.NoError(t, err)
	require.Contains(t, string(out), "# keep me", "comment was dropped on change:\n%s", out)
	require.Equal(t, []string{"group2"}, accessFor(t, main, "token.txt"))
}

// TestSecretChangeGroups_EmptyDropsAccessNode changing access to empty removes
// the access: node (the implicit "admin-only" default) rather than writing a
// noisy `access: []`, leaving other secrets' access untouched.
func TestSecretChangeGroups_EmptyDropsAccessNode(t *testing.T) {
	_, main := buildConfig(t, false, "token.txt") // token.txt: access [group1]

	cr, err := loadConfig(t, main)
	require.NoError(t, err)
	require.NoError(t, cr.SecretChangeGroups("token.txt", []string{}))
	require.NoError(t, cr.Save())

	require.Empty(t, accessFor(t, main, "token.txt"))

	raw, err := os.ReadFile(main)
	require.NoError(t, err)
	require.NotContains(t, string(raw), "access: []", "empty access must drop the node, not write access: []")

	// Other secrets keep their access.
	require.Equal(t, []string{"group1"}, accessFor(t, main, "existing.txt"))
}

// TestSecretChangeGroups_EmptyPreservesComment removing the access node when
// groups go empty must not disturb the entry's surrounding comments.
func TestSecretChangeGroups_EmptyPreservesComment(t *testing.T) {
	dir := t.TempDir()
	main := filepath.Join(dir, "sesam.yml")
	body := `secrets:
  # keep me
  - path: token.txt # inline keep
    access:
      - group1
`
	require.NoError(t, os.WriteFile(main, []byte(body), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "token.txt"), []byte("x"), 0o644))

	cr, err := loadConfig(t, main)
	require.NoError(t, err)
	require.NoError(t, cr.SecretChangeGroups("token.txt", []string{}))
	require.NoError(t, cr.Save())

	out, err := os.ReadFile(main)
	require.NoError(t, err)
	require.Contains(t, string(out), "# keep me", "head comment dropped on removal:\n%s", out)
	require.Contains(t, string(out), "# inline keep", "inline comment dropped on removal:\n%s", out)
	require.NotContains(t, string(out), "access", "access node should be gone:\n%s", out)
	require.Empty(t, accessFor(t, main, "token.txt"))
}

// TestSecretChangeGroups_NotFound errors when no secret matches the path.
func TestSecretChangeGroups_NotFound(t *testing.T) {
	_, main := buildConfig(t, false)

	cr, err := loadConfig(t, main)
	require.NoError(t, err)
	require.Error(t, cr.SecretChangeGroups("nope.txt", []string{"dev"}))
}

func TestSecretChangeFileMode(t *testing.T) {
	tcs := []struct {
		name string
		body string
		mode core.SecretFileMode
		want string
	}{
		{
			name: "adds the key when absent",
			body: "secrets:\n  - path: token.txt\n    access:\n      - dev\n",
			mode: 0o644,
			want: "secrets:\n  - path: token.txt\n    access:\n      - dev\n    mode: 0644\n",
		},
		{
			name: "replaces the key in place",
			body: "secrets:\n  - path: token.txt\n    mode: 0640 # docker\n    access:\n      - dev\n",
			mode: 0o644,
			want: "secrets:\n  - path: token.txt\n    mode: 0644 # docker\n    access:\n      - dev\n",
		},
		{
			name: "the default drops the key",
			body: "secrets:\n  - path: token.txt\n    mode: 0644\n",
			mode: 0o600,
			want: "secrets:\n  - path: token.txt\n",
		},
		{
			name: "the declared default drops the key too",
			body: "defaults:\n  mode: 0640\nsecrets:\n  - path: token.txt\n    mode: 0644\n",
			mode: 0o640,
			want: "defaults:\n  mode: 0640\nsecrets:\n  - path: token.txt\n",
		},
		{
			name: "the built-in default is spelled out against declared defaults",
			body: "defaults:\n  mode: 0640\nsecrets:\n  - path: token.txt\n",
			mode: 0,
			want: "defaults:\n  mode: 0640\nsecrets:\n  - path: token.txt\n    mode: 0600\n",
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			main := writeConfig(t, tc.body)

			cr, err := loadConfig(t, main)
			require.NoError(t, err)
			require.NoError(t, cr.SecretChangeFileMode("token.txt", tc.mode))
			require.NoError(t, cr.Save())

			out, err := os.ReadFile(main)
			require.NoError(t, err)
			require.Equal(t, tc.want, string(out))

			cr, err = loadConfig(t, main)
			require.NoError(t, err)
			got, err := cr.SecretFileMode("token.txt")
			require.NoError(t, err)
			require.Equal(t, tc.mode.Canonical(), got)
		})
	}

	t.Run("unknown secret", func(t *testing.T) {
		cr, err := loadConfig(t, writeConfig(t, "secrets: []\n"))
		require.NoError(t, err)
		require.ErrorIs(t, cr.SecretChangeFileMode("nope.txt", 0o644), ErrNoSuchSecret)
	})
}

func TestSecretChangeRevealMode(t *testing.T) {
	tcs := []struct {
		name string
		body string
		mode RevealMode
		want string
	}{
		{
			name: "adds the key when absent",
			body: "secrets:\n  - path: token.txt\n",
			mode: RevealModeManual,
			want: "secrets:\n  - path: token.txt\n    reveal: manual\n",
		},
		{
			name: "replaces the key in place",
			body: "secrets:\n  - path: token.txt\n    reveal: auto # kube\n    access:\n      - dev\n",
			mode: RevealModeManual,
			want: "secrets:\n  - path: token.txt\n    reveal: manual # kube\n    access:\n      - dev\n",
		},
		{
			name: "the default drops the key",
			body: "secrets:\n  - path: token.txt\n    reveal: manual\n",
			mode: RevealModeAuto,
			want: "secrets:\n  - path: token.txt\n",
		},
		{
			name: "the declared default drops the key too",
			body: "defaults:\n  reveal: manual\nsecrets:\n  - path: token.txt\n    reveal: auto\n",
			mode: RevealModeManual,
			want: "defaults:\n  reveal: manual\nsecrets:\n  - path: token.txt\n",
		},
		{
			name: "auto is spelled out against a declared default",
			body: "defaults:\n  reveal: manual\nsecrets:\n  - path: token.txt\n",
			mode: RevealModeAuto,
			want: "defaults:\n  reveal: manual\nsecrets:\n  - path: token.txt\n    reveal: auto\n",
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			main := writeConfig(t, tc.body)

			cr, err := loadConfig(t, main)
			require.NoError(t, err)
			require.NoError(t, cr.SecretChangeRevealMode("token.txt", tc.mode))
			require.NoError(t, cr.Save())

			out, err := os.ReadFile(main)
			require.NoError(t, err)
			require.Equal(t, tc.want, string(out))

			cr, err = loadConfig(t, main)
			require.NoError(t, err)
			got, err := cr.SecretRevealModes([]string{"token.txt"})
			require.NoError(t, err)
			require.Equal(t, tc.mode, got["token.txt"])
		})
	}

	t.Run("unknown secret", func(t *testing.T) {
		cr, err := loadConfig(t, writeConfig(t, "secrets: []\n"))
		require.NoError(t, err)
		require.ErrorIs(t, cr.SecretChangeRevealMode("nope.txt", RevealModeManual), ErrNoSuchSecret)
	})
}
