package repo

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"opensesam.org/sesam/core"
	sesamConf "opensesam.org/sesam/repo/config"
)

// TestCommittedConfigPaths checks discovery on a committed tree: the same
// separate-repo boundary as config.Discover, and paths relative to the sesam dir
// when it sits below the worktree root.
func TestCommittedConfigPaths(t *testing.T) {
	tests := []struct {
		name   string
		prefix string
		files  []string
		want   []string
	}{
		{
			name:   "sesam dir at worktree root",
			prefix: ".",
			files:  []string{"sesam.yml", "svc/sesam.yml", "other/.sesam/init", "other/sesam.yml", "other/x/sesam.yml"},
			want:   []string{"sesam.yml", "svc/sesam.yml"},
		},
		{
			name:   "sesam dir below worktree root",
			prefix: "box",
			files:  []string{"sesam.yml", "box/sesam.yml", "box/a/b/sesam.yml", "box/c/.sesam/init", "box/c/sesam.yml"},
			want:   []string{"a/b/sesam.yml", "sesam.yml"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := freshGitRepo(t)
			for _, name := range tt.files {
				p := filepath.Join(dir, filepath.FromSlash(name))
				require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o700))
				require.NoError(t, os.WriteFile(p, []byte("secrets: []\n"), 0o644))
			}
			gitCommitAll(t, dir, "configs")

			g, err := core.OpenGit(t.Context(), dir)
			require.NoError(t, err)
			head, err := g.Head(t.Context())
			require.NoError(t, err)

			paths, err := committedConfigPaths(t.Context(), g, head, tt.prefix)
			require.NoError(t, err)

			want := make([]string, len(tt.want))
			for i, w := range tt.want {
				want[i] = filepath.FromSlash(w)
			}
			require.Equal(t, want, paths)
		})
	}
}

// GitAddConfig stages this repo's config tree, not a separate repo's sesam.yml
// below it.
func TestGitAddConfigOnlyOwnTree(t *testing.T) {
	admin := writeTestIdentity(t, "admin")
	dir, r := bootstrapRepo(t, admin)

	other := filepath.Join(dir, "nested", "sesam.yml")
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "nested", ".sesam"), 0o700))
	require.NoError(t, os.WriteFile(other, []byte("secrets: []\n"), 0o600))

	require.NoError(t, r.GitAddConfig(t.Context(), nil))

	staged, err := r.gitRepo.TrackedFiles(t.Context(), ".")
	require.NoError(t, err)
	require.Contains(t, staged, "sesam.yml")
	require.NotContains(t, staged, "nested/sesam.yml")
}

// revealModeRepo bootstraps a repo with one sealed, revealed secret per reveal
// mode, each named after its mode, and reloads it so access is resolved.
func revealModeRepo(t *testing.T) (string, *Repo) {
	t.Helper()

	admin := writeTestIdentity(t, "admin")
	dir, r := bootstrapRepo(t, admin)

	for _, mode := range []sesamConf.RevealMode{sesamConf.RevealModeAlways, sesamConf.RevealModeExplicit, sesamConf.RevealModeNever} {
		writeRepoFile(t, dir, string(mode), string(mode)+"-content")
		require.NoError(t, r.Update(func(s *Stage) error {
			return s.SecretAdd(t.Context(), []string{string(mode)}, []string{"admin"}, nil, &mode, false, false)
		}))
	}

	require.NoError(t, r.Update(func(s *Stage) error { _, err := s.Seal(t.Context(), SealOpts{All: true}); return err }))
	require.NoError(t, r.Close())

	return dir, reloadSesamRepo(t, dir, admin)
}

func TestView_RevealModes(t *testing.T) {
	allExplicit := map[string]sesamConf.RevealMode{
		"README.md": sesamConf.RevealModeExplicit,
		"always":    sesamConf.RevealModeExplicit,
		"explicit":  sesamConf.RevealModeExplicit,
		"never":     sesamConf.RevealModeExplicit,
	}

	tcs := []struct {
		name     string
		corrupt  func(t *testing.T, cfgPath string)
		override sesamConf.RevealMode
		want     map[string]sesamConf.RevealMode
	}{
		{
			name: "from config",
			want: map[string]sesamConf.RevealMode{
				"README.md": sesamConf.RevealModeAlways,
				"always":    sesamConf.RevealModeAlways,
				"explicit":  sesamConf.RevealModeExplicit,
				"never":     sesamConf.RevealModeNever,
			},
		},
		{
			name:    "missing config falls back to explicit",
			corrupt: func(t *testing.T, cfgPath string) { require.NoError(t, os.Remove(cfgPath)) },
			want:    allExplicit,
		},
		{
			name: "broken config falls back to explicit",
			corrupt: func(t *testing.T, cfgPath string) {
				f, err := os.OpenFile(cfgPath, os.O_APPEND|os.O_WRONLY, 0)
				require.NoError(t, err)
				_, err = f.WriteString("<<<<<<< HEAD\nfoo\n=======\nbar\n>>>>>>> x\n")
				require.NoError(t, err)
				require.NoError(t, f.Close())
			},
			want: allExplicit,
		},
		{
			name:     "override replaces every mode",
			override: sesamConf.RevealModeNever,
			want: map[string]sesamConf.RevealMode{
				"README.md": sesamConf.RevealModeNever,
				"always":    sesamConf.RevealModeNever,
				"explicit":  sesamConf.RevealModeNever,
				"never":     sesamConf.RevealModeNever,
			},
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			dir, r := revealModeRepo(t)
			if tc.corrupt != nil {
				tc.corrupt(t, filepath.Join(dir, configFileName))
				r.config = nil
			}
			r.opts.RevealOverride = tc.override

			modes, err := r.RevealModes()
			require.NoError(t, err)
			require.Equal(t, tc.want, modes)
		})
	}
}

func TestView_HideNever(t *testing.T) {
	dir, r := revealModeRepo(t)

	kept, err := r.HideNever(t.Context())
	require.NoError(t, err)
	require.Empty(t, kept)
	require.False(t, fileExists(t, filepath.Join(dir, "never")), "in-sync never plaintext is removed")
	require.True(t, fileExists(t, filepath.Join(dir, "always")))
	require.True(t, fileExists(t, filepath.Join(dir, "explicit")))

	// Edited plaintext is the only copy of its content: kept and named.
	writeRepoFile(t, dir, "never", "unsealed edit")
	kept, err = r.HideNever(t.Context())
	require.NoError(t, err)
	require.Equal(t, []string{"never"}, kept)
	require.True(t, fileExists(t, filepath.Join(dir, "never")))
}

func TestView_RevealAll_RevealModes(t *testing.T) {
	dir, r := revealModeRepo(t)
	for _, p := range []string{"always", "explicit"} {
		require.NoError(t, os.Remove(filepath.Join(dir, p)))
	}
	require.True(t, fileExists(t, filepath.Join(dir, "never")), "precondition: never plaintext on disk")

	kept, err := r.RevealAll(t.Context(), false)
	require.NoError(t, err)
	require.Empty(t, kept)
	require.True(t, fileExists(t, filepath.Join(dir, "always")))
	require.False(t, fileExists(t, filepath.Join(dir, "explicit")), "explicit is not created implicitly")
	require.False(t, fileExists(t, filepath.Join(dir, "never")), "existing never plaintext is removed")

	_, err = r.RevealAll(t.Context(), true)
	require.NoError(t, err)
	require.True(t, fileExists(t, filepath.Join(dir, "explicit")), "explicit is created with --all")
	require.False(t, fileExists(t, filepath.Join(dir, "never")), "never stays hidden even with --all")

	// Explicit plaintext that is already there is overwritten like always.
	writeRepoFile(t, dir, "explicit", "local")
	_, err = r.RevealAll(t.Context(), false)
	require.NoError(t, err)
	got, err := os.ReadFile(filepath.Join(dir, "explicit"))
	require.NoError(t, err)
	require.Equal(t, "explicit-content", string(got))
}
