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

	for _, mode := range []sesamConf.RevealMode{sesamConf.RevealModeAuto, sesamConf.RevealModeManual} {
		writeRepoFile(t, dir, string(mode), string(mode)+"-content")
		require.NoError(t, r.Update(func(s *Stage) error {
			return s.SecretAdd(t.Context(), []string{string(mode)}, []string{"admin"}, 0, &mode, false, false)
		}))
	}

	require.NoError(t, r.Update(func(s *Stage) error { _, err := s.Seal(t.Context(), SealOpts{All: true}); return err }))
	require.NoError(t, r.Close())

	return dir, reloadSesamRepo(t, dir, admin)
}

func TestView_RevealModes(t *testing.T) {
	allManual := map[string]sesamConf.RevealMode{
		"README.md": sesamConf.RevealModeManual,
		"auto":      sesamConf.RevealModeManual,
		"manual":    sesamConf.RevealModeManual,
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
				"README.md": sesamConf.RevealModeAuto,
				"auto":      sesamConf.RevealModeAuto,
				"manual":    sesamConf.RevealModeManual,
			},
		},
		{
			name:    "missing config falls back to auto",
			corrupt: func(t *testing.T, cfgPath string) { require.NoError(t, os.Remove(cfgPath)) },
			want: map[string]sesamConf.RevealMode{
				"README.md": sesamConf.RevealModeAuto,
				"auto":      sesamConf.RevealModeAuto,
				"manual":    sesamConf.RevealModeAuto,
			},
		},
		{
			name: "broken config falls back to manual",
			corrupt: func(t *testing.T, cfgPath string) {
				f, err := os.OpenFile(cfgPath, os.O_APPEND|os.O_WRONLY, 0)
				require.NoError(t, err)
				_, err = f.WriteString("<<<<<<< HEAD\nfoo\n=======\nbar\n>>>>>>> x\n")
				require.NoError(t, err)
				require.NoError(t, f.Close())
			},
			want: allManual,
		},
		{
			name:     "override replaces every mode",
			override: sesamConf.RevealModeManual,
			want:     allManual,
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

func TestView_RevealAll_RevealModes(t *testing.T) {
	dir, r := revealModeRepo(t)
	for _, p := range []string{"auto", "manual"} {
		require.NoError(t, os.Remove(filepath.Join(dir, p)))
	}

	require.NoError(t, r.RevealAll(t.Context()))
	require.True(t, fileExists(t, filepath.Join(dir, "auto")))
	require.False(t, fileExists(t, filepath.Join(dir, "manual")), "manual is not created by --all")

	// Manual plaintext that is already there is overwritten like auto.
	writeRepoFile(t, dir, "manual", "local")
	require.NoError(t, r.RevealAll(t.Context()))
	got, err := os.ReadFile(filepath.Join(dir, "manual"))
	require.NoError(t, err)
	require.Equal(t, "manual-content", string(got))
}

func TestView_RefreshRevealed_RevealModes(t *testing.T) {
	dir, r := revealModeRepo(t)
	for _, p := range []string{"auto", "manual"} {
		require.NoError(t, os.Remove(filepath.Join(dir, p)))
	}

	states, err := r.SyncStates(t.Context(), SyncOpts{})
	require.NoError(t, err)
	require.NoError(t, r.RefreshRevealed(t.Context(), states, true))

	require.True(t, fileExists(t, filepath.Join(dir, "auto")))
	require.Equal(t, SecretStateInSync, states["auto"])
	require.False(t, fileExists(t, filepath.Join(dir, "manual")), "manual is not created implicitly")
	require.Equal(t, SecretStateNoRevealedPath, states["manual"])
}
