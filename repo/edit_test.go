package repo

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestEditSecret_RevealMode(t *testing.T) {
	tcs := []struct {
		name           string
		path           string
		revealedBefore bool
		wantOnDisk     bool
	}{
		{name: "auto stays", path: "auto", revealedBefore: false, wantOnDisk: true},
		{name: "manual revealed before stays", path: "manual", revealedBefore: true, wantOnDisk: true},
		{name: "manual not revealed before is removed", path: "manual", revealedBefore: false, wantOnDisk: false},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			dir, r := revealModeRepo(t)
			if !tc.revealedBefore {
				require.NoError(t, os.Remove(filepath.Join(dir, tc.path)))
			}

			edit := func(path string) error { return os.WriteFile(path, []byte("edited"), 0o600) }
			require.NoError(t, r.EditSecret(t.Context(), tc.path, edit, SealOpts{}))

			require.Equal(t, tc.wantOnDisk, fileExists(t, filepath.Join(dir, tc.path)))

			var sealed bytes.Buffer
			require.NoError(t, r.secret.Reveal(tc.path, &sealed))
			require.Equal(t, "edited", sealed.String())
		})
	}
}
