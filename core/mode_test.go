package core

import (
	"encoding/json"
	"io/fs"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestParseSecretFileMode(t *testing.T) {
	tcs := []struct {
		name    string
		in      string
		want    SecretFileMode
		wantErr bool
	}{
		{name: "leading zero", in: "0644", want: 0o644},
		{name: "0o prefix", in: "0o755", want: 0o755},
		{name: "0O prefix", in: "0O600", want: 0o600},
		{name: "owner only", in: "0400", want: 0o400},
		{name: "bare decimal-looking", in: "644", wantErr: true},
		{name: "plain zero", in: "0", wantErr: true},
		{name: "empty", in: "", wantErr: true},
		{name: "non octal digit", in: "0689", wantErr: true},
		{name: "hex", in: "0x1ed", wantErr: true},
		{name: "setuid", in: "04755", wantErr: true},
		{name: "sticky", in: "01777", wantErr: true},
		{name: "owner cannot read", in: "0244", wantErr: true},
		{name: "all zero", in: "0000", wantErr: true},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseSecretFileMode(tc.in)
			if tc.wantErr {
				require.Error(t, err)
				return
			}

			require.NoError(t, err)
			require.Equal(t, tc.want, got)
		})
	}
}

func TestSecretFileModeDefaults(t *testing.T) {
	tcs := []struct {
		name      string
		mode      SecretFileMode
		perm      fs.FileMode
		canonical SecretFileMode
		str       string
	}{
		{name: "zero is the default", mode: 0, perm: 0o600, canonical: 0, str: "0600"},
		{name: "explicit default is canonicalized", mode: 0o600, perm: 0o600, canonical: 0, str: "0600"},
		{name: "other mode is kept", mode: 0o644, perm: 0o644, canonical: 0o644, str: "0644"},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.perm, tc.mode.Perm())
			require.Equal(t, tc.canonical, tc.mode.Canonical())
			require.Equal(t, tc.str, tc.mode.String())
		})
	}
}

func TestSecretFileModeDirPerm(t *testing.T) {
	tcs := []struct {
		mode SecretFileMode
		want fs.FileMode
	}{
		{mode: 0, want: 0o700},
		{mode: 0o400, want: 0o700},
		{mode: 0o640, want: 0o750},
		{mode: 0o660, want: 0o750},
		{mode: 0o620, want: 0o750},
		{mode: 0o604, want: 0o705},
		{mode: 0o644, want: 0o755},
		{mode: 0o777, want: 0o755},
	}

	for _, tc := range tcs {
		t.Run(tc.mode.String(), func(t *testing.T) {
			require.Equal(t, tc.want, tc.mode.DirPerm())
		})
	}
}

func TestSecretFileModeJSON(t *testing.T) {
	data, err := json.Marshal(DetailSecretChangeFileMode{RevealedPath: "a", FileMode: 0o640})
	require.NoError(t, err)
	require.JSONEq(t, `{"revealed_path":"a","mode":"0640"}`, string(data))

	var d DetailSecretChangeFileMode
	require.NoError(t, json.Unmarshal(data, &d))
	require.Equal(t, SecretFileMode(0o640), d.FileMode)

	// The default is left out of secret.add, so entries keep their old shape.
	data, err = json.Marshal(DetailSecretAdd{RevealedPath: "a", AccessGroups: []string{"admin"}})
	require.NoError(t, err)
	require.NotContains(t, string(data), "mode")

	// A hand-crafted entry must not smuggle in a mode verify would refuse.
	require.Error(t, json.Unmarshal([]byte(`{"revealed_path":"a","mode":"04755"}`), &d))
	require.Error(t, json.Unmarshal([]byte(`{"revealed_path":"a","mode":420}`), &d))
}
