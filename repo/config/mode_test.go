package config

import (
	"testing"

	"github.com/goccy/go-yaml"
	"github.com/stretchr/testify/require"
)

func TestMode_UnmarshalYAML(t *testing.T) {
	tcs := []struct {
		name    string
		value   string
		want    FileMode
		wantErr bool
	}{
		{name: "octal literal", value: "0644", want: 0o644},
		{name: "0o literal", value: "0o755", want: 0o755},
		{name: "quoted", value: `"0640"`, want: 0o640},
		{name: "quoted 0o", value: `"0o600"`, want: 0o600},
		// YAML reads these as decimal (755) or hex: refuse instead of guessing.
		{name: "bare decimal", value: "755", wantErr: true},
		{name: "quoted without leading zero", value: `"644"`, wantErr: true},
		{name: "hex", value: "0x1ed", wantErr: true},
		{name: "setuid", value: "04755", wantErr: true},
		{name: "owner cannot read", value: "0044", wantErr: true},
		{name: "zero", value: "0000", wantErr: true},
		{name: "not a scalar", value: "[1]", wantErr: true},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			var s Secret
			err := yaml.Unmarshal([]byte("path: a\nmode: "+tc.value), &s)
			if tc.wantErr {
				require.Error(t, err)
				return
			}

			require.NoError(t, err)
			require.Equal(t, tc.want, s.FileMode)
		})
	}
}

func TestMode_MarshalYAML(t *testing.T) {
	out, err := yaml.Marshal([]Secret{{Path: "a", FileMode: 0o644}, {Path: "b"}})
	require.NoError(t, err)
	require.Equal(t, "- path: a\n  mode: 0644\n- path: b\n", string(out))

	// What is written reads back as the same mode.
	var back []Secret
	require.NoError(t, yaml.Unmarshal(out, &back))
	require.Equal(t, FileMode(0o644), back[0].FileMode)
	require.Equal(t, FileMode(0), back[1].FileMode)
}
