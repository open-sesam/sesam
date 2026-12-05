package config

import (
	"testing"

	"github.com/goccy/go-yaml"
	"github.com/stretchr/testify/require"
)

func TestRevealMode_UnmarshalYAML(t *testing.T) {
	tcs := []struct {
		name    string
		value   string
		want    RevealMode
		wantErr bool
	}{
		{name: "always", value: "always", want: RevealModeAlways},
		{name: "explicit", value: "explicit", want: RevealModeExplicit},
		{name: "never", value: "never", want: RevealModeNever},
		{name: "quoted", value: `"never"`, want: RevealModeNever},
		{name: "unknown", value: "sometimes", wantErr: true},
		{name: "case matters", value: "Never", wantErr: true},
		{name: "empty string", value: `""`, wantErr: true},
		{name: "bool", value: "true", wantErr: true},
		{name: "not a scalar", value: "[never]", wantErr: true},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			var s Secret
			err := yaml.Unmarshal([]byte("path: a\nreveal: "+tc.value), &s)
			if tc.wantErr {
				require.Error(t, err)
				return
			}

			require.NoError(t, err)
			require.Equal(t, tc.want, s.RevealMode)
		})
	}
}

func TestRevealMode_MarshalYAML(t *testing.T) {
	out, err := yaml.Marshal([]Secret{{Path: "a", RevealMode: RevealModeNever}, {Path: "b"}})
	require.NoError(t, err)
	require.Equal(t, "- path: a\n  reveal: never\n- path: b\n", string(out))
}

func TestParseRevealMode(t *testing.T) {
	m, err := ParseRevealMode("explicit")
	require.NoError(t, err)
	require.Equal(t, RevealModeExplicit, m)

	_, err = ParseRevealMode("sometimes")
	require.ErrorContains(t, err, "want always, explicit or never")
}
