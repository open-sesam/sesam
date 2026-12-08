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
		{name: "auto", value: "auto", want: RevealModeAuto},
		{name: "manual", value: "manual", want: RevealModeManual},
		{name: "quoted", value: `"manual"`, want: RevealModeManual},
		{name: "unknown", value: "sometimes", wantErr: true},
		{name: "case matters", value: "Manual", wantErr: true},
		{name: "empty string", value: `""`, wantErr: true},
		{name: "bool", value: "true", wantErr: true},
		{name: "not a scalar", value: "[manual]", wantErr: true},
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
	out, err := yaml.Marshal([]Secret{{Path: "a", RevealMode: RevealModeManual}, {Path: "b"}})
	require.NoError(t, err)
	require.Equal(t, "- path: a\n  reveal: manual\n- path: b\n", string(out))
}

func TestParseRevealMode(t *testing.T) {
	m, err := ParseRevealMode("manual")
	require.NoError(t, err)
	require.Equal(t, RevealModeManual, m)

	_, err = ParseRevealMode("sometimes")
	require.ErrorContains(t, err, "want auto or manual")
}
