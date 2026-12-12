package config

import (
	"testing"

	"github.com/goccy/go-yaml"
	"github.com/stretchr/testify/require"
)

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
