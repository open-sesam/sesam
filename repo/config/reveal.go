package config

import (
	"fmt"
	"slices"
)

// RevealMode decides when a secret's plaintext is written to its revealed
// path. It is config only, like desc: not signed, since it controls hygiene,
// not access. The zero value means "not declared". sesam_schema.json
// rejects any other value on load.
type RevealMode string

const (
	// RevealModeAuto reveals on every reveal, including hooks.
	RevealModeAuto RevealMode = "auto"
	// RevealModeManual reveals only when named; once on disk, the plaintext
	// is kept fresh like auto.
	RevealModeManual RevealMode = "manual"
)

var revealModes = []RevealMode{RevealModeAuto, RevealModeManual}

// ParseRevealMode parses auto or manual.
func ParseRevealMode(s string) (RevealMode, error) {
	m := RevealMode(s)
	if !slices.Contains(revealModes, m) {
		return "", fmt.Errorf("invalid reveal mode %q: want auto or manual", s)
	}

	return m, nil
}
