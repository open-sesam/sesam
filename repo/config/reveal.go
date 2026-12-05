package config

import (
	"fmt"
	"slices"

	"github.com/goccy/go-yaml/ast"
)

// RevealMode decides when a secret's plaintext is written to its revealed
// path. It is config only, like desc: not signed, since it controls hygiene,
// not access. The zero value means "not declared".
type RevealMode string

const (
	// RevealModeAlways reveals on every reveal, implicit or explicit.
	RevealModeAlways RevealMode = "always"
	// RevealModeExplicit reveals only when asked for by path or --all, and
	// keeps plaintext revealed that way fresh.
	RevealModeExplicit RevealMode = "explicit"
	// RevealModeNever never reveals; show, run and edit still work.
	RevealModeNever RevealMode = "never"
)

var revealModes = []RevealMode{RevealModeAlways, RevealModeExplicit, RevealModeNever}

// ParseRevealMode parses one of always, explicit or never.
func ParseRevealMode(s string) (RevealMode, error) {
	m := RevealMode(s)
	if !slices.Contains(revealModes, m) {
		return "", fmt.Errorf("invalid reveal mode %q: want always, explicit or never", s)
	}

	return m, nil
}

// UnmarshalYAML implements yaml.NodeUnmarshaler.
func (m *RevealMode) UnmarshalYAML(node ast.Node) error {
	s, ok := node.(*ast.StringNode)
	if !ok {
		return fmt.Errorf("reveal must be always, explicit or never, got %s", node.Type())
	}

	parsed, err := ParseRevealMode(s.Value)
	if err != nil {
		return err
	}

	*m = parsed
	return nil
}
