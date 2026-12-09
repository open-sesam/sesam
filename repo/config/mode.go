package config

import (
	"fmt"

	"github.com/goccy/go-yaml/ast"
	"opensesam.org/sesam/core"
)

// FileMode is a file mode as written in sesam.yml: octal with a leading zero
// (0644 or 0o644), quoted or not. The zero value means "not declared".
//
// It is decoded from the raw token rather than the parsed number: YAML 1.1
// reads 0755 as octal but 755 as decimal 755, which would be a nonsense mode
// accepted without a word.
type FileMode core.SecretFileMode

// UnmarshalYAML implements yaml.NodeUnmarshaler.
func (m *FileMode) UnmarshalYAML(node ast.Node) error {
	var raw string
	switch n := node.(type) {
	case *ast.IntegerNode:
		raw = n.GetToken().Value
	case *ast.StringNode:
		raw = n.Value
	default:
		return fmt.Errorf("mode must be an octal number like 0644, got %s", node.Type())
	}

	parsed, err := core.ParseSecretFileMode(raw)
	if err != nil {
		return err
	}

	*m = FileMode(parsed)
	return nil
}

// MarshalYAML implements yaml.BytesMarshaler, writing the mode as an
// unquoted octal literal (0644).
func (m FileMode) MarshalYAML() ([]byte, error) {
	return []byte(core.SecretFileMode(m).String()), nil
}

// MarshalJSON writes the mode as an octal string, as the audit log does.
func (m FileMode) MarshalJSON() ([]byte, error) {
	return core.SecretFileMode(m).MarshalJSON()
}

// UnmarshalJSON reads an octal string as written by MarshalJSON.
func (m *FileMode) UnmarshalJSON(data []byte) error {
	return (*core.SecretFileMode)(m).UnmarshalJSON(data)
}
