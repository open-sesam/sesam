package config

import (
	"errors"
	"fmt"
	"path/filepath"

	"github.com/goccy/go-yaml/ast"
	"opensesam.org/sesam/core"
)

// SecretChangeGroups replaces the access groups of an already-tracked secret.
// It errors if no secret for path is declared in any loaded file.
func (c *Config) SecretChangeGroups(path string, access []string) error {
	return c.changeSecretGroups(filepath.Clean(path), access)
}

// SecretChangeFileMode makes the secret at path declare the effective mode. A mode
// equal to the default drops the secret's own mode: key instead of repeating it.
// It errors if no secret for path is declared in any loaded file.
func (c *Config) SecretChangeFileMode(path string, mode core.SecretFileMode) error {
	def, err := c.DefaultFileMode()
	if err != nil {
		return err
	}

	var own FileMode
	if mode.Perm() != def.Perm() {
		own = FileMode(mode.Perm())
	}

	rel := filepath.Clean(path)
	return c.editSecretNode(rel, func(node *ast.MappingNode) error {
		return setSecretFileMode(node, own)
	})
}

// SecretChangeRevealMode sets the reveal mode of the secret at path, dropping
// the key when it equals the default.
func (c *Config) SecretChangeRevealMode(path string, mode RevealMode) error {
	def, err := c.DefaultRevealMode()
	if err != nil {
		return err
	}

	if mode == def {
		mode = ""
	}

	rel := filepath.Clean(path)
	return c.editSecretNode(rel, func(node *ast.MappingNode) error {
		return setSecretRevealMode(node, mode)
	})
}

// ErrNoSuchSecret is returned when the config has no entry for a secret.
var ErrNoSuchSecret = errors.New("no secret found")

// changeSecretGroups finds the secret whose revealed path equals rel (already
// cleaned, repo-relative) and rewrites its access list in place.
func (c *Config) changeSecretGroups(rel string, access []string) error {
	return c.editSecretNode(rel, func(node *ast.MappingNode) error {
		return setSecretAccess(node, access)
	})
}

// editSecretNode finds the secret whose revealed path equals rel (already
// cleaned, repo-relative) and hands its mapping node to edit, in block style.
func (c *Config) editSecretNode(rel string, edit func(*ast.MappingNode) error) error {
	entries, err := c.secretEntries()
	if err != nil {
		return err
	}

	for _, e := range entries {
		if filepath.Clean(revealedPath(e)) == rel {
			if e.node.IsFlowStyle {
				// Rebuild as block style first; that replaces the nodes.
				if err := blockRootList[Secret](e.source, "secrets"); err != nil {
					return err
				}
				return c.editSecretNode(rel, edit)
			}
			return edit(e.node)
		}
	}

	return fmt.Errorf("%w for %q", ErrNoSuchSecret, rel)
}

// setSecretAccess replaces (or adds, when absent) the access: list of a single
// secret mapping node. Replacing in place via MappingValueNode.Replace keeps
// the node's other keys and attached comments intact and re-aligns the new
// sequence's indentation to the existing value's column.
func setSecretAccess(node *ast.MappingNode, access []string) error {
	// An empty access list is the implicit "admin only" default, so don't write
	// a noisy `access: []`; drop the key entirely (if present) instead.
	if len(access) == 0 {
		removeMappingValue(node, "access")
		return nil
	}

	if mv := findMappingValue(node, "access"); mv != nil {
		newSeq, err := marshalSeq(access)
		if err != nil {
			return fmt.Errorf("failed to build access list: %w", err)
		}

		return mv.Replace(newSeq)
	}

	// Secret had no access: key yet — add the whole key/value pair.
	m, err := marshalMapping(map[string][]string{"access": access})
	if err != nil {
		return fmt.Errorf("failed to build access list: %w", err)
	}

	node.Merge(m)
	return nil
}

// setSecretFileMode replaces (or adds, when absent) the mode: of a single secret
// mapping node. The zero mode drops the key.
func setSecretFileMode(node *ast.MappingNode, mode FileMode) error {
	if mode == 0 {
		removeMappingValue(node, "mode")
		return nil
	}

	return setScalarValue(node, "mode", mode)
}

func setSecretRevealMode(node *ast.MappingNode, mode RevealMode) error {
	if mode == "" {
		removeMappingValue(node, "reveal")
		return nil
	}

	return setScalarValue(node, "reveal", mode)
}

// setScalarValue sets key to value, in place when the key exists.
func setScalarValue(node *ast.MappingNode, key string, value any) error {
	if mv := findMappingValue(node, key); mv != nil {
		body, err := marshalBody(value)
		if err != nil {
			return fmt.Errorf("failed to build %s: %w", key, err)
		}

		// Keep a line comment ("mode: 0640 # docker") with the new value.
		if err := body.SetComment(mv.Value.GetComment()); err != nil {
			return fmt.Errorf("failed to keep %s comment: %w", key, err)
		}

		return mv.Replace(body)
	}

	m, err := marshalMapping(map[string]any{key: value})
	if err != nil {
		return fmt.Errorf("failed to build %s: %w", key, err)
	}

	node.Merge(m)
	return nil
}
