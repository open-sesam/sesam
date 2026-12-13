package config

import (
	"fmt"
	"slices"

	"github.com/goccy/go-yaml/ast"
	"opensesam.org/sesam/core"
)

func (c *Config) UserAddRecipient(user string, pubKeySpecs []string) error {
	src := c.MainFile
	userSeq, err := usersNode(src.RootNode)
	if err != nil {
		return err
	}

	dec, err := decoderWithAnchors(src)
	if err != nil {
		return err
	}

	for i, item := range userSeq.Values {
		userNode, ok := item.(*ast.MappingNode)
		if !ok {
			return fmt.Errorf("%s: users[%d] is not a mapping (got %T)", src.Path, i, item)
		}

		// Only operate on the requested user. GetToken().Value (not String())
		// so an inline comment on the name does not defeat the match.
		if nv := findMappingValue(userNode, "name"); nv == nil || nv.Value.GetToken().Value != user {
			continue
		}

		keyNode := findMappingValue(userNode, "key")
		if keyNode == nil {
			continue
		}

		keySeq, ok := keyNode.Value.(*ast.SequenceNode)
		if !ok {
			return fmt.Errorf("%s: user %q key is not a sequence (got %T)", src.Path, user, keyNode.Value)
		}

		// Decode the existing keys instead of reading each node's String(): the
		// latter folds an inline comment into the value and would bake it into
		// the rewritten key.
		var existingKeys []string
		if err := dec.DecodeFromNode(keySeq, &existingKeys); err != nil {
			return fmt.Errorf("%s: decode keys of user %q: %w", src.Path, user, err)
		}

		newKeys := slices.Clone(existingKeys)
		for _, newKey := range pubKeySpecs {
			if !slices.ContainsFunc(newKeys, sameKeySpec(newKey)) {
				newKeys = append(newKeys, newKey)
			}
		}

		newKeySeq, err := marshalSeq(newKeys)
		if err != nil {
			return err
		}

		keySeq.Values = newKeySeq.Values
		return nil
	}

	return fmt.Errorf("%s: user %q not found", src.Path, user)
}

func (c *Config) UserRmRecipient(user string, pubKeySpecs []string) error {
	src := c.MainFile
	seq, err := usersNode(src.RootNode)
	if err != nil {
		return err
	}

	dec, err := decoderWithAnchors(src)
	if err != nil {
		return err
	}

	for i, item := range seq.Values {
		userNode, ok := item.(*ast.MappingNode)
		if !ok {
			return fmt.Errorf("%s: users[%d] is not a mapping (got %T)", src.Path, i, item)
		}

		// Only operate on the requested user. GetToken().Value (not String())
		// so an inline comment on the name does not defeat the match.
		if nv := findMappingValue(userNode, "name"); nv == nil || nv.Value.GetToken().Value != user {
			continue
		}

		keyNode := findMappingValue(userNode, "key")
		if keyNode == nil {
			continue
		}

		keySeq, ok := keyNode.Value.(*ast.SequenceNode)
		if !ok {
			return fmt.Errorf("%s: user %q key is not a sequence (got %T)", src.Path, user, keyNode.Value)
		}

		var existingKeys []string
		if err := dec.DecodeFromNode(keySeq, &existingKeys); err != nil {
			return fmt.Errorf("%s: decode keys of user %q: %w", src.Path, user, err)
		}

		filteredKeys := slices.DeleteFunc(existingKeys, func(key string) bool {
			return slices.ContainsFunc(pubKeySpecs, sameKeySpec(key))
		})

		if len(filteredKeys) == 0 {
			return fmt.Errorf("%s: user %q must keep at least one key", src.Path, user)
		}

		filteredKeysNode, err := marshalSeq(filteredKeys)
		if err != nil {
			return err
		}

		keySeq.Values = filteredKeysNode.Values
		return nil
	}

	return fmt.Errorf("%s: user %q not found", src.Path, user)
}

// sameKeySpec matches specs naming the same key, so a verbatim SSH key matches
// with or without its comment.
func sameKeySpec(spec string) func(string) bool {
	canonical := core.CanonicalKeySpec(spec)
	return func(other string) bool {
		return core.CanonicalKeySpec(other) == canonical
	}
}
