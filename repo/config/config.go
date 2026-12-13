package config

import (
	"github.com/goccy/go-yaml/ast"
)

// Document is the whole config as a single sesam.yml would declare it.
type Document struct {
	Defaults *Defaults           `yaml:"defaults,omitempty" json:"defaults,omitempty"`
	Users    []User              `yaml:"users" json:"users"`
	Groups   map[string][]string `yaml:"groups" json:"groups"`
	Secrets  []Secret            `yaml:"secrets" json:"secrets"`
}

// FileSource carries the parsed AST for one on-disk YAML file. Every file the
// repository touches gets exactly one FileSource.
//
// RootNode is the single source of truth. The file is parsed with
// parser.ParseComments, so comments live on the nodes themselves: inserting a
// node carries its comment in, cutting a node carries its comment out, and
// Save re-renders the tree via RootNode.String(). RootNode is nil
// only for a file created in memory that has not had its first item added yet
type FileSource struct {
	Path     string
	RootNode ast.Node
}

/////////////////////
// DEFAULTS CONFIG //
/////////////////////

// Defaults are the main file's defaults: settings that apply to every secret
// not declaring its own.
type Defaults struct {
	FileMode   FileMode   `yaml:"mode,omitempty" json:"mode,omitempty"`
	RevealMode RevealMode `yaml:"reveal,omitempty" json:"reveal,omitempty"`
}

/////////////////
// USER CONFIG //
/////////////////

// User is a data view of a single entry in the main file's users: sequence. It
// is decoded from / marshaled to the AST on demand; the AST stays
// authoritative.
type User struct {
	Name        string   `yaml:"name" json:"name"`
	Description string   `yaml:"desc,omitempty" json:"desc,omitempty"`
	Key         []string `yaml:"key,omitempty" json:"key,omitempty"`
}

///////////////////
// SECRET CONFIG //
///////////////////

// Secret is a data view of one entry in a secrets: sequence. Like User it is a
// view over the AST, used both to decode existing entries and to marshal new
// nodes before they are inserted.
type Secret struct {
	Name        string     `yaml:"name,omitempty" json:"name,omitempty"`
	Path        string     `yaml:"path,omitempty" json:"path,omitempty"`
	Access      []string   `yaml:"access,omitempty" json:"access,omitempty"`
	Description string     `yaml:"desc,omitempty" json:"desc,omitempty"`
	FileMode    FileMode   `yaml:"mode,omitempty" json:"mode,omitempty"`
	RevealMode  RevealMode `yaml:"reveal,omitempty" json:"reveal,omitempty"`
	Rotate      []any      `yaml:"rotate,omitempty" json:"rotate,omitempty"`
	Swap        []Swap     `yaml:"swap,omitempty" json:"swap,omitempty"`
}

// Swap struct repesents the swap config of a secret. Multiple commands can be defined here
type Swap struct {
	Cmd string `yaml:"cmd" json:"cmd"`
}
