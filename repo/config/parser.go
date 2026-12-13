package config

import (
	"bytes"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/goccy/go-yaml"
	"github.com/goccy/go-yaml/ast"
	"github.com/goccy/go-yaml/parser"
	"github.com/sahib/renameio/v2"
	"github.com/santhosh-tekuri/jsonschema/v6"
	"golang.org/x/text/language"
	"golang.org/x/text/message"
	"opensesam.org/sesam/core"
)

//go:embed sesam_schema.json
var schemaFS embed.FS

const schemaFile = "sesam_schema.json"

// RawSchema returns the raw bytes of the embedded sesam_schema.json.
func RawSchema() ([]byte, error) {
	return schemaFS.ReadFile(schemaFile)
}

// Config holds every loaded file. MainFile is the top level file
// passed to Load; it is also present in SourceFiles (keyed by path) so Save can
// iterate one map and treat every file uniformly.
//
// There is no merged secrets list stored anywhere: the AST under each file's
// RootNode is the source of truth, and the flattened view is derived on demand
// (Secrets) by walking it.
type Config struct {
	MainFile    *FileSource
	SourceFiles map[string]*FileSource
	JSONSchema  *jsonschema.Schema

	// root confines all config file I/O to the repository. Every FileSource
	// path is relative to it.
	root *os.Root

	// deleted collects the paths pruneEmptySources has removed from disk, so a
	// caller who needs to know - reset, in particular - does not have to infer
	// it by diffing SourceFiles before and after.
	deleted []string
}

// Deleted returns the paths a mutator has removed from disk over this
// Config's lifetime (see pruneEmptySources), in the order they were removed.
func (c *Config) Deleted() []string {
	return c.deleted
}

// secretEntry is a transient view of one real (non-include) secret, pairing its
// decoded data with the AST node and the file it came from. It is recomputed
// from the AST on demand and never stored.
type secretEntry struct {
	source *FileSource
	node   *ast.MappingNode
	secret Secret
}

// Load is the entry function for ConfigRepository. It reads the main file at
// the root-relative path and every sub-config Discover finds. Each file is
// parsed into the AST and validated against the JSON schema as it goes.
func Load(root *os.Root, path string) (*Config, error) {
	return load(root, path, true)
}

// LoadForRepair is like Load, but skips Validate()'s referential checks (an
// unknown group member, an invalid name) - only the per-file schema and
// structural checks (secretEntries) run.
func LoadForRepair(root *os.Root, path string) (*Config, error) {
	return load(root, path, false)
}

// Discover lists every sesam.yml below root, sorted. It skips .git, .sesam and
// the fork dir as well as any directory holding its own .sesam (a separate
// sesam repo). .gitignore is deliberately not consulted: the one sesam init
// writes ignores every subdirectory, sub-configs included.
func Discover(root *os.Root) ([]string, error) {
	var paths []string
	err := fs.WalkDir(root.FS(), ".", func(p string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}

		rel := filepath.FromSlash(p)
		if entry.IsDir() {
			switch entry.Name() {
			case ".sesam", ".git", ".sesam-tmp":
				return fs.SkipDir
			}

			if p != "." {
				if _, err := root.Stat(filepath.Join(rel, ".sesam")); err == nil {
					return fs.SkipDir
				}
			}
			return nil
		}

		if entry.Name() == "sesam.yml" {
			paths = append(paths, rel)
		}

		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("scan for config files: %w", err)
	}

	slices.Sort(paths)
	return paths, nil
}

func load(root *os.Root, path string, validate bool) (*Config, error) {
	path = filepath.Clean(path)

	// Load the JSON schema from the embedded FS so every file can be validated
	// later (on load and before save).
	configRepo := &Config{
		SourceFiles: map[string]*FileSource{},
		root:        root,
	}

	sch, err := compileSchema()
	if err != nil {
		return nil, fmt.Errorf("failed to compile json schema: %w", err)
	}
	configRepo.JSONSchema = sch

	src, err := configRepo.loadFile(path)
	if err != nil {
		return nil, fmt.Errorf("failed to load config %s: %w", path, err)
	}
	configRepo.MainFile = src
	configRepo.SourceFiles[path] = src

	subs, err := Discover(root)
	if err != nil {
		return nil, err
	}

	for _, sub := range subs {
		if _, ok := configRepo.SourceFiles[sub]; ok {
			continue
		}

		subSrc, err := configRepo.loadFile(sub)
		if err != nil {
			return nil, fmt.Errorf("failed to load sub-config %s: %w", sub, err)
		}
		configRepo.SourceFiles[sub] = subSrc
	}

	// Walk the merged secrets once now so structural errors (a non-mapping
	// secrets item) surface at load time rather than on the first read.
	if _, err := configRepo.secretEntries(); err != nil {
		return nil, fmt.Errorf("config structure seems off: %w", err)
	}

	if !validate {
		return configRepo, nil
	}

	// Semantic checks the schema cannot express, on the same footing as the
	// schema validation each file already went through.
	if err := configRepo.Validate(); err != nil {
		return nil, err
	}

	return configRepo, nil
}

// Create returns an empty config for path, held in memory only - nothing is
// read from or written to disk until Save. It exists for the callers that
// build a config from another source of truth rather than parse one, namely
// `sesam config reset` when sesam.yml is gone or too broken to read. Every
// path in subs is registered as an empty sub-config, so secrets beneath it
// land there again; one that stays empty is pruned like any other.
func Create(root *os.Root, path string, subs []string) (*Config, error) {
	sch, err := compileSchema()
	if err != nil {
		return nil, fmt.Errorf("failed to compile json schema: %w", err)
	}

	c := &Config{
		SourceFiles: map[string]*FileSource{},
		JSONSchema:  sch,
		root:        root,
	}
	c.MainFile = c.newFile(filepath.Clean(path))
	for _, sub := range subs {
		if _, ok := c.SourceFiles[filepath.Clean(sub)]; !ok {
			c.newFile(filepath.Clean(sub))
		}
	}

	return c, nil
}

var (
	schemaOnce   sync.Once
	cachedSchema *jsonschema.Schema
	errSchema    error
)

// compileSchema returns the compiled sesam JSON schema. The embedded schema is
// immutable and the compiled *jsonschema.Schema is read-only (used only for
// Validate, which is safe for concurrent use), so it is compiled once per
// process and shared across all Config instances.
func compileSchema() (*jsonschema.Schema, error) {
	schemaOnce.Do(func() {
		cachedSchema, errSchema = compileSchemaUncached()
	})
	return cachedSchema, errSchema
}

// compileSchemaUncached reads and compiles the embedded sesam JSON schema.
func compileSchemaUncached() (*jsonschema.Schema, error) {
	data, err := schemaFS.ReadFile(schemaFile)
	if err != nil {
		return nil, err
	}

	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}

	comp := jsonschema.NewCompiler()
	if err := comp.AddResource(schemaFile, doc); err != nil {
		return nil, err
	}

	// NOTE: If we want better support for IDEs later, we should register a *.sesam entry
	// to the schema catalogue here: https://github.com/SchemaStore/schemastore/blob/master/CONTRIBUTING.md
	// It is then picked up even without the modline header in the yaml file.
	return comp.Compile(schemaFile)
}

// schemaPrinter renders schema violations; the library's own default is not exported.
var schemaPrinter = message.NewPrinter(language.English)

// validate marshals v to JSON and checks it against the loaded schema. path
// names the file in errors; body, if given, is its AST and points each
// violation at a line.
func (c *Config) validate(v any, path string, body ast.Node) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}

	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(b))
	if err != nil {
		return err
	}

	err = c.JSONSchema.Validate(inst)
	var verr *jsonschema.ValidationError
	if !errors.As(err, &verr) {
		if err != nil {
			return fmt.Errorf("failed to validate %s: %w", path, err)
		}
		return nil
	}

	var lines []string
	for _, leaf := range schemaViolations(verr) {
		where := path
		if line := yamlLine(body, leaf.InstanceLocation); line > 0 {
			where = fmt.Sprintf("%s:%d", path, line)
		}
		lines = append(lines, fmt.Sprintf(
			"  %s: at /%s: %s",
			where, strings.Join(leaf.InstanceLocation, "/"), leaf.ErrorKind.LocalizedString(schemaPrinter),
		))
	}
	return fmt.Errorf("failed to validate %s:\n%s", path, strings.Join(lines, "\n"))
}

// schemaViolations returns the leaves of a validation error tree: the actual
// violations, without the "allOf failed"-style nodes that group them.
func schemaViolations(e *jsonschema.ValidationError) []*jsonschema.ValidationError {
	if len(e.Causes) == 0 {
		return []*jsonschema.ValidationError{e}
	}
	var out []*jsonschema.ValidationError
	for _, cause := range e.Causes {
		out = append(out, schemaViolations(cause)...)
	}
	return out
}

// yamlLine follows a JSON-pointer-like location through the YAML AST and
// returns the line of the node it ends at, or 0 if it cannot be followed
// (no AST, or the value came in through a merge key).
func yamlLine(node ast.Node, loc []string) int {
	for _, tok := range loc {
		if anchor, ok := node.(*ast.AnchorNode); ok {
			node = anchor.Value
		}

		switch n := node.(type) {
		case *ast.MappingNode:
			node = mappingValue(n.Values, tok)
		case *ast.MappingValueNode:
			node = mappingValue([]*ast.MappingValueNode{n}, tok)
		case *ast.SequenceNode:
			i, err := strconv.Atoi(tok)
			if err != nil || i < 0 || i >= len(n.Values) {
				return 0
			}
			node = n.Values[i]
		default:
			return 0
		}
	}

	if node == nil || node.GetToken() == nil {
		return 0
	}
	return node.GetToken().Position.Line
}

func mappingValue(values []*ast.MappingValueNode, key string) ast.Node {
	for _, mv := range values {
		if mv.Key.GetToken().Value == key {
			return mv.Value
		}
	}
	return nil
}

// loadFile parses one file into the AST (comments attached to nodes) and
// validates it against the schema.
func (c *Config) loadFile(path string) (*FileSource, error) {
	bs, err := c.root.ReadFile(path)
	if err != nil {
		return nil, err
	}

	file, err := parser.ParseBytes(bs, parser.ParseComments)
	if err != nil {
		return nil, err
	}
	if len(file.Docs) == 0 || file.Docs[0].Body == nil {
		return nil, fmt.Errorf("%s: empty YAML document", path)
	}

	// Validate against the schema by decoding the raw bytes into a generic
	// value, so every key on disk (including ones no struct models) is checked.
	var doc any
	if err := yaml.Unmarshal(bs, &doc); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}

	if err := c.validate(doc, path, file.Docs[0].Body); err != nil {
		return nil, err
	}

	return &FileSource{Path: path, RootNode: file.Docs[0].Body}, nil
}

// decoderWithAnchors returns a decoder whose anchor table is already populated from
// src's whole document.
// Anchors that are declared at the root of the file could not be read otherwise.
func decoderWithAnchors(src *FileSource) (*yaml.Decoder, error) {
	dec := yaml.NewDecoder(bytes.NewReader(nil))
	if src.RootNode == nil {
		return dec, nil
	}

	var discard any
	if err := dec.DecodeFromNode(src.RootNode, &discard); err != nil {
		return nil, fmt.Errorf("%s: resolving anchors: %w", src.Path, err)
	}

	return dec, nil
}

// secretEntries walks the main file and every sub-config (see sources),
// returning one entry per secret. The list is derived fresh from the AST every
// call.
func (c *Config) secretEntries() ([]secretEntry, error) {
	var out []secretEntry
	for _, src := range c.sources() {
		if src != c.MainFile && src.RootNode == nil {
			// A sub-config registered in memory that has no item yet.
			continue
		}

		entries, err := fileSecrets(src)
		if err != nil {
			return nil, err
		}
		out = append(out, entries...)
	}

	return out, nil
}

// sources returns the main file followed by every sub-config, sorted by path
// so the merged secret order does not depend on map iteration.
func (c *Config) sources() []*FileSource {
	out := []*FileSource{c.MainFile}
	for _, path := range slices.Sorted(maps.Keys(c.SourceFiles)) {
		if src := c.SourceFiles[path]; src != c.MainFile {
			out = append(out, src)
		}
	}
	return out
}

// fileSecrets returns the secrets declared in src, paired with their AST
// nodes.
func fileSecrets(src *FileSource) ([]secretEntry, error) {
	seq, err := secretsNode(src.RootNode)
	if err != nil {
		return nil, fmt.Errorf("%s: missing secrets: key", src.Path)
	}

	dec, err := decoderWithAnchors(src)
	if err != nil {
		return nil, err
	}

	var out []secretEntry
	for i, item := range seq.Values {
		mapNode, ok := item.(*ast.MappingNode)
		if !ok {
			return nil, fmt.Errorf("%s: secrets[%d] is not a mapping (got %T)", src.Path, i, item)
		}

		var s Secret
		if err := dec.DecodeFromNode(mapNode, &s); err != nil {
			return nil, fmt.Errorf("%s: decoding secrets[%d]: %w", src.Path, i, err)
		}

		out = append(out, secretEntry{source: src, node: mapNode, secret: s})
	}

	return out, nil
}

// TODO: could use some optimization, as it's executed for every SecretAdd call. If adding
// multiple secrets at once (or large directories), it's probably easier to compute once and
// update when addSecret is called.
//
// trackedRevealedPaths returns the set of on-disk paths of every secret
// declared across all loaded files, including sub-files that are mid-creation.
// It is the basis for both global dedup and reporting which secrets a mutation
// added. The same physical file tracked by two files collapses to one entry,
// which is exactly the duplicate we refuse to create.
func (c *Config) trackedRevealedPaths() (map[string]bool, error) {
	set := map[string]bool{}
	for _, src := range c.SourceFiles {
		secrets, err := ownSecrets(src)
		if err != nil {
			return nil, err
		}

		for _, s := range secrets {
			set[filepath.Join(filepath.Dir(src.Path), s.Path)] = true
		}
	}
	return set, nil
}

// Secrets returns the merged, flattened secrets across the main file and all
// sub-configs, in sources order, decoded fresh from the AST.
func (c *Config) Secrets() ([]Secret, error) {
	entries, err := c.secretEntries()
	if err != nil {
		return nil, err
	}

	out := make([]Secret, len(entries))
	for i, e := range entries {
		out[i] = e.secret
	}
	return out, nil
}

// Users returns the users declared in the main file, decoded from its AST. A
// main file without a users: key yields an empty slice.
func (c *Config) Users() ([]User, error) {
	seq, err := usersNode(c.MainFile.RootNode)
	if err != nil {
		return nil, nil //nolint:nilerr // absent users: key means no users
	}

	dec, err := decoderWithAnchors(c.MainFile)
	if err != nil {
		return nil, err
	}

	users := make([]User, 0, len(seq.Values))
	for i, item := range seq.Values {
		mapNode, ok := item.(*ast.MappingNode)
		if !ok {
			return nil, fmt.Errorf("%s: users[%d] is not a mapping (got %T)", c.MainFile.Path, i, item)
		}

		var u User
		if err := dec.DecodeFromNode(mapNode, &u); err != nil {
			return nil, fmt.Errorf("%s: decoding users[%d]: %w", c.MainFile.Path, i, err)
		}
		users = append(users, u)
	}

	return users, nil
}

// Groups returns the group→members mapping from the main file. A main file
// without a groups: key yields an empty map.
func (c *Config) Groups() (map[string][]string, error) {
	m, err := groupsNode(c.MainFile.RootNode)
	if err != nil {
		// Absent groups: key means no groups.
		return map[string][]string{}, nil //nolint:nilerr // absent groups: key is not an error
	}

	dec, err := decoderWithAnchors(c.MainFile)
	if err != nil {
		return nil, err
	}

	var groups map[string][]string
	if err := dec.DecodeFromNode(m, &groups); err != nil {
		return nil, fmt.Errorf("%s: decoding groups: %w", c.MainFile.Path, err)
	}
	return groups, nil
}

// Defaults returns the defaults: of the main file. A main file without one
// yields the zero Defaults.
func (c *Config) Defaults() (Defaults, error) {
	mv, err := findRootValue(c.MainFile.RootNode, "defaults")
	if err != nil {
		return Defaults{}, nil //nolint:nilerr // absent defaults: key means no defaults
	}

	dec, err := decoderWithAnchors(c.MainFile)
	if err != nil {
		return Defaults{}, err
	}

	var d Defaults
	if err := dec.DecodeFromNode(mv.Value, &d); err != nil {
		return Defaults{}, fmt.Errorf("%s: decoding defaults: %w", c.MainFile.Path, err)
	}

	return d, nil
}

// DefaultFileMode returns the mode a secret without its own mode: gets, in
// canonical form (see core.SecretFileMode.Canonical).
func (c *Config) DefaultFileMode() (core.SecretFileMode, error) {
	d, err := c.Defaults()
	if err != nil {
		return 0, err
	}

	return core.SecretFileMode(d.FileMode).Canonical(), nil
}

// SecretFileMode returns the effective mode of the secret at the sesam-relative
// rel: its own mode: when declared, the default otherwise - also for a secret
// the config does not declare (yet).
func (c *Config) SecretFileMode(rel string) (core.SecretFileMode, error) {
	def, err := c.DefaultFileMode()
	if err != nil {
		return 0, err
	}

	entries, err := c.secretEntries()
	if err != nil {
		return 0, err
	}

	rel = filepath.Clean(rel)
	for _, e := range entries {
		if filepath.Clean(revealedPath(e)) == rel && e.secret.FileMode != 0 {
			return core.SecretFileMode(e.secret.FileMode).Canonical(), nil
		}
	}

	return def, nil
}

// DefaultRevealMode returns the reveal mode of a secret without its own
// reveal:, falling back to auto.
func (c *Config) DefaultRevealMode() (RevealMode, error) {
	d, err := c.Defaults()
	if err != nil {
		return "", err
	}

	if d.RevealMode == "" {
		return RevealModeAuto, nil
	}

	return d.RevealMode, nil
}

// SecretRevealModes returns the effective reveal mode of the secrets at the
// sesam-relative rels: their own reveal: when declared, the default otherwise.
// The result is keyed by the cleaned paths.
func (c *Config) SecretRevealModes(rels []string) (map[string]RevealMode, error) {
	def, err := c.DefaultRevealMode()
	if err != nil {
		return nil, err
	}

	entries, err := c.secretEntries()
	if err != nil {
		return nil, err
	}

	declared := make(map[string]RevealMode, len(entries))
	for _, e := range entries {
		p := filepath.Clean(revealedPath(e))
		if _, ok := declared[p]; !ok && e.secret.RevealMode != "" {
			declared[p] = e.secret.RevealMode
		}
	}

	modes := make(map[string]RevealMode, len(rels))
	for _, rel := range rels {
		rel = filepath.Clean(rel)
		mode, ok := declared[rel]
		if !ok {
			mode = def
		}
		modes[rel] = mode
	}

	return modes, nil
}

// Merged returns the config as one document: sub-configs are flattened into
// secrets and their paths resolved relative to the main file, so the result
// loads as a single sesam.yml.
func (c *Config) Merged() (*Document, error) {
	users, err := c.Users()
	if err != nil {
		return nil, err
	}

	groups, err := c.Groups()
	if err != nil {
		return nil, err
	}

	defaults, err := c.Defaults()
	if err != nil {
		return nil, err
	}

	entries, err := c.secretEntries()
	if err != nil {
		return nil, err
	}

	secrets := make([]Secret, 0, len(entries))
	for _, e := range entries {
		s := e.secret
		s.Path = filepath.ToSlash(filepath.Join(filepath.Dir(e.source.Path), s.Path))
		secrets = append(secrets, s)
	}

	// Non-nil, so empty sections render as [] / {} rather than null.
	if users == nil {
		users = []User{}
	}
	if groups == nil {
		groups = map[string][]string{}
	}

	doc := &Document{Users: users, Groups: groups, Secrets: secrets}
	if defaults != (Defaults{}) {
		doc.Defaults = &defaults
	}

	return doc, nil
}

// EnsureSecretsKey adds an empty secrets: key to the main file if it has none.
// Load requires the key to be present even when there is nothing to list, so a
// config built up without ever declaring a secret (e.g. ConfigReset's rebuild
// path, when the verified state has none) still needs it to load again.
func (c *Config) EnsureSecretsKey() error {
	src := c.MainFile
	if _, err := secretsNode(src.RootNode); err == nil {
		return nil
	}
	return appendRootKey(src, map[string][]Secret{"secrets": {}})
}

// Save writes every loaded file back to disk. Each file's RootNode already
// reflects every edit — nodes were inserted or cut in place — so Save just
// re-renders the AST (comments and original formatting included) and validates
// it before writing.
func (c *Config) Save() error {
	// Load rejects an invalid config and the mutators keep users and groups in
	// step, so this is an assertion against a mutation bug rather than against
	// bad input — cheap, and it fires before anything is written.
	if err := c.Validate(); err != nil {
		return err
	}

	// writeFile stages temps in .sesam/tmp; ensure it exists. In a real repo
	// ensureSesamDirs already created it, so this is a no-op there.
	if err := c.root.MkdirAll(core.SesamTmpDir(), 0o700); err != nil {
		return fmt.Errorf("create scratch dir: %w", err)
	}

	for _, src := range c.SourceFiles {
		if err := c.writeFile(src); err != nil {
			return err
		}
	}

	return nil
}

// writeFile renders src's AST to YAML and validates the result against the JSON
// schema before writing. RootNode.String() preserves the node-attached
// comments and original formatting that yaml.Encoder would otherwise drop. A
// source whose RootNode is still nil (created in memory but never given an
// item) has nothing to persist and is skipped.
func (c *Config) writeFile(src *FileSource) error {
	if src.RootNode == nil {
		return nil
	}

	out := src.RootNode.String()
	if !strings.HasSuffix(out, "\n") {
		out += "\n"
	}

	// Validate the document we are about to write by decoding it back into a
	// generic value the JSON schema can check.
	var doc any
	if err := yaml.Unmarshal([]byte(out), &doc); err != nil {
		return fmt.Errorf("%s: decoding for validation: %w", src.Path, err)
	}
	if err := c.validate(doc, src.Path, nil); err != nil {
		return err
	}

	// fmt.Printf("SAVING FILE:\n%s\n", string(out))
	// Stage the temp in .sesam/tmp (same as the rest of sesam) so it never
	// lands in the worktree; Save ensures the directory exists.
	return renameio.WriteFile(src.Path, []byte(out), 0o644,
		renameio.WithRoot(c.root), renameio.WithTempDir(core.SesamTmpDir()))
}

////////////////////
// AST NAVIGATION //
////////////////////

// ownSecrets returns the secrets declared in src. A file with no secrets: key
// at all yields no secrets and no error - Load already requires the key on anything it
// loaded, so this is only ever reached for a legitimately empty file.
func ownSecrets(src *FileSource) ([]Secret, error) {
	seq, err := secretsNode(src.RootNode)
	if err != nil {
		return nil, nil //nolint:nilerr
	}

	dec, err := decoderWithAnchors(src)
	if err != nil {
		return nil, err
	}

	var out []Secret
	for _, item := range seq.Values {
		m, ok := item.(*ast.MappingNode)
		if !ok {
			continue
		}
		var s Secret
		if err := dec.DecodeFromNode(m, &s); err != nil {
			return nil, fmt.Errorf("%s: decoding secret: %w", src.Path, err)
		}
		out = append(out, s)
	}
	return out, nil
}

func usersNode(root ast.Node) (*ast.SequenceNode, error) {
	mv, err := findRootValue(root, "users")
	if err != nil {
		return nil, err
	}

	seq, ok := mv.Value.(*ast.SequenceNode)
	if !ok {
		return nil, fmt.Errorf("expected sequence under users, got %T", mv.Value)
	}

	return seq, nil
}

// groupsNode returns the *ast.MappingNode at the root's groups: key. goccy
// parses a groups: block as a mapping node even when it holds a single group.
func groupsNode(root ast.Node) (*ast.MappingNode, error) {
	mv, err := findRootValue(root, "groups")
	if err != nil {
		return nil, err
	}

	m, ok := mv.Value.(*ast.MappingNode)
	if !ok {
		return nil, fmt.Errorf("expected mapping under groups, got %T", mv.Value)
	}

	return m, nil
}

// secretsNode returns the *ast.SequenceNode at the root's secrets: key, or an
// error if the structure doesn't match.
func secretsNode(root ast.Node) (*ast.SequenceNode, error) {
	mv, err := findRootValue(root, "secrets")
	if err != nil {
		return nil, err
	}

	seq, ok := mv.Value.(*ast.SequenceNode)
	if !ok {
		return nil, fmt.Errorf("expected sequence under secrets, got %T", mv.Value)
	}

	return seq, nil
}

// findMappingValue returns the child key/value pair of m whose key matches, or
// nil when absent.
func findMappingValue(m *ast.MappingNode, key string) *ast.MappingValueNode {
	for _, mv := range m.Values {
		if mv.Key.GetToken().Value == key {
			return mv
		}
	}

	return nil
}

// removeMappingValue deletes the key/value pair for `key` from m, returning
// true if it was present.
func removeMappingValue(m *ast.MappingNode, key string) bool {
	for i, mv := range m.Values {
		if mv.Key.GetToken().Value == key {
			m.Values = append(m.Values[:i], m.Values[i+1:]...)
			return true
		}
	}

	return false
}

// findRootValue returns the top-level MappingValueNode whose key matches, or an
// error if absent. A file whose only top-level key is e.g. `secrets:` (a
// typical sub-file) can parse to a single *ast.MappingValueNode rather than an
// *ast.MappingNode, so both shapes are handled.
func findRootValue(root ast.Node, key string) (*ast.MappingValueNode, error) {
	for _, mv := range rootMappingValues(root) {
		if mv.Key.GetToken().Value == key {
			return mv, nil
		}
	}

	return nil, fmt.Errorf("no %s: key in root", key)
}

// rootMappingValues returns the top-level key/value pairs of a YAML document
// root, normalizing the single-key case (*ast.MappingValueNode) and the
// multi-key case (*ast.MappingNode) into one slice. Returns nil for any other
// node type.
func rootMappingValues(root ast.Node) []*ast.MappingValueNode {
	switch n := root.(type) {
	case *ast.MappingNode:
		return n.Values
	case *ast.MappingValueNode:
		return []*ast.MappingValueNode{n}
	default:
		return nil
	}
}

//////////////////
// AST MUTATION //
//////////////////

// appendSecretsItems appends the given secret items to src's secrets
// sequence. It creates the file's root and/or its secrets: key when missing, so
// it works uniformly for an existing file and a brand-new in-memory one.
func appendSecretsItems(src *FileSource, items []Secret) error {
	if len(items) == 0 {
		return nil
	}

	// A brand-new file: build the whole document from the items.
	if src.RootNode == nil {
		root, err := marshalBody(map[string][]Secret{"secrets": items})
		if err != nil {
			return err
		}
		src.RootNode = root
		return nil
	}

	seq, err := secretsNode(src.RootNode)
	if err != nil {
		// Root exists but has no usable secrets: sequence — add the key.
		return appendRootKey(src, map[string][]Secret{"secrets": items})
	}

	// An empty secrets list is written as the flow node `secrets: []`, which
	// cannot absorb block items: Merge would splice them into the flow node and
	// render invalid YAML ("secrets: [   path: a.txt]"). Swap the whole value
	// for a fresh block sequence instead.
	if len(seq.Values) == 0 {
		mv, err := findRootValue(src.RootNode, "secrets")
		if err != nil {
			return err
		}

		return replaceValue(mv, map[string][]Secret{"secrets": items})
	}

	if err := blockRootList[Secret](src, "secrets"); err != nil {
		return err
	}
	if seq, err = secretsNode(src.RootNode); err != nil {
		return err
	}

	newSeq, err := marshalSeq(items)
	if err != nil {
		return err
	}

	// SequenceNode.Merge aligns the new subtree's columns to the existing
	// sequence's indentation and appends its values.
	seq.Merge(newSeq)
	return nil
}

// blockRootList rewrites the list under root key `key` in block style when it,
// or one of its items, is written in flow style (`[...]`, `{...}`): block
// items merged into those render invalid YAML. Comments inside it are lost.
func blockRootList[T any](src *FileSource, key string) error {
	mv, err := findRootValue(src.RootNode, key)
	if err != nil {
		return err
	}

	seq, ok := mv.Value.(*ast.SequenceNode)
	if !ok || len(seq.Values) == 0 || !hasFlowStyle(seq) {
		return nil
	}

	var items []T
	if err := yaml.NodeToValue(seq, &items); err != nil {
		return fmt.Errorf("%s: decoding %s: %w", src.Path, key, err)
	}

	return replaceValue(mv, map[string][]T{key: items})
}

// blockGroups is blockRootList for the groups: mapping. It returns the
// (possibly new) mapping node.
func blockGroups(src *FileSource) (*ast.MappingNode, error) {
	groups, err := groupsNode(src.RootNode)
	if err != nil || !groups.IsFlowStyle {
		return groups, err
	}

	var decoded map[string][]string
	if err := yaml.NodeToValue(groups, &decoded); err != nil {
		return nil, fmt.Errorf("%s: decoding groups: %w", src.Path, err)
	}

	mv, err := findRootValue(src.RootNode, "groups")
	if err != nil {
		return nil, err
	}
	if err := replaceValue(mv, map[string]map[string][]string{"groups": decoded}); err != nil {
		return nil, err
	}

	return groupsNode(src.RootNode)
}

func hasFlowStyle(seq *ast.SequenceNode) bool {
	if seq.IsFlowStyle {
		return true
	}

	return slices.ContainsFunc(seq.Values, func(n ast.Node) bool {
		m, ok := n.(*ast.MappingNode)
		return ok && m.IsFlowStyle
	})
}

// replaceValue swaps the value of a mapping key for a freshly marshaled one,
// aligning it to the key's column.
//
// MappingValueNode.Replace aligns to the *old value's* column, which is wrong
// when that value sat on the same line as its key (`secrets: []`): the
// replacement would be indented to wherever the "[]" started. v is marshaled as
// a whole mapping so the new value arrives already laid out for a key at
// column one.
func replaceValue(mv *ast.MappingValueNode, v any) error {
	body, err := marshalBody(v)
	if err != nil {
		return err
	}

	fresh := rootMappingValues(body)
	if len(fresh) != 1 {
		return fmt.Errorf("expected a single root key, got %d", len(fresh))
	}

	value := fresh[0].Value
	value.AddColumn(mv.GetToken().Position.Column - fresh[0].GetToken().Position.Column)
	mv.Value = value

	return nil
}

// appendRootKey adds the top-level key(s) in v to src's root mapping, aligning
// columns via MappingNode.Merge. A single-key root (*ast.MappingValueNode) is
// normalized to a mapping first. Used to create a secrets:/users:/groups:
// section that did not exist on disk.
func appendRootKey(src *FileSource, v any) error {
	// A file that only exists in memory has no document yet: build it from v,
	// the way appendSecretsItems does for a brand-new file.
	if src.RootNode == nil {
		root, err := marshalBody(v)
		if err != nil {
			return err
		}

		src.RootNode = root
		return nil
	}

	rootMN, ok := src.RootNode.(*ast.MappingNode)
	if !ok {
		mv, ok := src.RootNode.(*ast.MappingValueNode)
		if !ok {
			return fmt.Errorf("%s: root is not a mapping (got %T)", src.Path, src.RootNode)
		}
		rootMN = ast.Mapping(mv.GetToken(), false, mv)
		src.RootNode = rootMN
	}

	mn, err := marshalMapping(v)
	if err != nil {
		return err
	}

	rootMN.Merge(mn)
	return nil
}

// addMissingMembers appends to seq any member not already present.
func addMissingMembers(seq *ast.SequenceNode, members []string) error {
	present := make(map[string]bool, len(seq.Values))
	for _, v := range seq.Values {
		present[v.GetToken().Value] = true
	}

	var missing []string
	for _, m := range members {
		if !present[m] {
			missing = append(missing, m)
		}
	}

	if len(missing) == 0 {
		return nil
	}

	newSeq, err := marshalSeq(missing)
	if err != nil {
		return err
	}

	seq.Merge(newSeq)
	return nil
}

// removeSeqValue removes Values[i] from seq together with the head comment that
// belongs to it. goccy attaches the first item's head comment to the sequence
// node itself (not to ValueHeadComments[0]); every other item's head comment
// lives in ValueHeadComments[i]. Handling index 0 specially keeps a removed
// item's comment from being inherited by whichever item shifts into its slot.
func removeSeqValue(seq *ast.SequenceNode, i int) {
	if i < 0 || i >= len(seq.Values) {
		return
	}

	seq.Values = slices.Delete(seq.Values, i, i+1)

	vhc := seq.ValueHeadComments
	if i == 0 {
		// The new first item's head comment (old index 1) must move onto the
		// sequence; the removed item's comment lived there and is dropped.
		var promoted *ast.CommentGroupNode
		if len(vhc) > 1 {
			promoted = vhc[1]
		}
		seq.Comment = promoted

		if len(vhc) > 0 {
			seq.ValueHeadComments = slices.Delete(vhc, 0, 1)
		}
		if len(seq.ValueHeadComments) > 0 {
			// Its comment now lives on seq.Comment; clear the slot so it is not
			// rendered twice.
			seq.ValueHeadComments[0] = nil
		}
		return
	}

	if i < len(vhc) {
		seq.ValueHeadComments = slices.Delete(vhc, i, i+1)
	}
}

///////////////////
// AST MARSHALING //
///////////////////

// marshalSeq marshals v (a slice) to YAML and reparses it into an
// *ast.SequenceNode suitable for SequenceNode.Merge, which aligns the new
// subtree's columns to the target before appending.
func marshalSeq(v any) (*ast.SequenceNode, error) {
	body, err := marshalBody(v)
	if err != nil {
		return nil, err
	}

	seq, ok := body.(*ast.SequenceNode)
	if !ok {
		return nil, fmt.Errorf("expected sequence, got %T", body)
	}

	return seq, nil
}

// marshalMapping marshals v (a map) to YAML and reparses it into an
// *ast.MappingNode suitable for MappingNode.Merge.
func marshalMapping(v any) (*ast.MappingNode, error) {
	body, err := marshalBody(v)
	if err != nil {
		return nil, err
	}

	m, ok := body.(*ast.MappingNode)
	if !ok {
		return nil, fmt.Errorf("expected mapping, got %T", body)
	}

	return m, nil
}

// marshalBody marshals v to YAML and reparses it into an AST node.
func marshalBody(v any) (ast.Node, error) {
	bs, err := yaml.MarshalWithOptions(v, yaml.IndentSequence(true))
	if err != nil {
		return nil, err
	}

	file, err := parser.ParseBytes(bs, parser.ParseComments)
	if err != nil {
		return nil, err
	}

	if len(file.Docs) == 0 {
		return nil, fmt.Errorf("empty marshal output")
	}

	return file.Docs[0].Body, nil
}
