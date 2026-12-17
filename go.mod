module opensesam.org/sesam

go 1.27.5

require (
	filippo.io/age v1.3.2
	filippo.io/hpke v0.4.0
	filippo.io/mostly-harmless/vrf-r255 v0.0.0-20260605095812-d3620d7874c5
	filippo.io/torchwood v0.10.0
	github.com/Masterminds/semver/v3 v3.5.0
	github.com/chzyer/readline v1.5.1
	github.com/cpuguy83/go-md2man/v2 v2.0.7
	github.com/goccy/go-yaml v1.19.2
	github.com/gofrs/flock v0.13.1
	github.com/google/uuid v1.6.0
	github.com/gopasspw/clipboard v0.0.5-0.20260524141134-6b387ae5aa1a
	github.com/hdevalence/ed25519consensus v0.2.0
	github.com/jedib0t/go-pretty/v6 v6.8.3
	github.com/kballard/go-shellquote v0.0.0-20180428030007-95032a82bc51
	github.com/mattn/go-colorable v0.1.15
	github.com/muesli/termenv v0.16.0
	github.com/multiformats/go-multihash v0.2.3
	github.com/neilotoole/jsoncolor v0.9.1
	github.com/rogpeppe/go-internal v1.16.0
	github.com/sahib/renameio/v2 v2.1.0
	github.com/santhosh-tekuri/jsonschema/v6 v6.0.3
	github.com/stretchr/testify v1.12.1
	github.com/urfave/cli-docs/v3 v3.1.0
	github.com/urfave/cli/v3 v3.11.0
	github.com/zalando/go-keyring v0.2.8
	golang.org/x/crypto v0.58.1-0.20261009181718-2f1f834330b2
	golang.org/x/mod v0.41.0
	golang.org/x/sync v0.24.0
	golang.org/x/sys v0.49.0
	golang.org/x/term v0.47.0
	golang.org/x/text v0.43.0
	lukechampine.com/blake3 v1.4.1
)

require (
	filippo.io/edwards25519 v1.2.0 // indirect
	filippo.io/nistec v0.0.4 // indirect
	github.com/aymanbagabas/go-osc52/v2 v2.0.1 // indirect
	github.com/clipperhouse/uax29/v2 v2.7.0 // indirect
	github.com/danieljoos/wincred v1.2.3 // indirect
	github.com/godbus/dbus/v5 v5.2.2 // indirect
	github.com/gtank/ristretto255 v0.2.0 // indirect
	github.com/klauspost/cpuid/v2 v2.4.0 // indirect
	github.com/lucasb-eyer/go-colorful v1.4.1 // indirect
	github.com/mattn/go-isatty v0.0.24 // indirect
	github.com/mattn/go-runewidth v0.0.29 // indirect
	github.com/minio/sha256-simd v1.0.1 // indirect
	github.com/mr-tron/base58 v1.3.0 // indirect
	github.com/multiformats/go-varint v0.1.0 // indirect
	github.com/rivo/uniseg v0.4.7 // indirect
	github.com/russross/blackfriday/v2 v2.1.0 // indirect
	github.com/spaolacci/murmur3 v1.1.0 // indirect
	go.yaml.in/yaml/v3 v3.0.5 // indirect
	golang.org/x/tools v0.51.0 // indirect
)

// jsonschema compiles every draft's metaschemas in init(), ~3 ms in each sesam
// process. Drop this once santhosh-tekuri/jsonschema#283 (lazy compile) is
// released. While it is here, `go install opensesam.org/sesam@<tag>` fails.
// See the PR here: https://github.com/santhosh-tekuri/jsonschema/pull/283
replace github.com/santhosh-tekuri/jsonschema/v6 => github.com/ninadingole/jsonschema/v6 v6.0.0-20261011091533-2a28a82e6f89
