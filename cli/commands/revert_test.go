package commands

import (
	"os/exec"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestRevertNote(t *testing.T) {
	intro := prose(
		"This `git revert` drops entries from sesam's audit log, which may only grow.",
		"Verification fails until you undo the commit with sesam instead:",
	)
	cd := `cd "$(git rev-parse --show-toplevel)"`
	diff := prose("sesam.yml is reverted already: `sesam config diff` shows what `sesam apply` will record.")
	changed := prose("Content abc changed is not reverted: restore it first with `git show --textconv 'abc^:.sesam/objects/<path>.sesam' > <path>`.")
	record := slices.Concat(prose("Then record the inverse:"), cmds("sesam apply", "sesam seal", "git add :/.sesam ':(top,glob)**/sesam.yml'"))

	tests := []struct {
		name      string
		sesamPath string
		rev       string
		state     revertState
		removed   []string
		want      []hintLine
	}{
		{
			name:      "staged finishes the revert",
			sesamPath: ".sesam",
			rev:       "abc",
			state:     revertStaged,
			removed:   []string{},
			want: slices.Concat(intro,
				cmds(cd, "git checkout --no-overlay HEAD -- :/.sesam"),
				diff, changed, record,
				prose("and finish with `git revert --continue`."),
			),
		},
		{
			name:      "committed names the removed secrets",
			sesamPath: ".sesam",
			rev:       "abc",
			state:     revertCommitted,
			removed:   []string{"db/pass", "my pw"},
			want: slices.Concat(intro,
				cmds(cd, "git reset --soft HEAD^", "git checkout --no-overlay HEAD -- :/.sesam"),
				diff,
				prose("abc removed these secrets, which come back empty. Restore their content first:"),
				cmds(
					"git show --textconv 'abc^:.sesam/objects/db/pass.sesam' > db/pass",
					"git show --textconv 'abc^:.sesam/objects/my pw.sesam' > 'my pw'",
				),
				changed, record,
				prose("and commit again with `git commit -C ORIG_HEAD`."),
			),
		},
		{
			name:      "unknown leaves the reset commented out",
			sesamPath: ".sesam",
			rev:       "abc",
			state:     revertUnknown,
			removed:   []string{},
			want: slices.Concat(intro,
				cmds(cd, "# git reset --soft HEAD^   (only if git committed the revert)", "git checkout --no-overlay HEAD -- :/.sesam"),
				prose(
					"git keeps sesam.yml as it is if a later commit changed it too: then undo abc's changes in it by hand,",
					"see `git show abc -- sesam.yml`. `sesam config diff` shows what `sesam apply` will record.",
				),
				changed, record,
				prose("and finish with `git revert --continue`, or `git commit -C ORIG_HEAD` after the reset."),
			),
		},
		{
			name:      "nested vault without a known commit",
			sesamPath: "infra/.sesam",
			state:     revertStaged,
			want: slices.Concat(intro,
				cmds(cd+"/infra", "git checkout --no-overlay HEAD -- :/infra/.sesam"),
				diff,
				prose(
					"Removed secrets come back empty and changed content is not reverted. Restore those first:",
					"`git show --textconv '<commit>^:infra/.sesam/objects/<path>.sesam' > <path>`.",
				),
				prose("Then record the inverse:"),
				cmds("sesam apply", "sesam seal", "git add :/infra/.sesam ':(top,glob)infra/**/sesam.yml'"),
				prose("and finish with `git revert --continue`."),
			),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := revertNote(tt.sesamPath, tt.rev, tt.state, tt.removed)
			require.Equal(t, tt.want, got)

			for _, l := range got {
				if l.cmd {
					requireShellSyntax(t, []string{l.text})
				}
			}
		})
	}
}

func TestWriteHints(t *testing.T) {
	lines := slices.Concat(prose("do this:"), cmds("a", "b"), prose("or that:"), cmds("c"))

	var b strings.Builder
	writeHints(&b, lines, func(l string) { b.WriteString("> " + l + "\n") })
	require.Equal(t, "> do this:\n\na\nb\n\n> or that:\n\nc\n\n", b.String())
}

func TestCdVaultCmd(t *testing.T) {
	tests := []struct {
		sesamPath string
		want      string
	}{
		{".sesam", `cd "$(git rev-parse --show-toplevel)"`},
		{"infra/secrets/.sesam", `cd "$(git rev-parse --show-toplevel)"/infra/secrets`},
		{"my vault/.sesam", `cd "$(git rev-parse --show-toplevel)"/'my vault'`},
	}

	for _, tt := range tests {
		t.Run(tt.sesamPath, func(t *testing.T) {
			require.Equal(t, tt.want, cdVaultCmd(tt.sesamPath))
			requireShellSyntax(t, []string{tt.want})
		})
	}
}

// requireShellSyntax checks that lines parse as shell commands.
func requireShellSyntax(t *testing.T, lines []string) {
	t.Helper()

	for _, l := range lines {
		out, err := exec.CommandContext(t.Context(), "sh", "-n", "-c", l).CombinedOutput()
		require.NoError(t, err, "%s: %s", l, out)
		require.NotContains(t, l, "<", "placeholder or redirection from a file: %s", l)
	}
}

func TestVaultPathspecs(t *testing.T) {
	tests := []struct {
		sesamPath string
		want      string
	}{
		{".sesam", ":/.sesam ':(top,glob)**/sesam.yml'"},
		{"infra/secrets/.sesam", ":/infra/secrets/.sesam ':(top,glob)infra/secrets/**/sesam.yml'"},
	}

	for _, tt := range tests {
		t.Run(tt.sesamPath, func(t *testing.T) {
			require.Equal(t, tt.want, vaultPathspecs(tt.sesamPath))
		})
	}
}

func TestShellQuote(t *testing.T) {
	tests := []struct {
		in, want string
	}{
		{"bob", "bob"},
		{"db/pass.txt", "db/pass.txt"},
		{"github:bob", "github:bob"},
		{"pass word", "'pass word'"},
		{"it's", `'it'\''s'`},
		{"a>b", "'a>b'"},
		{"$(rm -rf /)", "'$(rm -rf /)'"},
		{"", "''"},
	}

	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			require.Equal(t, tt.want, shellQuote(tt.in))
		})
	}
}
