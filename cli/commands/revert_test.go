package commands

import (
	"encoding/json"
	"os/exec"
	"slices"
	"strings"
	"testing"

	"filippo.io/age"

	"github.com/stretchr/testify/require"
	"opensesam.org/sesam/core"
)

// entry builds an audit entry the way one is read from disk: operation and
// detail JSON, decoded afterwards.
func entry(t *testing.T, seq uint64, op core.Operation, detail any) core.AuditEntrySigned {
	t.Helper()

	raw, err := json.Marshal(detail)
	require.NoError(t, err)

	e := core.AuditEntrySigned{AuditEntry: core.AuditEntry{SeqID: seq, Operation: op, Detail: raw}}
	require.NoError(t, e.DecodeDetail())
	return e
}

func TestUndoCommands(t *testing.T) {
	id, err := age.GenerateX25519Identity()
	require.NoError(t, err)
	recp, err := core.ParseRecipient(id.Recipient().String(), nil)
	require.NoError(t, err)

	// What the log held before the dropped entries.
	before := &core.VerifiedState{BaseState: core.BaseState[core.VerifiedUser]{
		Users: []core.VerifiedUser{{
			Membership: core.Membership{Name: "bob", Groups: []string{"admin", "dev ops"}},
			Recps:      core.Recipients{recp},
		}},
		Secrets: []core.SecretAccess{
			{RevealedPath: "db/pass", AccessGroups: []string{"admin", "dev"}},
			{RevealedPath: "root", AccessGroups: []string{"admin"}},
		},
	}}

	tests := []struct {
		name         string
		rev          string
		dropped      []core.AuditEntrySigned
		before       bool
		resealed     []string
		laterCommits bool
		want         []string
	}{
		{
			name:    "tell is undone by a kick",
			dropped: []core.AuditEntrySigned{entry(t, 4, core.OpUserTell, core.DetailUserTell{User: "bob", Groups: []string{"dev"}})},
			want:    []string{"sesam kick bob"},
		},
		{
			name:    "kill tells again with the old keys and groups",
			dropped: []core.AuditEntrySigned{entry(t, 4, core.OpUserKill, core.DetailUserKill{User: "bob"})},
			before:  true,
			want:    []string{"sesam tell bob --recipient " + id.Recipient().String() + " --group admin --group 'dev ops'"},
		},
		{
			name:    "kill without the old state is left to fill in",
			dropped: []core.AuditEntrySigned{entry(t, 4, core.OpUserKill, core.DetailUserKill{User: "bob"})},
			want:    []string{"# sesam tell bob --recipient KEY --group GROUP   (fill in as before, see sesam log)"},
		},
		{
			name:    "group change goes back",
			dropped: []core.AuditEntrySigned{entry(t, 4, core.OpUserChangeGroups, core.DetailUserChangeGroups{User: "bob", NewGroups: []string{"x"}})},
			before:  true,
			want:    []string{"sesam tell bob --group admin --group 'dev ops'"},
		},
		{
			name:    "rename goes back",
			dropped: []core.AuditEntrySigned{entry(t, 4, core.OpUserRename, core.DetailUserRename{OldName: "bob", NewName: "robert"})},
			want:    []string{"sesam user rename robert bob"},
		},
		{
			name: "recipients swap and are quoted",
			dropped: []core.AuditEntrySigned{
				entry(t, 4, core.OpUserAddRecipients, core.DetailUserAddRecipients{User: "bob", PubKeys: []core.UserPubKey{{Key: "ssh-ed25519 AAAA"}}}),
				entry(t, 5, core.OpUserRmRecipients, core.DetailUserRmRecipients{User: "bob", PubKeys: []core.UserPubKey{{Key: "age1xyz"}}}),
			},
			want: []string{
				"sesam tell bob --recipient age1xyz",
				"sesam user remove-recipient bob --recipient 'ssh-ed25519 AAAA'",
			},
		},
		{
			name:    "secret add is undone by rm",
			dropped: []core.AuditEntrySigned{entry(t, 4, core.OpSecretAdd, core.DetailSecretAdd{RevealedPath: "db/pass word"})},
			want:    []string{"sesam rm 'db/pass word'"},
		},
		{
			name:    "secret remove restores the plaintext and access from before",
			rev:     "abc",
			dropped: []core.AuditEntrySigned{entry(t, 4, core.OpSecretRemove, core.DetailSecretRemove{RevealedPath: "db/pass"})},
			before:  true,
			want: []string{
				"git show --textconv 'abc^:sub/.sesam/objects/db/pass.sesam' > db/pass",
				"sesam add db/pass --group dev",
			},
		},
		{
			name:    "secret remove of an unknown commit is left to do by hand",
			dropped: []core.AuditEntrySigned{entry(t, 4, core.OpSecretRemove, core.DetailSecretRemove{RevealedPath: "db/pass"})},
			want:    []string{"# restore db/pass from the reverted commit's parent and `sesam add` it"},
		},
		{
			name:    "access change goes back",
			dropped: []core.AuditEntrySigned{entry(t, 4, core.OpSecretChangeAccess, core.DetailSecretChangeAccess{RevealedPath: "db/pass", AccessGroups: []string{"x"}})},
			before:  true,
			want:    []string{"sesam add db/pass --group dev"},
		},
		{
			name:    "admin is named only when it is the only group",
			dropped: []core.AuditEntrySigned{entry(t, 4, core.OpSecretChangeAccess, core.DetailSecretChangeAccess{RevealedPath: "root", AccessGroups: []string{"x"}})},
			before:  true,
			want:    []string{"sesam add root --group admin"},
		},
		{
			name:    "move goes back",
			dropped: []core.AuditEntrySigned{entry(t, 4, core.OpSecretMove, core.DetailSecretMove{OldRevealedPath: "a", NewRevealedPath: "b"})},
			want:    []string{"sesam mv b a"},
		},
		{
			name:    "signing key rotation is not rolled back",
			dropped: []core.AuditEntrySigned{entry(t, 4, core.OpUserRegenerateSignKey, core.DetailUserRegenerateSignKey{User: "bob"})},
			want:    []string{"# signing key of bob: nothing to undo, it is never rolled back"},
		},
		{
			name: "newest first, seal hint once at the end",
			rev:  "abc",
			dropped: []core.AuditEntrySigned{
				entry(t, 4, core.OpUserTell, core.DetailUserTell{User: "bob"}),
				entry(t, 5, core.OpSeal, core.DetailSeal{FilesSealed: 1}),
				entry(t, 6, core.OpSecretAdd, core.DetailSecretAdd{RevealedPath: "s"}),
				entry(t, 7, core.OpSeal, core.DetailSeal{FilesSealed: 2}),
			},
			want: []string{
				"sesam rm s",
				"sesam kick bob",
				"# if the reverted commit changed the content of a secret, restore it from its parent and `sesam seal` it",
			},
		},
		{
			name:     "seal names the secrets git saw re-sealed",
			rev:      "abc",
			dropped:  []core.AuditEntrySigned{entry(t, 4, core.OpSeal, core.DetailSeal{FilesSealed: 2})},
			resealed: []string{"db/pass", "api key"},
			want: []string{
				"# abc re-sealed these secrets; this restores their content from before it:",
				"git show --textconv 'abc^:sub/.sesam/objects/db/pass.sesam' > db/pass && sesam seal db/pass",
				"git show --textconv 'abc^:sub/.sesam/objects/api key.sesam' > 'api key' && sesam seal 'api key'",
			},
		},
		{
			name:         "seal of an older commit is left to pick",
			rev:          "abc",
			dropped:      []core.AuditEntrySigned{entry(t, 4, core.OpSeal, core.DetailSeal{FilesSealed: 1})},
			resealed:     []string{"db/pass"},
			laterCommits: true,
			want: []string{
				"# abc re-sealed these secrets; restore those whose content it changed, unless a later commit changed it again:",
				"# git show --textconv 'abc^:sub/.sesam/objects/db/pass.sesam' > db/pass && sesam seal db/pass",
			},
		},
		{
			name: "seal of only added secrets needs nothing",
			rev:  "abc",
			dropped: []core.AuditEntrySigned{
				entry(t, 4, core.OpSecretAdd, core.DetailSecretAdd{RevealedPath: "s"}),
				entry(t, 5, core.OpSeal, core.DetailSeal{FilesSealed: 1}),
			},
			resealed: []string{},
			want:     []string{"sesam rm s"},
		},
		{
			name:    "an undecodable entry is skipped",
			dropped: []core.AuditEntrySigned{{AuditEntry: core.AuditEntry{SeqID: 4, Operation: "future.op"}}},
			want:    nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := undoRecipe{sesamPath: "sub/.sesam", rev: tt.rev, dropped: tt.dropped, resealed: tt.resealed, laterCommits: tt.laterCommits}
			if tt.before {
				r.before = make([]*core.VerifiedState, len(tt.dropped))
				for i := range r.before {
					r.before[i] = before
				}
			}

			got := r.undoCommands()
			require.Equal(t, tt.want, got)
			requireShellSyntax(t, got)
		})
	}
}

func TestRevertHints(t *testing.T) {
	dropped := []core.AuditEntrySigned{entry(t, 4, core.OpUserTell, core.DetailUserTell{User: "bob", Groups: []string{"dev"}})}
	cd := `cd "$(git rev-parse --show-toplevel)"`
	restore := "git checkout HEAD -- :/.sesam ':(top,glob)**/sesam.yml'"
	add := "git add :/.sesam ':(top,glob)**/sesam.yml'"
	recorded := prose("abc recorded:", "  #4 + told bob into dev")
	pushed := prose("This rewrites history: if the revert was pushed already, you will have to force-push.")

	tests := []struct {
		name  string
		state revertState
		want  []hintLine
	}{
		{
			name:  "staged finishes the revert",
			state: revertStaged,
			want: slices.Concat(recorded,
				prose("To undo abc, take the vault back from HEAD and record the inverse with sesam:"),
				cmds(cd, restore, "sesam kick bob", add, "git revert --continue"),
			),
		},
		{
			name:  "committed redoes the revert commit",
			state: revertCommitted,
			want: slices.Concat(recorded,
				prose("To undo abc, redo the revert commit on the vault from before it and record the inverse with sesam:"),
				cmds("git reset --soft HEAD^", cd, restore, "sesam kick bob", add, "git commit -C ORIG_HEAD"),
				pushed,
			),
		},
		{
			name:  "unknown gives one block per ending",
			state: revertUnknown,
			want: slices.Concat(recorded,
				prose("To undo abc, once git is done take the vault back from before the revert and record the inverse with sesam.",
					"If git committed the revert:"),
				cmds("git reset --soft HEAD^", cd, restore, "sesam kick bob", add, "git commit -C ORIG_HEAD"),
				prose("With --no-commit, finish the revert instead:"),
				cmds(cd, restore, "sesam kick bob", add, "git revert --continue"),
				pushed,
			),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := undoRecipe{sesamPath: ".sesam", rev: "abc", dropped: dropped}
			require.Equal(t, tt.want, r.hints(tt.state))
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
