package commands

import (
	"encoding/json"
	"testing"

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
	// cwd is outside this sesam dir, so paths are shown sesam-relative.
	sesamDir := t.TempDir()

	tests := []struct {
		name     string
		dropped  []core.AuditEntrySigned
		resealed []string
		want     []string
	}{
		{
			name:    "tell is undone by a kill",
			dropped: []core.AuditEntrySigned{entry(t, 4, core.OpUserTell, core.DetailUserTell{User: "bob", Groups: []string{"dev"}})},
			want:    []string{"sesam kill --user bob"},
		},
		{
			name:    "kill needs the old key and groups",
			dropped: []core.AuditEntrySigned{entry(t, 4, core.OpUserKill, core.DetailUserKill{User: "bob"})},
			want:    []string{"sesam tell --user bob --recipient <key> --group <groups>   # as before, see `sesam log`"},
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
				"sesam user add-recipient --user bob --recipient age1xyz",
				"sesam user remove-recipient --user bob --recipient 'ssh-ed25519 AAAA'",
			},
		},
		{
			name:    "secret add is undone by rm",
			dropped: []core.AuditEntrySigned{entry(t, 4, core.OpSecretAdd, core.DetailSecretAdd{RevealedPath: "db/pass word"})},
			want:    []string{"sesam rm 'db/pass word'"},
		},
		{
			name:    "secret remove restores the plaintext from before",
			dropped: []core.AuditEntrySigned{entry(t, 4, core.OpSecretRemove, core.DetailSecretRemove{RevealedPath: "db/pass"})},
			want: []string{
				"git show --textconv 'abc^:sub/.sesam/objects/db/pass.sesam' > db/pass",
				"sesam add db/pass --group <groups>   # as before, see `sesam log`",
			},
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
			dropped: []core.AuditEntrySigned{
				entry(t, 4, core.OpUserTell, core.DetailUserTell{User: "bob"}),
				entry(t, 5, core.OpSeal, core.DetailSeal{FilesSealed: 1}),
				entry(t, 6, core.OpSecretAdd, core.DetailSecretAdd{RevealedPath: "s"}),
				entry(t, 7, core.OpSeal, core.DetailSeal{FilesSealed: 2}),
			},
			want: []string{
				"sesam rm s",
				"sesam kill --user bob",
				"# only if abc changed the content of a secret, restore and seal it:",
				"git show --textconv 'abc^:sub/.sesam/objects/<path>.sesam' > '<path>' && sesam seal <path>",
			},
		},
		{
			name:     "seal names the secrets git saw re-sealed",
			dropped:  []core.AuditEntrySigned{entry(t, 4, core.OpSeal, core.DetailSeal{FilesSealed: 2})},
			resealed: []string{"db/pass", "api key"},
			want: []string{
				"# abc re-sealed these secrets; restore and seal those whose content it changed:",
				"git show --textconv 'abc^:sub/.sesam/objects/db/pass.sesam' > db/pass && sesam seal db/pass",
				"git show --textconv 'abc^:sub/.sesam/objects/api key.sesam' > 'api key' && sesam seal 'api key'",
			},
		},
		{
			name: "seal of only added secrets needs nothing",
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
			require.Equal(t, tt.want, undoCommands(sesamDir, "sub/.sesam", "abc", tt.dropped, tt.resealed))
		})
	}
}

func TestRevertHints(t *testing.T) {
	dropped := []core.AuditEntrySigned{entry(t, 4, core.OpUserTell, core.DetailUserTell{User: "bob", Groups: []string{"dev"}})}
	restore := "  git checkout HEAD -- :/.sesam ':(top,glob)**/sesam.yml'"
	add := "  git add :/.sesam ':(top,glob)**/sesam.yml'"

	tests := []struct {
		name  string
		state revertState
		want  []string
	}{
		{
			name:  "staged finishes the revert",
			state: revertStaged,
			want: []string{
				"abc recorded:",
				"  #4 + told bob into dev",
				"To undo abc, take the vault back from HEAD and record the inverse with sesam:",
				"",
				restore,
				"  sesam kill --user bob",
				add,
				"  git revert --continue",
			},
		},
		{
			name:  "committed redoes the revert commit",
			state: revertCommitted,
			want: []string{
				"abc recorded:",
				"  #4 + told bob into dev",
				"To undo abc, redo the revert commit on the vault from before it and record the inverse with sesam:",
				"",
				"  git reset --soft HEAD^",
				restore,
				"  sesam kill --user bob",
				add,
				"  git commit -C ORIG_HEAD",
				"",
				"This rewrites history: if the revert was pushed already, you will have to force-push.",
			},
		},
		{
			name:  "unknown names both endings",
			state: revertUnknown,
			want: []string{
				"abc recorded:",
				"  #4 + told bob into dev",
				"To undo abc, once git is done take the vault back from before the revert and record the inverse with sesam:",
				"",
				"  git reset --soft HEAD^   # only if git committed the revert, i.e. without --no-commit",
				restore,
				"  sesam kill --user bob",
				add,
				"  git commit -C ORIG_HEAD   # or `git revert --continue` after --no-commit",
				"",
				"This rewrites history: if the revert was pushed already, you will have to force-push.",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, revertHints(t.TempDir(), ".sesam", "abc", tt.state, dropped, nil))
		})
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
