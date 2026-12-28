package commands

import (
	"io"
	"testing"
	"time"

	"github.com/muesli/termenv"
	"github.com/stretchr/testify/require"
	"opensesam.org/sesam/core"
)

func TestShortPubKeys(t *testing.T) {
	tests := []struct {
		name string
		pubs []core.UserPubKey
		want string
	}{
		{
			name: "short spec passes through untouched",
			pubs: []core.UserPubKey{{Key: "github:bob"}},
			want: "github:bob",
		},
		{
			name: "several keys are joined",
			pubs: []core.UserPubKey{{Key: "github:bob"}, {Key: "github:alice"}},
			want: "github:bob, github:alice",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, shortPubKeys(tc.pubs, false))
		})
	}
}

// TestShortPubKeysDistinguishesSSHKeys regresses a 12-char cut printing two
// different SSH keys identically: ssh-ed25519's wire format repeats the
// algorithm name inside the base64 blob itself, so real keys share an exact
// 25-character prefix before their actual material begins.
func TestShortPubKeysDistinguishesSSHKeys(t *testing.T) {
	const header = "AAAAC3NzaC1lZDI1NTE5AAAAI" // shared by every ssh-ed25519 key
	key1 := "ssh-ed25519 " + header + "Abcdefghijklmnopqrstuvwxyz1234567890 user1@host"
	key2 := "ssh-ed25519 " + header + "Zyxwvutsrqponmlkjihgfedcba0987654321 user2@host"

	got1 := shortPubKeys([]core.UserPubKey{{Key: key1}}, false)
	got2 := shortPubKeys([]core.UserPubKey{{Key: key2}}, false)

	require.NotEqual(t, got1, got2, "two different SSH keys must not render identically")
}

func TestShortPubKeysFull(t *testing.T) {
	key := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAbcdefghijklmnopqrstuvwxyz1234567890 user@host"

	require.Equal(t, key, shortPubKeys([]core.UserPubKey{{Key: key}}, true), "full must not truncate")
}

// TestUserGroupsNeverFakesAdmin regresses groupsOrAdmin being shared between
// users and secrets: an empty access-group list legitimately means "admin
// only" for a secret, but a user's Groups is never legitimately empty, so
// rendering an empty one as "admin" would show a de-privileged user as if
// they had just been made an admin - the opposite of the truth.
func TestUserGroupsNeverFakesAdmin(t *testing.T) {
	require.Equal(t, "", userGroups(nil))
	require.Equal(t, "", userGroups([]string{}))
	require.Equal(t, "dev, ops", userGroups([]string{"dev", "ops"}))
}

func TestAccessGroupsOrAdmin(t *testing.T) {
	require.Equal(t, "admin", accessGroupsOrAdmin(nil))
	require.Equal(t, "admin", accessGroupsOrAdmin([]string{}))
	require.Equal(t, "admin, dev", accessGroupsOrAdmin([]string{"admin", "dev"}))
}

func TestLogDayLabel(t *testing.T) {
	berlin, err := time.LoadLocation("Europe/Berlin")
	require.NoError(t, err)

	// A Friday, five days after the DST switch on Sunday Oct 25.
	now := time.Date(2026, 10, 30, 9, 0, 0, 0, berlin)
	tests := []struct {
		name string
		t    time.Time
		want string
	}{
		{"earlier today", time.Date(2026, 10, 30, 0, 1, 0, 0, berlin), "Today"},
		{"late yesterday", time.Date(2026, 10, 29, 23, 59, 0, 0, berlin), "Yesterday"},
		{"weekday across DST", time.Date(2026, 10, 24, 12, 0, 0, 0, berlin), "Saturday"},
		{"a week ago", time.Date(2026, 10, 23, 12, 0, 0, 0, berlin), "Fri Oct 23"},
		{"earlier year", time.Date(2025, 11, 17, 12, 0, 0, 0, berlin), "Mon Nov 17 2025"},
		{"in the future", time.Date(2026, 11, 2, 12, 0, 0, 0, berlin), "Mon Nov 2"},
		// Stored in UTC, still yesterday in Berlin.
		{"utc entry", time.Date(2026, 10, 29, 22, 30, 0, 0, time.UTC), "Yesterday"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, logDayLabel(tc.t, now))
		})
	}
}

func TestSealDesc(t *testing.T) {
	tests := []struct {
		name string
		seal core.DetailSeal
		want string
	}{
		{"entry without counts", core.DetailSeal{FilesSealed: 58}, "sealed (58 secrets)"},
		{"single legacy secret", core.DetailSeal{FilesSealed: 1}, "sealed (1 secret)"},
		{"all three", core.DetailSeal{FilesSealed: 58, Sealed: 1, Kept: 42, NoAccess: 15}, "1 sealed, 42 kept as-is, 15 no access"},
		{"only kept", core.DetailSeal{FilesSealed: 3, Kept: 3}, "0 sealed, 3 kept as-is"},
		{"content changed", core.DetailSeal{FilesSealed: 3, Sealed: 2, Kept: 1, ContentChanged: []string{"a"}}, "2 sealed (1 content changed), 1 kept as-is"},
		{"only sealed", core.DetailSeal{FilesSealed: 2, Sealed: 2}, "2 sealed"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, sealDesc(&tc.seal))
		})
	}
}

func logEntry(op core.Operation, by string, at time.Time) *core.AuditEntrySigned {
	return &core.AuditEntrySigned{AuditEntry: core.AuditEntry{Operation: op, ChangedBy: by, Time: at}}
}

func TestSealFoldsInto(t *testing.T) {
	at := time.Date(2026, 12, 11, 9, 0, 0, 0, time.UTC)
	tests := []struct {
		name  string
		seal  *core.AuditEntrySigned
		older *core.AuditEntrySigned
		want  bool
	}{
		{"own change right before", logEntry(core.OpSeal, "alice", at), logEntry(core.OpSecretAdd, "alice", at), true},
		{"within the window", logEntry(core.OpSeal, "alice", at.Add(time.Minute)), logEntry(core.OpSecretAdd, "alice", at), true},
		{"too late", logEntry(core.OpSeal, "alice", at.Add(time.Minute+time.Second)), logEntry(core.OpSecretAdd, "alice", at), false},
		{"someone else's change", logEntry(core.OpSeal, "bob", at), logEntry(core.OpSecretAdd, "alice", at), false},
		{"seal after seal", logEntry(core.OpSeal, "alice", at), logEntry(core.OpSeal, "alice", at), false},
		{"not a seal", logEntry(core.OpSecretAdd, "alice", at), logEntry(core.OpSecretAdd, "alice", at), false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, sealFoldsInto(tc.seal, tc.older))
		})
	}
}

func TestLogAuthor(t *testing.T) {
	e := logEntry(core.OpSecretAdd, "alice", time.Time{})
	require.Equal(t, "alice", logAuthor(e))

	e.ChangedByBeforeMerge = "alice"
	require.Equal(t, "alice", logAuthor(e))

	e.ChangedByBeforeMerge = "bob"
	require.Equal(t, "bob (merged by alice)", logAuthor(e))
}

func TestRenderGroupedLog(t *testing.T) {
	out := termenv.NewOutput(io.Discard, termenv.WithProfile(termenv.Ascii))
	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	today := now.Add(-2 * time.Hour)
	yesterday := now.Add(-24 * time.Hour)

	merged := logEntry(core.OpSecretAdd, "alice", yesterday)
	merged.ChangedByBeforeMerge = "bob"

	// Newest first, as the log hands them out.
	entries := []*core.AuditEntrySigned{
		logEntry(core.OpSeal, "alice", today),
		logEntry(core.OpSecretAdd, "alice", today),
		logEntry(core.OpSeal, "bob", today.Add(-time.Hour)),
		merged,
		logEntry(core.OpSecretAdd, "alice", yesterday.Add(-time.Hour)),
	}
	for i, e := range entries {
		e.SeqID = uint64(len(entries) - i)
	}

	// Details are not decoded here, so every description reads "unknown".
	require.Equal(t, `Today · alice
    ?  10:00  unknown ✓

Today · bob
    ?  09:00  unknown

Yesterday · bob (merged by alice)
    ?  12:00  unknown

Yesterday · alice
    ?  11:00  unknown
`, renderGroupedLog(out, entries, false, now))

	full := renderGroupedLog(out, entries, true, now)
	require.Contains(t, full, "    #5  ?  10:00:00 Z  unknown\n    #4  ?  10:00:00 Z  unknown\n")
	require.NotContains(t, full, "✓")
}

func TestMergedInEntries(t *testing.T) {
	day := func(d int) time.Time { return time.Date(2026, 11, d, 12, 0, 0, 0, time.UTC) }

	// Newest first: a merge on the 6th appended two entries from the 3rd and
	// one from the 5th on top of the 5th.
	entries := []*core.AuditEntrySigned{
		logEntry(core.OpMerge, "bob", day(6)),
		logEntry(core.OpSecretAdd, "bob", day(3)),
		logEntry(core.OpSecretAdd, "bob", day(3)),
		logEntry(core.OpSecretAdd, "bob", day(5)),
		logEntry(core.OpSecretAdd, "bob", day(5).Add(-time.Hour)),
		logEntry(core.OpSecretAdd, "bob", day(4)),
	}
	require.Equal(t, []bool{false, true, true, false, false, false}, mergedInEntries(entries, time.UTC))
}

func TestRenderGroupedLogMergedIn(t *testing.T) {
	out := termenv.NewOutput(io.Discard, termenv.WithProfile(termenv.Ascii))
	now := time.Date(2026, 11, 9, 12, 0, 0, 0, time.UTC)

	carol := logEntry(core.OpSecretAdd, "bob", time.Date(2025, 10, 28, 16, 47, 0, 0, time.UTC))
	carol.ChangedByBeforeMerge = "carol"

	entries := []*core.AuditEntrySigned{
		logEntry(core.OpMerge, "bob", time.Date(2026, 11, 6, 8, 12, 0, 0, time.UTC)),
		logEntry(core.OpSecretAdd, "bob", time.Date(2026, 11, 3, 12, 14, 0, 0, time.UTC)),
		carol,
		logEntry(core.OpSecretAdd, "bob", time.Date(2026, 11, 5, 15, 43, 0, 0, time.UTC)),
	}

	require.Equal(t, `Friday · bob
    ?  08:12  unknown
    ?  Nov 3 12:14  unknown

Friday · carol (merged by bob)
    ?  2025 Oct 28 16:47  unknown

Thursday · bob
    ?  15:43  unknown
`, renderGroupedLog(out, entries, false, now))
}
