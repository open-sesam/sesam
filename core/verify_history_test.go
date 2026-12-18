package core

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// historyFixture is a sesam-initialized git repo with the init audit log committed,
// ready for further entries and commits to build out test histories.
//
// We use an on-disk tempdir (not memfs) because sesam's audit log writes go
// through the os package directly; a memory billy filesystem would never see them.
type historyFixture struct {
	SesamDir string
	Repo     *Git
	Admin    *testUser
	AuditLog *AuditLog
	Ids      Identities
}

func newHistoryFixture(t *testing.T) *historyFixture {
	t.Helper()
	sesamDir, repo := testGitRepo(t)
	admin := newTestUser(t, "admin")
	al := initAuditLog(t, sesamDir, admin)
	gitCommitAll(t, repo, "sesam init")

	return &historyFixture{
		SesamDir: sesamDir,
		Repo:     repo,
		Admin:    admin,
		AuditLog: al,
		Ids:      Identities{admin.Identity},
	}
}

// addSeal appends a placeholder seal entry to the open audit log.
func (f *historyFixture) addSeal(t *testing.T) {
	t.Helper()
	_, err := f.AuditLog.AddEntry(f.Admin.Signer, newAuditEntry(f.Admin.Name, &DetailSeal{
		RootHash:    "placeholder",
		FilesSealed: 0,
	}), nil)
	require.NoError(t, err)
}

// commit stages everything and creates a git commit.
func (f *historyFixture) commit(t *testing.T, msg string) {
	t.Helper()
	gitCommitAll(t, f.Repo, msg)
}

// stage stages everything without committing.
func (f *historyFixture) stage(t *testing.T) {
	t.Helper()
	testGit(t, f.Repo.Root(), "add", "-A")
}

// tellUser adds newUser via the UserManager. This rewrites the audit key
// envelope on log.jsonl line 1 to include newUser's recipient, so older
// commits (pre-tell) remain inaccessible to newUser.
func (f *historyFixture) tellUser(t *testing.T, newUser *testUser, groups []string) {
	t.Helper()

	kr := EmptyKeyring()
	state := &VerifiedState{auditLog: f.AuditLog, keyring: kr}
	require.NoError(t, verify(state))

	secMgr, err := BuildSecretManager(
		f.SesamDir, f.AuditLog.root, Identities{f.Admin.Identity}, f.Admin.Signer, kr, f.AuditLog, state,
		"",
	)
	require.NoError(t, err)

	um, err := BuildUserManager(f.AuditLog.root, f.Admin.Signer, f.AuditLog, state, secMgr)
	require.NoError(t, err)

	require.NoError(t, um.UserTell(
		context.Background(),
		newUser.Name,
		[]string{newUser.Recipient.String()},
		groups,
	))
}

// deleteLog removes log.jsonl from the worktree and stages the deletion.
// Closes the audit log first. Caller must commit afterwards.
func (f *historyFixture) deleteLog(t *testing.T) {
	t.Helper()
	require.NoError(t, f.AuditLog.Close())
	gitRemove(t, f.SesamDir, filepath.Join(".sesam", "audit", "log.jsonl"))
}

// plantForeignLog replaces log.jsonl with another vault's log, which f.Ids
// cannot decrypt. The returned func puts the original bytes back.
func (f *historyFixture) plantForeignLog(t *testing.T) func() {
	t.Helper()
	logPath := filepath.Join(f.SesamDir, ".sesam", "audit", "log.jsonl")
	orig, err := os.ReadFile(logPath)
	require.NoError(t, err)

	other := newHistoryFixture(t)
	foreign, err := os.ReadFile(filepath.Join(other.SesamDir, ".sesam", "audit", "log.jsonl"))
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(logPath, foreign, 0o600))

	return func() { require.NoError(t, os.WriteFile(logPath, orig, 0o600)) }
}

// truncateLog drops the last entry from log.jsonl on disk, simulating a
// truncation attack. Closes the audit log because the in-memory handle is
// no longer in sync with disk. Caller must commit afterwards.
func (f *historyFixture) truncateLog(t *testing.T) {
	t.Helper()
	require.NoError(t, f.AuditLog.Close())
	logPath := filepath.Join(f.SesamDir, ".sesam", "audit", "log.jsonl")
	data, err := os.ReadFile(logPath)
	require.NoError(t, err)

	// Format: "<key>\n<entry1>\n<entry2>\n...\n"
	// SplitAfter keeps the \n with each chunk; trailing empty string follows the final \n.
	lines := bytes.SplitAfter(data, []byte("\n"))
	require.GreaterOrEqual(t, len(lines), 4,
		"need at least key + 2 entries (and trailing empty) to drop one")
	truncated := bytes.Join(lines[:len(lines)-2], nil)
	require.NoError(t, os.WriteFile(logPath, truncated, 0o600))
}

// ---------- auditLogIsPrefix ----------

func TestAuditLogIsPrefix(t *testing.T) {
	mk := func(sigs ...string) *AuditLog {
		entries := make([]AuditEntrySigned, len(sigs))
		for i, s := range sigs {
			entries[i] = AuditEntrySigned{
				AuditEntry: AuditEntry{SeqID: uint64(i + 1)},
				Signature:  s,
			}
		}
		return &AuditLog{Entries: entries}
	}

	tests := []struct {
		name    string
		newLog  *AuditLog
		oldLog  *AuditLog
		wantErr string
	}{
		{"equal logs", mk("a", "b", "c"), mk("a", "b", "c"), ""},
		{"old is proper prefix", mk("a", "b", "c"), mk("a", "b"), ""},
		{"old has only init entry", mk("a", "b", "c"), mk("a"), ""},
		{"old longer than new", mk("a", "b"), mk("a", "b", "c"), "old audit log is bigger"},
		{"old differs at first", mk("a", "b", "c"), mk("a'"), "differ at index 0"},
		{"old differs in middle", mk("a", "b", "c"), mk("a", "b'"), "differ at index 1"},
		{"old differs at last", mk("a", "b", "c"), mk("a", "b", "c'"), "differ at index 2"},
		{"empty old", mk("a"), mk(), "completely empty"},
		{"empty new but non-empty old", mk(), mk("a"), "old audit log is bigger"},
		{"both empty", mk(), mk(), "completely empty"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := auditLogIsPrefix(tt.newLog, tt.oldLog)
			if tt.wantErr == "" {
				require.NoError(t, err)
			} else {
				require.ErrorContains(t, err, tt.wantErr)
			}
		})
	}
}

// ---------- auditLogCovers ----------

func TestAuditLogCovers(t *testing.T) {
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

	// e is an entry by alice; its name doubles as detail and signature.
	e := func(op Operation, name string, minute int) AuditEntrySigned {
		return AuditEntrySigned{
			AuditEntry: AuditEntry{
				Operation: op,
				ChangedBy: "alice",
				Detail:    []byte(`"` + name + `"`),
				Time:      t0.Add(time.Duration(minute) * time.Minute),
			},
			Signature: name,
		}
	}

	// resigned is what a merge makes of a theirs entry.
	resigned := func(x AuditEntrySigned) AuditEntrySigned {
		x.ChangedByBeforeMerge = x.ChangedBy
		x.ChangedBy = "merger"
		x.Signature += "'"
		return x
	}

	merge := func(name string, base uint64, tip *AuditEntrySigned, withHash bool, dropped int, res ...ConflictResolutionEntry) AuditEntrySigned {
		d := DetailMerge{BaseSeqID: base, TheirTipSeqID: tip.SeqID, Dropped: dropped, Resolutions: res}
		if withHash {
			d.TheirTipHash = tip.Hash()
		}

		detail, err := json.Marshal(d)
		require.NoError(t, err)

		x := e(OpMerge, name, 100)
		x.Detail = detail
		return x
	}

	// log numbers its entries the way a real log does.
	log := func(entries ...AuditEntrySigned) *AuditLog {
		for i := range entries {
			entries[i].SeqID = uint64(i + 1)
		}
		return &AuditLog{Entries: entries}
	}

	initE, a := e(OpInit, "init", 0), e(OpSecretAdd, "a", 1)
	f := e(OpUserTell, "f", 2)
	d1, d2, d3 := e(OpUserTell, "d1", 3), e(OpSeal, "d2", 4), e(OpUserKill, "d3", 5)
	d3.Detail = []byte(`{"user":"bob"}`)

	// develop: init a d1 d2 (d3). Copies, so seq ids are set per log.
	develop := log(initE, a, d1, d2)
	develop3 := log(initE, a, d1, d2, d3)
	tip, tip3 := develop.Entries[3], develop3.Entries[4]

	// olderKill does what d3 does, but is another entry.
	olderKill := e(OpUserKill, "d3", 9)
	olderKill.Signature = "older"
	olderKill.Detail = d3.Detail

	// forged has tip's seq id but other content.
	forged := tip
	forged.Signature = "forged"

	tests := []struct {
		name    string
		flags   InitExtensions
		newLog  *AuditLog
		oldLog  *AuditLog
		wantErr string
	}{
		{
			name:   "plain append",
			newLog: log(initE, a, d1, d2, f),
			oldLog: develop,
		},
		{
			name:   "branch merged develop, then squashed",
			newLog: log(initE, a, f, resigned(d1), merge("m", 2, &tip, true, 1)),
			oldLog: develop,
		},
		{
			name: "branch merged develop twice, then squashed",
			newLog: log(
				initE, a, f, resigned(d1), merge("m1", 2, &tip, true, 1),
				resigned(d3), merge("m2", 4, &tip3, true, 0),
			),
			oldLog: develop3,
		},
		{
			name:    "merge names another tip",
			newLog:  log(initE, a, f, resigned(d1), merge("m", 2, &develop.Entries[2], true, 1)),
			oldLog:  develop,
			wantErr: "differ at index 2",
		},
		{
			name:    "merge hash does not match the tip",
			newLog:  log(initE, a, f, resigned(d1), merge("m", 2, &forged, true, 1)),
			oldLog:  develop,
			wantErr: "differ at index 2",
		},
		{
			name:   "legacy merge, dropped seal accounted for",
			newLog: log(initE, a, f, resigned(d1), merge("m", 2, &tip, false, 1)),
			oldLog: develop,
		},
		{
			name:    "legacy merge rejected once disabled",
			flags:   InitExtensions{DisableLegacyMergeVerify: true},
			newLog:  log(initE, a, f, resigned(d1), merge("m", 2, &tip, false, 1)),
			oldLog:  develop,
			wantErr: "differ at index 2",
		},
		{
			name:   "hash-bound merge unaffected by the flag",
			flags:  InitExtensions{DisableLegacyMergeVerify: true},
			newLog: log(initE, a, f, resigned(d1), merge("m", 2, &tip, true, 1)),
			oldLog: develop,
		},
		{
			// e.g. a change_access that was already satisfied: deduped, not recorded.
			name:   "legacy merge left out a non-removal",
			newLog: log(initE, a, f, merge("m", 2, &tip, false, 1)),
			oldLog: develop,
		},
		{
			name:    "legacy merge lost a kill it did not record",
			newLog:  log(initE, a, d1, d2, f, merge("m", 4, &tip3, false, 1)),
			oldLog:  develop3,
			wantErr: "differ at index 4",
		},
		{
			name: "legacy merge recorded dropping another user's kill",
			newLog: log(initE, a, d1, d2, f, merge("m", 4, &tip3, false, 1, ConflictResolutionEntry{
				Operation: OpUserKill, Action: MergeDropped, ChangedByBeforeMerge: "alice", Target: "carol",
			})),
			oldLog:  develop3,
			wantErr: "differ at index 4",
		},
		{
			name: "legacy merge recorded dropping the kill",
			newLog: log(initE, a, d1, d2, f, merge("m", 4, &tip3, false, 1, ConflictResolutionEntry{
				Operation: OpUserKill, Action: MergeDropped, ChangedByBeforeMerge: "alice", Target: "bob",
			})),
			oldLog: develop3,
		},
		{
			// An equal kill may be an older one of a since re-told user.
			name:    "legacy merge cannot excuse a lost kill as dedupe",
			newLog:  log(initE, a, d1, d2, olderKill, merge("m", 4, &tip3, false, 1)),
			oldLog:  develop3,
			wantErr: "differ at index 4",
		},
		{
			name:    "no merge at all",
			newLog:  log(initE, a, f),
			oldLog:  develop,
			wantErr: "bigger",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := auditLogCovers(tt.flags, tt.newLog, tt.oldLog)
			if tt.wantErr == "" {
				require.NoError(t, err)
			} else {
				require.ErrorContains(t, err, tt.wantErr)
			}
		})
	}
}

// ---------- auditLogHistory ----------

func TestAuditLogHistory(t *testing.T) {
	tests := []struct {
		name      string
		setup     func(t *testing.T, f *historyFixture)
		fromRev   string
		ids       func(t *testing.T, f *historyFixture) Identities
		wantSnaps []int  // expected entry counts in yield order (newest-first), nil if expecting an error
		wantErr   string // substring; empty means no error
	}{
		{
			name:      "single init commit",
			setup:     func(t *testing.T, f *historyFixture) {},
			fromRev:   "HEAD",
			ids:       func(t *testing.T, f *historyFixture) Identities { return f.Ids },
			wantSnaps: []int{1},
		},
		{
			name: "two seals add to history",
			setup: func(t *testing.T, f *historyFixture) {
				f.addSeal(t)
				f.commit(t, "seal 1")
				f.addSeal(t)
				f.commit(t, "seal 2")
			},
			fromRev:   "HEAD",
			ids:       func(t *testing.T, f *historyFixture) Identities { return f.Ids },
			wantSnaps: []int{3, 2, 1},
		},
		{
			name:    "unresolvable revision",
			setup:   func(t *testing.T, f *historyFixture) {},
			fromRev: "does-not-exist",
			ids:     func(t *testing.T, f *historyFixture) Identities { return f.Ids },
			wantErr: "resolve revision",
		},
		{
			name: "non-matching identity is walked past",
			setup: func(t *testing.T, f *historyFixture) {
				f.addSeal(t)
				f.commit(t, "seal")
			},
			fromRev: "HEAD",
			ids: func(t *testing.T, f *historyFixture) Identities {
				// stranger is not a recipient of any audit log entry; loading
				// fails with age.NoIdentityMatchError, which the iterator yields
				// as a snapshot without Log and walks on.
				stranger := newTestUser(t, "stranger")
				return Identities{stranger.Identity}
			},
			wantSnaps: []int{-1, -1},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newHistoryFixture(t)
			tt.setup(t, f)

			iter, err := auditLogHistory(t.Context(), f.SesamDir, f.Repo, tt.ids(t, f), tt.fromRev, "", false, nil)
			if tt.wantErr != "" {
				require.Error(t, err)
				require.ErrorContains(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)

			var gotSnaps []int
			for snap, err := range iter {
				require.NoError(t, err)
				if snap.Log == nil {
					gotSnaps = append(gotSnaps, -1) // no access at this commit
					continue
				}
				gotSnaps = append(gotSnaps, len(snap.Log.Entries))
			}

			if len(tt.wantSnaps) == 0 {
				require.Empty(t, gotSnaps)
			} else {
				require.Equal(t, tt.wantSnaps, gotSnaps)
			}
		})
	}
}

// ---------- VerifyHistory ----------

// errOnly drops VerifyHistory's stoppedAt for tests that only check the error.
func errOnly(_ string, _ []string, err error) error { return err }

func TestVerifyHistory(t *testing.T) {
	tests := []struct {
		name           string
		setup          func(t *testing.T, f *historyFixture)
		wantErr        string // substring; empty means no error
		wantStopped    bool   // the walk ended at a log ids cannot read
		wantUnreadable int    // unreadable logs skipped between readable ones
		worktree       bool   // also check the log on disk
	}{
		{
			name:  "single init commit",
			setup: func(t *testing.T, f *historyFixture) {},
		},
		{
			name: "linear history with multiple commits",
			setup: func(t *testing.T, f *historyFixture) {
				f.addSeal(t)
				f.commit(t, "seal 1")
				f.addSeal(t)
				f.commit(t, "seal 2")
			},
		},
		{
			name: "truncation between commits is caught",
			setup: func(t *testing.T, f *historyFixture) {
				f.addSeal(t)
				f.commit(t, "added seal")
				f.truncateLog(t)
				f.commit(t, "tampered: drop last entry")
			},
			wantErr: "is not a prefix of commit",
		},
		{
			name: "staged log extending HEAD's passes",
			setup: func(t *testing.T, f *historyFixture) {
				f.addSeal(t)
				f.stage(t)
			},
		},
		{
			name: "staged log dropping HEAD's entries is caught",
			setup: func(t *testing.T, f *historyFixture) {
				f.addSeal(t)
				f.commit(t, "added seal")
				f.truncateLog(t)
				f.stage(t)
			},
			wantErr: "is not a prefix of the staged changes",
		},
		{
			name: "unstaged rewrite is not what gets committed",
			setup: func(t *testing.T, f *historyFixture) {
				f.addSeal(t)
				f.commit(t, "added seal")
				f.truncateLog(t)
			},
		},
		{
			name: "worktree log extending HEAD's passes",
			setup: func(t *testing.T, f *historyFixture) {
				f.addSeal(t)
			},
			worktree: true,
		},
		{
			name: "worktree log dropping HEAD's entries is caught",
			setup: func(t *testing.T, f *historyFixture) {
				f.addSeal(t)
				f.commit(t, "added seal")
				f.truncateLog(t)
			},
			worktree: true,
			wantErr:  "is not a prefix of the working tree",
		},
		{
			name: "worktree log dropping staged entries is caught",
			setup: func(t *testing.T, f *historyFixture) {
				f.addSeal(t)
				f.addSeal(t)
				f.stage(t)
				f.truncateLog(t)
			},
			worktree: true,
			wantErr:  "audit log at the staged changes is not a prefix of the working tree",
		},
		{
			name: "staged deletion of the log is caught",
			setup: func(t *testing.T, f *historyFixture) {
				f.addSeal(t)
				f.commit(t, "added seal")
				testGit(t, f.Repo.Root(), "rm", "-q", "--cached", filepath.Join(".sesam", "audit", "log.jsonl"))
			},
			worktree: true,
			wantErr:  "is not a prefix of the staged changes: the audit log is deleted",
		},
		{
			name: "conflicted log is left to git",
			setup: func(t *testing.T, f *historyFixture) {
				f.addSeal(t)
				f.commit(t, "added seal")

				rel, err := filepath.Rel(f.Repo.Root(), f.SesamDir)
				require.NoError(t, err)
				logPath := filepath.ToSlash(filepath.Join(rel, ".sesam", "audit", "log.jsonl"))
				blob := testGit(t, f.Repo.Root(), "rev-parse", "HEAD:"+logPath)
				testGit(t, f.Repo.Root(), "rm", "-q", "--cached", logPath)

				cmd := exec.CommandContext(t.Context(), "git", "update-index", "--index-info")
				cmd.Dir = f.Repo.Root()
				cmd.Stdin = strings.NewReader("100644 " + blob + " 2\t" + logPath + "\n")
				out, err := cmd.CombinedOutput()
				require.NoError(t, err, string(out))
			},
		},
		{
			name: "audit log missing in intermediate commit",
			setup: func(t *testing.T, f *historyFixture) {
				f.addSeal(t)
				f.commit(t, "added seal")
				f.deleteLog(t)
				f.commit(t, "removed log.jsonl")
			},
			wantErr: "audit log was removed from history",
		},
		{
			name: "user added after init stops walk gracefully",
			setup: func(t *testing.T, f *historyFixture) {
				// Tell alice. After this, log.jsonl line 1 is re-encrypted to
				// include alice, but the init commit's version is still only
				// encrypted to admin. We then run VerifyHistory as alice: she
				// can read HEAD but not the init commit, so the check ends
				// there without error.
				alice := newTestUser(t, "alice")
				f.tellUser(t, alice, []string{"users"})
				f.commit(t, "tell alice")
				f.Ids = Identities{alice.Identity}
			},
			wantStopped: true,
		},
		{
			name: "unreadable log between readable ones is skipped",
			setup: func(t *testing.T, f *historyFixture) {
				f.addSeal(t)
				f.commit(t, "seal")
				restore := f.plantForeignLog(t)
				f.commit(t, "unreadable log")
				restore()
				f.addSeal(t)
				f.commit(t, "restored log, one more seal")
			},
			wantUnreadable: 1,
		},
		{
			name: "unreadable log does not hide a truncation behind it",
			setup: func(t *testing.T, f *historyFixture) {
				f.addSeal(t)
				f.addSeal(t)
				f.commit(t, "two seals")
				restore := f.plantForeignLog(t)
				f.commit(t, "unreadable log")
				restore()
				f.truncateLog(t)
				f.commit(t, "restored, but truncated")
			},
			wantErr:        "not a prefix",
			wantUnreadable: 1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newHistoryFixture(t)
			tt.setup(t, f)

			var worktree *os.Root
			if tt.worktree {
				var err error
				worktree, err = os.OpenRoot(f.SesamDir)
				require.NoError(t, err)
				t.Cleanup(func() { _ = worktree.Close() })
			}

			stoppedAt, unreadable, err := VerifyHistory(t.Context(), f.SesamDir, f.Repo, f.Ids, NewNonInteractivePluginUI(), "", worktree, InitExtensions{})
			require.Equal(t, tt.wantStopped, stoppedAt != "", "stoppedAt=%q", stoppedAt)
			require.Len(t, unreadable, tt.wantUnreadable)
			if tt.wantErr == "" {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
				require.ErrorContains(t, err, tt.wantErr)
			}
		})
	}
}

// Verify already walks the whole history to find the trust anchor, so it hands
// the result down instead of having VerifyHistory find it again. Passing it
// must not change any verdict - neither the clean one nor a truncation.
func TestVerifyHistoryAnchorHandedDown(t *testing.T) {
	f := newHistoryFixture(t)
	f.addSeal(t)
	f.commit(t, "seal")

	anchor, err := verifyInitFileUnchangedWithRepo(t.Context(), f.SesamDir, f.Repo)
	require.NoError(t, err)
	require.NotEmpty(t, anchor)

	ui := NewNonInteractivePluginUI()
	require.NoError(t, errOnly(VerifyHistory(t.Context(), f.SesamDir, f.Repo, f.Ids, ui, anchor, nil, InitExtensions{})))
	require.NoError(t, errOnly(VerifyHistory(t.Context(), f.SesamDir, f.Repo, f.Ids, ui, "", nil, InitExtensions{})))

	f.truncateLog(t)
	f.commit(t, "truncate")

	require.ErrorContains(t, errOnly(VerifyHistory(t.Context(), f.SesamDir, f.Repo, f.Ids, ui, anchor, nil, InitExtensions{})), "not a prefix")
	require.ErrorContains(t, errOnly(VerifyHistory(t.Context(), f.SesamDir, f.Repo, f.Ids, ui, "", nil, InitExtensions{})), "not a prefix")
}

// TestVerifyHistory_NoCommitsYet covers the case where the repo has no commits
// at all (sesam files may exist on disk, but nothing was ever committed). The
// init-anchor check returns "" via ErrReferenceNotFound, we short-circuit to
// the empty iterator before trying to resolve HEAD, and VerifyHistory returns
// nil because there's nothing to verify.
func TestVerifyHistory_NoCommitsYet(t *testing.T) {
	sesamDir, repo := testGitRepo(t)
	require.NoError(t, errOnly(VerifyHistory(t.Context(), sesamDir, repo, Identities{}, NewNonInteractivePluginUI(), "", nil, InitExtensions{})))
}

// TestVerifyHistory_NoSesamInit covers the case where the repo has commits but
// none of them touched .sesam/audit/init — i.e., sesam was never initialized
// in this repo. The init-anchor check returns "" (commitCount == 0), we
// short-circuit to the empty iterator, no error.
func TestVerifyHistory_NoSesamInit(t *testing.T) {
	sesamDir, repo := testGitRepo(t)

	require.NoError(t, os.WriteFile(filepath.Join(sesamDir, "README.md"), []byte("hi"), 0o600))
	gitCommitAll(t, repo, "unrelated commit, no sesam init")

	require.NoError(t, errOnly(VerifyHistory(t.Context(), sesamDir, repo, Identities{}, NewNonInteractivePluginUI(), "", nil, InitExtensions{})))
}

// TestVerifyHistory_NoLogJsonl exercises the iter.Next() == io.EOF branch:
// the init file is committed (so verifyInitFileUnchangedWithRepo returns its
// hash) but log.jsonl was never committed at the current path, so the
// PathFilter yields zero commits and the iterator EOFs immediately.
//
// Reaching EOF without seeing the init commit is a *successful* termination,
// not an error: the same outcome happens legitimately when a user added after
// init can't decrypt older audit-key envelopes (NoIdentityMatchError stops the
// walk early). Both cases collapse to "stopped without finding tampering."
func TestVerifyHistory_NoLogJsonl(t *testing.T) {
	sesamDir, repo := testGitRepo(t)

	// Commit just the init file. Its content doesn't matter for this test
	// because we never reach the chain-verification step.
	initPath := filepath.Join(sesamDir, ".sesam", "audit", "init")
	require.NoError(t, os.WriteFile(initPath, []byte("placeholder-init-hash\n"), 0o600))

	gitCommitAll(t, repo, "init file only, no log.jsonl")

	require.NoError(t, errOnly(VerifyHistory(t.Context(), sesamDir, repo, Identities{}, NewNonInteractivePluginUI(), "", nil, InitExtensions{})))
}

// TestVerifyHistoryVaultAddedOnSideBranch covers the shape a normal PR flow
// produces: the vault is created on a branch and merged, so the commit that
// introduced it sits off the first-parent chain this walk follows. Running past
// it lands on commits from before the vault existed, which is the end of the
// walk - not a deleted log.
func TestVerifyHistoryVaultAddedOnSideBranch(t *testing.T) {
	sesamDir, repo := testGitRepo(t)

	// History from before the vault, on what will be the first-parent chain.
	require.NoError(t, os.WriteFile(filepath.Join(sesamDir, "readme"), []byte("hi"), 0o600))
	preVault := gitCommit(t, repo, "before sesam")

	// The vault itself, as if committed on a side branch.
	admin := newTestUser(t, "admin")
	al := initAuditLog(t, sesamDir, admin)

	defer func() { _ = al.Close() }()

	vaultCommit := gitCommit(t, repo, "sesam init")

	// Merge it, with the pre-vault commit as FIRST parent.
	gitCommit(t, repo, "merge the vault branch", preVault, vaultCommit)

	require.NoError(
		t,
		errOnly(VerifyHistory(t.Context(), sesamDir, repo, Identities{admin.Identity}, NewNonInteractivePluginUI(), "", nil, InitExtensions{})),
		"walking past the commit that introduced the vault is the end of history, not tampering",
	)
}
