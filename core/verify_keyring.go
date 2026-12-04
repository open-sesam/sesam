package core

import (
	"context"
	"os"
	"slices"
	"strings"
	"sync"
)

type SharedPublicKey struct {
	// PubKey is the string version of the key
	PubKey string `json:"pub_key"`

	// Users sharing this key.
	// If it's only a single user, then the key is listed more than once.
	Users []string `json:"users"`
}

func VerifyKeyReuse(kr Keyring) []SharedPublicKey {
	userMap := kr.ListUsers()
	recpMap := make(map[string][]string)
	for user, recps := range userMap {
		for _, recp := range recps {
			recpStr := recp.String()
			recpMap[recpStr] = append(recpMap[recpStr], user)
		}
	}

	var results []SharedPublicKey
	for recpStr, users := range recpMap {
		if len(users) == 1 {
			continue
		}

		results = append(results, SharedPublicKey{
			PubKey: recpStr,
			Users:  users,
		})
	}

	return results
}

type KeySourceReportEntry struct {
	User   string `json:"user"`
	PubKey string `json:"pubkey"`
}

type KeySourceReportError struct {
	User   string    `json:"user"`
	Source KeySource `json:"source"`
	Error  error     `json:"error"`
}

type KeySourceReport struct {
	// Added are public keys that are in the specified source
	Added []KeySourceReportEntry `json:"added,omitempty"`

	// Deleted are public keys that are not anymore in any of the specified sources.
	Deleted []KeySourceReportEntry `json:"deleted,omitempty"`

	// Errored are public keys that could not be retrieved at this time any more.
	Errored []KeySourceReportError `json:"errored,omitempty"`
}

func (fr *KeySourceReport) IsZero() bool {
	return len(fr.Added) == 0 && len(fr.Deleted) == 0 && len(fr.Errored) == 0
}

// VerifyKeySources checks the public keys of all users and will re-fetch the source they were from.
// Difference to the current state will be highlighted in the returned KeySourceReport.
func VerifyKeySources(ctx context.Context, root *os.Root, vstate *VerifiedState, kr Keyring, pluginUI *PluginUI) *KeySourceReport {
	currUserMap := make(map[string]Recipients)
	for user, recps := range kr.ListUsers() {
		currUserMap[user] = slices.Clone(recps)
	}

	const nWorkers = 8 // download new keys in parallel
	type job struct {
		Source KeySource
		User   string
	}

	var mapMu sync.Mutex
	errMap := make(map[string][]KeySourceReportError)
	newUserMap := make(map[string]Recipients)

	wg := &sync.WaitGroup{}
	wg.Add(nWorkers)

	jobsCh := make(chan job, nWorkers)
	for range nWorkers {
		go func() {
			defer wg.Done()

			for job := range jobsCh {
				newRecps, err := ParseAndResolveRecipients(ctx, root, []string{string(job.Source)}, pluginUI)
				if err != nil {
					mapMu.Lock()
					errMap[job.User] = append(errMap[job.User], KeySourceReportError{
						User:   job.User,
						Source: job.Source,
						Error:  JSONError{Err: err},
					})
					mapMu.Unlock()
					continue
				}

				mapMu.Lock()
				newUserMap[job.User] = append(newUserMap[job.User], newRecps...)
				mapMu.Unlock()
			}
		}()
	}

	seen := make(map[job]bool)
	for _, user := range vstate.Users {
		for _, recp := range user.Recps {
			if recp.Source == KeySourceManual {
				// if specified in the config, there is no need to check the remote state.
				continue
			}

			j := job{
				Source: recp.Source,
				User:   user.Name,
			}

			if !seen[j] {
				jobsCh <- j
				seen[j] = true
			}
		}
	}

	close(jobsCh)
	wg.Wait()

	report := KeySourceReport{}
	for _, errResults := range errMap {
		report.Errored = append(report.Errored, errResults...)

		// delete those from currUserMap so that we later only have those that were deleted.
		for _, errResult := range errResults {
			currRecps, ok := currUserMap[errResult.User]
			if !ok {
				continue
			}

			currUserMap[errResult.User] = slices.DeleteFunc(currRecps, func(recp *Recipient) bool {
				return recp.Source == errResult.Source
			})
		}
	}

	for user, newPubKeys := range newUserMap {
		for _, newPubKey := range newPubKeys {
			currRecps, ok := currUserMap[user]
			if !ok {
				// should usually not happen since both kr and vstate come from the audit log.
				continue
			}

			idx := slices.IndexFunc(currRecps, func(currRecp *Recipient) bool {
				return currRecp.Equal(newPubKey)
			})

			if idx >= 0 {
				// key exists already, remove from curr so we know which are extra.
				currUserMap[user] = slices.Delete(currRecps, idx, idx+1)
				continue
			}

			// Key seems to be new:
			report.Added = append(report.Added, KeySourceReportEntry{
				User:   user,
				PubKey: newPubKey.String(),
			})
		}
	}

	for user, leftOverPubKeys := range currUserMap {
		for _, leftOverPubKey := range leftOverPubKeys {
			if leftOverPubKey.Source == KeySourceManual {
				// config keys were not processed and therefore not deleted.
				continue
			}

			report.Deleted = append(report.Deleted, KeySourceReportEntry{
				User:   user,
				PubKey: leftOverPubKey.String(),
			})
		}
	}

	sortByUser := func(i, j KeySourceReportEntry) int {
		return strings.Compare(i.User, j.User)
	}

	slices.SortStableFunc(report.Added, sortByUser)
	slices.SortStableFunc(report.Deleted, sortByUser)
	slices.SortStableFunc(report.Errored, func(i, j KeySourceReportError) int {
		return strings.Compare(i.User, j.User)
	})

	return &report
}
