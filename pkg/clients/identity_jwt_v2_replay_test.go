// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0

package clients

import (
	"errors"
	"reflect"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ToppyMicroServices/agents-secure-binding/v2/pkg/atls/identitypolicy"
)

type replayCommitFunc func(string, time.Time) error

func (f replayCommitFunc) MarkUsed(key string, until time.Time) error {
	return f(key, until)
}

func checkV2Decision(t *testing.T, result SessionIdentityJWTResultV2, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Fatalf("decision error = %v, want %v", err, want)
	}
	if want != nil {
		if !reflect.ValueOf(result).IsZero() {
			t.Fatal("rejected request returned identity material")
		}
		return
	}
	const expectedActor = "agent-a"
	a := result.Accepted
	if a.AcceptedActor.ID != expectedActor || a.AcceptedInteraction.TaskID != "task-1" ||
		a.AcceptedTarget == nil || a.AcceptedTarget.Resource != testV2Target ||
		a.ReplayCommit.State != identitypolicy.ReplayCommitStateCommittedV2 {
		t.Fatal("missing accepted identity, task, target or committed reservation")
	}
}

// Hold both callers at the store boundary after validation. Neither may
// return before the insert, and exactly one must return the accepted identity.
func TestVerifySessionIdentityJWTV2ConcurrentCommit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newJWTV2Fixture()
		grant := f.signGrant(t, nil)
		proof := f.signProof(t, grant, nil, nil)
		cache := identitypolicy.NewMemoryReplayCacheWithClock(func() time.Time { return f.now })
		release := make(chan struct{})
		opts := f.sessionOptions(replayCommitFunc(func(key string, until time.Time) error {
			<-release
			return cache.MarkUsed(key, until)
		}))
		type decision struct {
			result SessionIdentityJWTResultV2
			err    error
		}
		decisions := make(chan decision, 2)
		for range 2 {
			go func() {
				result, err := VerifySessionIdentityJWTV2(grant, proof, opts)
				decisions <- decision{result, err}
			}()
		}
		synctest.Wait()
		early := len(decisions)
		close(release)
		if early != 0 {
			t.Fatal("verification returned before the replay store responded")
		}

		first, second := <-decisions, <-decisions
		if first.err != nil {
			first, second = second, first
		}
		checkV2Decision(t, first.result, first.err, nil)
		checkV2Decision(t, second.result, second.err, identitypolicy.ErrReplayDetected)
		result, err := VerifySessionIdentityJWTV2(grant, proof, f.sessionOptions(cache))
		checkV2Decision(t, result, err, identitypolicy.ErrReplayDetected)
	})
}

func TestVerifySessionIdentityJWTV2RetryAfterFailure(t *testing.T) {
	f := newJWTV2Fixture()
	grant := f.signGrant(t, nil)
	proof := f.signProof(t, grant, nil, nil)
	timeout := errors.New("synthetic store timeout")
	check := func(t *testing.T, inject func(*SessionIdentityJWTOptionsV2), first, retry error) {
		t.Helper()
		cache := identitypolicy.NewMemoryReplayCacheWithClock(func() time.Time { return f.now })
		opts := f.sessionOptions(cache)
		inject(&opts)
		result, err := VerifySessionIdentityJWTV2(grant, proof, opts)
		checkV2Decision(t, result, err, first)
		// Retry against the actual store, without the fault adapter.
		result, err = VerifySessionIdentityJWTV2(grant, proof, f.sessionOptions(cache))
		checkV2Decision(t, result, err, retry)
	}

	t.Run("policy mismatch", func(t *testing.T) {
		check(t, func(opts *SessionIdentityJWTOptionsV2) {
			opts.Policy.Expected.TaskID = "another-task"
		}, identitypolicy.ErrMismatch, nil)
	})
	t.Run("store unavailable", func(t *testing.T) {
		check(t, func(opts *SessionIdentityJWTOptionsV2) {
			opts.ReplayCache = replayCommitFunc(func(string, time.Time) error { return timeout })
		}, identitypolicy.ErrReplayUnavailable, nil)
	})
	t.Run("acknowledgement lost", func(t *testing.T) {
		check(t, func(opts *SessionIdentityJWTOptionsV2) {
			cache := opts.ReplayCache
			opts.ReplayCache = replayCommitFunc(func(key string, until time.Time) error {
				if err := cache.MarkUsed(key, until); err != nil {
					return err
				}
				return timeout
			})
		}, identitypolicy.ErrReplayUnavailable, identitypolicy.ErrReplayDetected)
	})
}

func TestVerifySessionIdentityJWTV2CommitExpiry(t *testing.T) {
	f := newJWTV2Fixture()
	grant := f.signGrant(t, nil)
	proof := f.signProof(t, grant, nil, nil)
	key, err := identitypolicy.SessionReplayKeyV2(identitypolicy.VerifiedSessionBindingStatementV2{
		Audience: "agent-b", Binding: f.binding,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		before bool
		probe  error
	}{
		{"before store", true, nil},
		{"during store", false, identitypolicy.ErrReplayDetected},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now := f.now
			if tc.before {
				now = f.binding.ExpiresAt
			}
			clock := func() time.Time { return now }
			cache := identitypolicy.NewMemoryReplayCacheWithClock(clock)
			opts := f.sessionOptions(replayCommitFunc(func(key string, until time.Time) error {
				err := cache.MarkUsed(key, until)
				now = f.binding.ExpiresAt
				return err
			}))
			opts.Clock = clock
			result, err := VerifySessionIdentityJWTV2(grant, proof, opts)
			checkV2Decision(t, result, err, identitypolicy.ErrExpiredAssertion)
			// The challenge outlives the assertion. Probe the retained key directly.
			if err := cache.MarkUsed(key, opts.Freshness.EvidenceChallengeExpiresAt); !errors.Is(err, tc.probe) {
				t.Fatalf("reservation probe = %v, want %v", err, tc.probe)
			}
		})
	}
}
