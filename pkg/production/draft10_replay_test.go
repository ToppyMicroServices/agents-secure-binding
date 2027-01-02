// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0

package production

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/ToppyMicroServices/agents-secure-binding/v2/pkg/atls/identitypolicy"
)

func qualifyReplayForTest(t *testing.T, guard *Draft10Replay, store identitypolicy.ReplayCache) uint64 {
	t.Helper()
	epoch := guard.BeginRecovery()
	evidence := Draft10ReplayEvidence{Authoritative: true, OutstandingCovered: true}
	if err := guard.Qualify(epoch, store, evidence); err != nil || guard.Epoch() != epoch {
		t.Fatalf("qualify epoch %d: %v", epoch, err)
	}
	return epoch
}

func TestDraft10Case28ReplayUnavailable(t *testing.T) {
	unavailable := identitypolicy.ErrReplayUnavailable
	now := time.Now()
	until := now.Add(time.Minute)
	guard := NewDraft10Replay(func() time.Time { return now })
	if err := guard.MarkUsed("key", until); !errors.Is(err, unavailable) {
		t.Fatalf("initially closed: %v", err)
	}
	var missing *recordingReplayCache
	evidence := Draft10ReplayEvidence{Authoritative: true, OutstandingCovered: true}
	if err := guard.Qualify(guard.BeginRecovery(), missing, evidence); !errors.Is(err, unavailable) || guard.Epoch() != 0 {
		t.Fatalf("typed nil backend: %v", err)
	}

	store := &recordingReplayCache{seen: map[string]time.Time{}, err: identitypolicy.ErrReplayStoreFailed}
	qualifyReplayForTest(t, guard, store)
	if err := guard.MarkUsed("key", until); !errors.Is(err, unavailable) || store.count() != 0 {
		t.Fatalf("unavailable backend: %v, marks=%d", err, store.count())
	}
	store.err = nil
	if err := guard.MarkUsed("key", until); err != nil || !store.seen["key"].Equal(until) {
		t.Fatalf("healthy backend: %v, deadline=%v", err, store.seen["key"])
	}
}

func TestDraft10Case29ReplayLostConfirmation(t *testing.T) {
	checkDraft10Confirmation(t, "")
}

func TestDraft10Case30ReplayShortConfirmation(t *testing.T) {
	checkDraft10Confirmation(t, ":1\r\n")
}

func checkDraft10Confirmation(t *testing.T, insufficient string) {
	t.Helper()
	for _, tc := range []struct {
		name, reply string
		want        error
	}{
		{"unconfirmed", insufficient, identitypolicy.ErrReplayUnavailable},
		{"confirmed", ":2\r\n", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store, server := startTestRedisTLS(t, 2, tc.reply)
			now := time.Now()
			clock := func() time.Time { return now }
			guard := NewDraft10Replay(clock)
			cache := identitypolicy.NewSetNXReplayCacheWithClock(context.Background(), store, clock)
			qualifyReplayForTest(t, guard, cache)
			deadline := now.Add(time.Minute + time.Nanosecond)
			err := guard.MarkUsed("key", deadline)
			if !errors.Is(err, tc.want) {
				t.Fatalf("confirmation: got %v, want %v", err, tc.want)
			}
			server.mu.Lock()
			marks, ttl := len(server.seen), server.ttlMillis
			server.mu.Unlock()
			if marks != 1 || ttl != 60001 {
				t.Fatalf("observed %d marks and %d ms, want one mark and 60001 ms", marks, ttl)
			}
			// Independent connection to the same store, without the guard.
			if inserted, err := store.SetNX(context.Background(), "key", time.Minute); err != nil || inserted {
				t.Fatalf("expected duplicate after SET, got inserted=%t err=%v", inserted, err)
			}
		})
	}
}

func TestDraft10Case31ReplayFailoverDuringWrite(t *testing.T) {
	now := time.Now()
	deadline := now.Add(time.Minute)
	guard := NewDraft10Replay(func() time.Time { return now })
	authority := &recordingReplayCache{seen: map[string]time.Time{}}
	inserted, confirm := make(chan struct{}), make(chan struct{})
	old := qualifyReplayForTest(t, guard, replayCacheFunc(func(k string, until time.Time) error {
		err := authority.MarkUsed(k, until)
		close(inserted)
		select {
		case <-confirm:
			return err
		case <-time.After(5 * time.Second):
			return context.DeadlineExceeded
		}
	}))
	result := make(chan error, 1)
	go func() { result <- guard.MarkUsed("key", deadline) }()
	select {
	case <-inserted:
	case err := <-result:
		t.Fatalf("write returned without reaching backend: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("write did not reach backend")
	}
	busy := guard.BeginRecovery()
	closed := guard.Epoch()
	blocked := guard.MarkUsed("fresh", deadline)
	close(confirm)
	err := <-result
	if busy != 0 || closed != 0 || !errors.Is(blocked, identitypolicy.ErrReplayUnavailable) ||
		!errors.Is(err, identitypolicy.ErrReplayUnavailable) || authority.count() != 1 {
		t.Fatalf("failover: busy=%d closed=%d blocked=%v prior result=%v marks=%d", busy, closed, blocked, err, authority.count())
	}

	// Even after draining, an isolated component may lack authority.
	epoch := guard.BeginRecovery()
	if err := guard.Qualify(epoch, authority, Draft10ReplayEvidence{OutstandingCovered: true}); !errors.Is(err, identitypolicy.ErrReplayUnavailable) {
		t.Fatalf("isolated store: %v", err)
	}
	fresh := qualifyReplayForTest(t, guard, authority)
	if fresh == old || fresh == epoch || fresh == 0 {
		t.Fatal("recovery reused an epoch")
	}
	if err := guard.MarkUsed("key", deadline); !errors.Is(err, identitypolicy.ErrReplayDetected) {
		t.Fatalf("lost reservation: %v", err)
	}
	if err := guard.MarkUsed("fresh", deadline); err != nil || authority.count() != 2 {
		t.Fatalf("fresh reservation: %v, marks=%d", err, authority.count())
	}
}

func TestDraft10Case39ReplayStaleRestore(t *testing.T) {
	now := time.Now()
	deadline := now.Add(time.Minute)
	clock := func() time.Time { return now }
	original := &recordingReplayCache{seen: map[string]time.Time{}}
	originalGuard := NewDraft10Replay(clock)
	qualifyReplayForTest(t, originalGuard, original)
	if err := originalGuard.MarkUsed("key", deadline); err != nil {
		t.Fatal(err)
	}
	originalGuard.BeginRecovery()

	// Reopen on a different verifier. The snapshot predates the mark.
	guard := NewDraft10Replay(clock)
	stale := &recordingReplayCache{seen: map[string]time.Time{}}
	first := guard.BeginRecovery()
	second := guard.BeginRecovery()
	complete := Draft10ReplayEvidence{Authoritative: true, OutstandingCovered: true}
	if err := guard.Qualify(first, original, complete); !errors.Is(err, identitypolicy.ErrReplayUnavailable) {
		t.Fatalf("out-of-order evidence: %v", err)
	}
	if err := guard.Qualify(second, stale, Draft10ReplayEvidence{Authoritative: true}); !errors.Is(err, identitypolicy.ErrReplayUnavailable) {
		t.Fatalf("missing continuity evidence: %v", err)
	}
	for _, key := range []string{"key", "fresh"} {
		if err := guard.MarkUsed(key, deadline); !errors.Is(err, identitypolicy.ErrReplayUnavailable) || stale.count() != 0 {
			t.Fatalf("unqualified snapshot: %v, marks=%d", err, stale.count())
		}
	}
	// Trusted repair restores the outstanding reservation before readmission.
	repaired := &recordingReplayCache{seen: map[string]time.Time{"key": original.seen["key"]}}
	active := qualifyReplayForTest(t, guard, repaired)
	if err := guard.Qualify(active, stale, complete); !errors.Is(err, identitypolicy.ErrReplayUnavailable) {
		t.Fatalf("reused evidence: %v", err)
	}
	if err := guard.MarkUsed("key", deadline); !errors.Is(err, identitypolicy.ErrReplayDetected) {
		t.Fatalf("restored duplicate: %v", err)
	}
	if err := guard.MarkUsed("fresh", deadline); err != nil || repaired.count() != 2 || stale.count() != 0 {
		t.Fatalf("repaired namespace: %v, marks=%d, stale writes=%d", err, repaired.count(), stale.count())
	}
}

func TestDraft10ReplayRetentionWindow(t *testing.T) {
	start := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	deadline := start.Add(time.Minute)
	for _, tc := range []struct {
		name         string
		until, reply time.Time
		want         error
		marks        int
	}{
		{"missing deadline", time.Time{}, start, identitypolicy.ErrReplayUnavailable, 0},
		{"duration overflow", start.AddDate(300, 0, 0), start, identitypolicy.ErrReplayUnavailable, 0},
		{"expired before insertion", start, start, identitypolicy.ErrExpiredAssertion, 0},
		{"clock unavailable", deadline, time.Time{}, identitypolicy.ErrReplayUnavailable, 1},
		{"clock reversed", deadline, start.Add(-time.Second), identitypolicy.ErrReplayUnavailable, 1},
		{"before deadline", deadline, deadline.Add(-time.Nanosecond), nil, 1},
		{"at deadline", deadline, deadline, identitypolicy.ErrExpiredAssertion, 1},
		{"after deadline", deadline, deadline.Add(time.Nanosecond), identitypolicy.ErrExpiredAssertion, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now := start
			store := &recordingReplayCache{seen: map[string]time.Time{}}
			guard := NewDraft10Replay(func() time.Time { return now })
			qualifyReplayForTest(t, guard, replayCacheFunc(func(key string, until time.Time) error {
				err := store.MarkUsed(key, until)
				now = tc.reply
				return err
			}))
			if err := guard.MarkUsed("key", tc.until); !errors.Is(err, tc.want) || store.count() != tc.marks {
				t.Fatalf("got %v with %d marks, want %v with %d marks", err, store.count(), tc.want, tc.marks)
			}
		})
	}
}
