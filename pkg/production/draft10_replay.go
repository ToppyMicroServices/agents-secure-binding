// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0

package production

import (
	"errors"
	"math"
	"strings"
	"sync"
	"time"

	"github.com/ToppyMicroServices/agents-secure-binding/v2/pkg/atls/identitypolicy"
)

// Draft10ReplayEvidence is a trusted deployment decision about the exact
// backend and replay namespace being installed. The deployment must establish
// both facts independently of the restored data and any individual write ACK.
type Draft10ReplayEvidence struct {
	// Authoritative means every accepting verifier shares one atomic
	// conditional-insert authority, including during a partition.
	Authoritative bool
	// OutstandingCovered means all potentially committed reservations,
	// including those with missing replies, remain protected through expiry.
	OutstandingCovered bool
}

// Draft10Replay guards one replay namespace across backend transitions.
// The deployment must close the guard before changing authority, fence old
// writers across processes and qualify the successor from trusted evidence.
// This process-local guard cannot detect an unannounced failover, establish
// distributed agreement or reconstruct a missing reservation.
type Draft10Replay struct {
	mu         sync.Mutex
	now        func() time.Time
	generation uint64
	inFlight   int
	qualifying bool
	store      identitypolicy.ReplayCache
}

var _ identitypolicy.ReplayCache = (*Draft10Replay)(nil)

// NewDraft10Replay starts closed. A new process must qualify its backend
// even when the previous process had already qualified the same endpoint.
func NewDraft10Replay(now func() time.Time) *Draft10Replay {
	return &Draft10Replay{now: now}
}

// BeginRecovery immediately closes admission and invalidates prior epochs.
// A zero result cannot be qualified. If old calls are still in flight,
// retry after they drain. Gather evidence only after a nonzero result.
func (r *Draft10Replay) BeginRecovery() uint64 {
	if r == nil {
		return 0
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.store = nil
	r.qualifying = false
	if r.now == nil || r.inFlight != 0 || r.generation == math.MaxUint64 {
		return 0
	}
	r.generation++
	r.qualifying = true
	return r.generation
}

// Qualify opens the current recovery epoch once. The store must return nil
// only for a new reservation confirmed under the profile's consistency and
// retention requirements. For example, a configured Redis WAIT threshold
// must be met on the SET connection. WAIT alone cannot qualify a successor.
func (r *Draft10Replay) Qualify(epoch uint64, store identitypolicy.ReplayCache, evidence Draft10ReplayEvidence) error {
	if r == nil || epoch == 0 || isNilInterface(store) || !evidence.Authoritative || !evidence.OutstandingCovered {
		return identitypolicy.ErrReplayUnavailable
	}
	if _, nested := store.(*Draft10Replay); nested {
		return identitypolicy.ErrReplayUnavailable
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.qualifying || epoch != r.generation {
		return identitypolicy.ErrReplayUnavailable
	}
	r.qualifying = false
	r.store = store
	return nil
}

// Epoch returns zero while closed. Callers performing additional checks
// after MarkUsed can compare the original nonzero epoch at final decision.
// Epochs are local to this object. Never persist them across restarts.
func (r *Draft10Replay) Epoch() uint64 {
	if r == nil {
		return 0
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.store == nil {
		return 0
	}
	return r.generation
}

// MarkUsed requires confirmation in a single qualified epoch. A failure
// never attempts to delete the mark or forwards the call to another store.
func (r *Draft10Replay) MarkUsed(key string, retainUntil time.Time) error {
	if r == nil || r.now == nil || strings.TrimSpace(key) == "" || retainUntil.IsZero() {
		return identitypolicy.ErrReplayUnavailable
	}
	r.mu.Lock()
	store := r.store
	if store == nil {
		r.mu.Unlock()
		return identitypolicy.ErrReplayUnavailable
	}
	r.inFlight++
	r.mu.Unlock()

	// Never block a recovery notification on network I/O. BeginRecovery
	// prevents a new store from being installed until this call drains.
	err := r.reserve(store, key, retainUntil)
	r.mu.Lock()
	r.inFlight--
	closed := r.store == nil
	r.mu.Unlock()
	if closed {
		return identitypolicy.ErrReplayUnavailable
	}
	return err
}

func (r *Draft10Replay) reserve(store identitypolicy.ReplayCache, key string, retainUntil time.Time) error {
	// Duration-based stores must be able to represent the whole interval.
	start := r.now()
	if start.IsZero() || start.Add(retainUntil.Sub(start)).Before(retainUntil) {
		return identitypolicy.ErrReplayUnavailable
	}
	if !start.Before(retainUntil) {
		return identitypolicy.ErrExpiredAssertion
	}

	err := store.MarkUsed(key, retainUntil)
	end := r.now()
	if end.IsZero() || end.Before(start) {
		return identitypolicy.ErrReplayUnavailable
	}
	if err != nil {
		if errors.Is(err, identitypolicy.ErrReplayDetected) {
			return err
		}
		return errors.Join(identitypolicy.ErrReplayUnavailable, err)
	}
	if !end.Before(retainUntil) {
		return identitypolicy.ErrExpiredAssertion
	}
	return nil
}
