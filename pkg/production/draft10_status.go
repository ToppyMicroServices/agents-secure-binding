// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0

package production

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"slices"
	"sync"
	"time"
)

// Draft10Status records the authority's observation times for both JWT roles and the TLS peer.
// Reading a cached view must never renew these timestamps.
type Draft10Status struct {
	Grant, Proof                                     TrustSnapshot
	GrantObservedAt, ProofObservedAt, PeerObservedAt time.Time
	ActivePeerSPKISHA256                             string // empty when the pinned endpoint has been disabled
}

// Draft10StatusSource supplies a trusted view for both token roles.
type Draft10StatusSource interface {
	Snapshot(context.Context) (Draft10Status, error)
}

// Draft10DecisionAuthority serializes the final decision with status changes.
// A successful decision takes effect inside the callback, before the caller
// receives the result. All verifiers claiming this ordering must use the same
// authority for both decisions and updates.
type Draft10DecisionAuthority interface {
	Draft10StatusSource
	Decide(context.Context, func(Draft10Status) error) error
}

// Draft10Registry is a single-process authority. It orders only updates
// delivered to this instance. Separate instances do not share an ordering.
type Draft10Registry struct {
	mu      sync.RWMutex
	current *Draft10Status
}

var _ Draft10DecisionAuthority = (*Draft10Registry)(nil)

// NewDraft10Registry copies initial, including Ed25519, ECDSA, RSA and byte
// slice keys. Unsupported keys leave the registry unavailable until a valid
// Replace. Algorithm selection and status freshness belong to the profile.
func NewDraft10Registry(initial Draft10Status) *Draft10Registry {
	r := new(Draft10Registry)
	_ = r.Replace(initial)
	return r
}

// Replace publishes both roles together. No observation time may regress.
func (r *Draft10Registry) Replace(next Draft10Status) error {
	if r == nil {
		return ErrTrustSourceUnavailable
	}
	view, err := cloneDraft10Status(next)
	if err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	old := r.current
	if old != nil && (view.GrantObservedAt.Before(old.GrantObservedAt) ||
		view.ProofObservedAt.Before(old.ProofObservedAt) || view.PeerObservedAt.Before(old.PeerObservedAt)) {
		return ErrInvalidAuthority
	}
	r.current = &view
	return nil
}

// Snapshot returns an independent copy. Updates can follow immediately.
func (r *Draft10Registry) Snapshot(ctx context.Context) (Draft10Status, error) {
	var view Draft10Status
	err := r.Decide(ctx, func(status Draft10Status) error {
		view = status
		return nil
	})
	return view, err
}

// Decide holds the read lock through the callback. Keep it short and do not
// reenter this registry, even for a read, or wait for a concurrent Replace.
func (r *Draft10Registry) Decide(ctx context.Context, decide func(Draft10Status) error) error {
	if ctx == nil {
		return ErrMissingContext
	}
	if r == nil || decide == nil {
		return ErrTrustSourceUnavailable
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.current == nil {
		return ErrTrustSourceUnavailable
	}
	view, err := cloneDraft10Status(*r.current)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return decide(view)
}

func cloneDraft10Status(view Draft10Status) (Draft10Status, error) {
	// Compare wall times even if the source used local monotonic timestamps.
	view.PeerObservedAt = view.PeerObservedAt.Round(0)
	view.GrantObservedAt = view.GrantObservedAt.Round(0)
	view.ProofObservedAt = view.ProofObservedAt.Round(0)
	for _, role := range []*TrustSnapshot{&view.Grant, &view.Proof} {
		*role = cloneTrustSnapshot(*role)
		for i := range role.Keys {
			// LocalKey.Key is an interface. Copy its mutable contents too.
			key, err := copyDraft10Key(role.Keys[i].Key)
			if err != nil {
				return Draft10Status{}, err
			}
			role.Keys[i].Key = key
		}
	}
	return view, nil
}

func copyDraft10Key(value any) (any, error) {
	switch key := value.(type) {
	case ed25519.PublicKey:
		return slices.Clone(key), nil
	case []byte:
		return slices.Clone(key), nil
	case *rsa.PublicKey:
		if key == nil || key.N == nil {
			return nil, ErrInvalidAuthority
		}
	case *ecdsa.PublicKey:
		if key == nil || key.X == nil || key.Y == nil {
			return nil, ErrInvalidAuthority
		}
	default:
		return nil, ErrInvalidAuthority
	}
	der, err := x509.MarshalPKIXPublicKey(value)
	if err != nil {
		return nil, ErrInvalidAuthority
	}
	return x509.ParsePKIXPublicKey(der)
}
