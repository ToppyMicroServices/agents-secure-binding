// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0

package production

import (
	"bytes"
	"context"
	"sync"
	"time"

	"github.com/ToppyMicroServices/agents-secure-binding/v2/pkg/atls/identitypolicy"
)

// VerifyForExecution calls Verify once and returns a trust refresh for that
// same operation only. Refresh never grants another use or touches replay
// state. The first refresh failure is terminal, including cancellation of
// the original context. Keep policy configuration immutable for the operation.
// Trust sources and the attestation policy must supply current trust on each
// call. The caller still owns live channel, execution target and policy
// revision checks and must serialize use with invalidation.
func (p Profile) VerifyForExecution(ctx context.Context, req VerifyRequest) (AcceptedIdentity, func(context.Context) error, error) {
	req.Attestation.Signature = bytes.Clone(req.Attestation.Signature)
	p.Now = executionClock(p.Now)
	id, err := p.Verify(ctx, req)
	if err != nil {
		return AcceptedIdentity{}, nil, err
	}

	// No skew or renewal can extend the signed bounds for protected use.
	if id.AttestationExpiresAt.IsZero() {
		return AcceptedIdentity{}, nil, ErrInvalidAttestationResult
	}
	deadline := earliestTime(id.GrantExpiresAt, id.SessionBindingExpiresAt, id.AttestationExpiresAt)
	current := func(use context.Context) (time.Time, error) {
		if use == nil {
			return time.Time{}, ErrMissingContext
		}
		now := p.Now()
		if err := ctx.Err(); err != nil {
			return time.Time{}, err
		}
		if err := use.Err(); err != nil {
			return time.Time{}, err
		}
		if now.IsZero() {
			return time.Time{}, ErrInvalidCurrentTime
		}
		if !now.Before(deadline) {
			return time.Time{}, identitypolicy.ErrExpiredAssertion
		}
		return now, nil
	}
	if _, err := current(ctx); err != nil {
		return AcceptedIdentity{}, nil, err
	}

	check := identityCheck{
		grantAuthority: p.GrantAuthority, bindingAuthority: p.BindingAuthority,
		policy: p.IdentityPolicy, expectedBinding: req.ExpectedBinding,
		grantJWT: req.GrantJWT, bindingJWT: req.SessionBindingJWT,
	}
	refresh := func(use context.Context) error {
		now, err := current(use)
		if err != nil {
			return err
		}
		if _, err := check.verify(use, now); err != nil {
			return err
		}
		now, err = current(use)
		if err != nil {
			return err
		}
		if err := p.Attestation.Verify(use, req.Attestation, req.ExpectedBinding.AttestationBinderSHA256, now); err != nil {
			return err
		}
		_, err = current(use)
		return err
	}
	var mu sync.Mutex
	var failed error
	return id, func(use context.Context) error {
		mu.Lock()
		defer mu.Unlock()
		if failed == nil {
			failed = refresh(use)
		}
		return failed
	}, nil
}

// A wall-clock rollback at any observation, including during Verify, must
// invalidate this operation even if the clock recovers before the next read.
func executionClock(now func() time.Time) func() time.Time {
	if now == nil {
		now = time.Now
	}
	var last time.Time
	var invalid bool
	return func() time.Time {
		t := now().UTC()
		if invalid || t.IsZero() || t.Before(last) {
			invalid = true
			return time.Time{}
		}
		last = t
		return t
	}
}
