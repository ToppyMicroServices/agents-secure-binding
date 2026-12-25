// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0

package production

import (
	"context"
	"errors"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/ToppyMicroServices/agents-secure-binding/v2/pkg/atls/identitypolicy"
	"github.com/ToppyMicroServices/agents-secure-binding/v2/pkg/clients"
	"github.com/golang-jwt/jwt/v5"
)

func TestVerifyForExecutionOneReservation(t *testing.T) {
	f := newProfileFixture(t)
	ctx := t.Context()
	req := f.request
	req.Attestation.Signature = append([]byte(nil), f.request.Attestation.Signature...)
	id, refresh, err := f.profile.VerifyForExecution(ctx, req)
	if err != nil || id.Agent != testChangeAgent || refresh == nil {
		t.Fatalf("admission: %v", err)
	}
	// Editing the incoming envelope after acceptance cannot change the
	// signed record held by the refresh function.
	req.Attestation.Signature[0] ^= 1
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			if err := refresh(ctx); err != nil {
				t.Errorf("refresh: %v", err)
			}
		})
	}
	wg.Wait()
	if f.replay.count() != 1 {
		t.Fatalf("replay marks = %d", f.replay.count())
	}
	id, refresh, err = f.profile.VerifyForExecution(ctx, f.request)
	if !errors.Is(err, identitypolicy.ErrReplayDetected) || refresh != nil || !reflect.DeepEqual(id, AcceptedIdentity{}) {
		t.Fatalf("retry after refresh: %v", err)
	}
}

func TestVerifyForExecutionRefreshTrust(t *testing.T) {
	for _, tc := range []struct {
		role string
		want error
	}{
		{"manager", clients.ErrRevokedJWTID},
		{"agent", clients.ErrDisabledKeyID},
		{"attester", ErrDisabledAttestationKey},
	} {
		t.Run(tc.role, func(t *testing.T) {
			f := newProfileFixture(t)
			ctx := t.Context()
			block := false
			grant, binding := f.profile.GrantAuthority.TrustSource, f.profile.BindingAuthority.TrustSource
			f.profile.GrantAuthority.TrustSource = trustSourceFunc(func(ctx context.Context) (TrustSnapshot, error) {
				snapshot, err := grant.Snapshot(ctx)
				if block && tc.role == "manager" {
					snapshot.RevokedTokenIDs = []string{"grant-0001"}
				}
				return snapshot, err
			})
			f.profile.BindingAuthority.TrustSource = trustSourceFunc(func(ctx context.Context) (TrustSnapshot, error) {
				snapshot, err := binding.Snapshot(ctx)
				if block && tc.role == "agent" {
					snapshot.DisabledKeyIDs = []string{testAgentKeyID}
				}
				return snapshot, err
			})
			policy := f.profile.Attestation.(SignedAttestationPolicy)
			f.profile.Attestation = attestationPolicyFunc(func(ctx context.Context, r AttestationResult, binder string, now time.Time) error {
				current := policy
				if block && tc.role == "attester" {
					current.DisabledKeyIDs = []string{testAttesterKeyID}
				}
				return current.Verify(ctx, r, binder, now)
			})
			_, refresh, err := f.profile.VerifyForExecution(ctx, f.request)
			if err != nil {
				t.Fatal(err)
			}
			block = true
			if err := refresh(ctx); !errors.Is(err, tc.want) {
				t.Fatalf("refresh: got %v, want %v", err, tc.want)
			}
			block = false
			if err := refresh(ctx); !errors.Is(err, tc.want) || f.replay.count() != 1 {
				t.Fatalf("must stay closed after trust returns: %v", err)
			}
		})
	}
}

func TestVerifyForExecutionExactDeadline(t *testing.T) {
	for _, role := range []string{"grant", "binding", "attestation"} {
		t.Run(role, func(t *testing.T) {
			f := newProfileFixture(t)
			now := f.now
			deadline := now.Add(time.Minute)
			f.profile.Now = func() time.Time { return now }
			switch role {
			case "grant":
				f.request.GrantJWT = resignJWT(t, f.request.GrantJWT, f.managerPrivate, testManagerKeyID, func(c jwt.MapClaims) {
					c["exp"] = deadline.Unix()
				})
				f.request.SessionBindingJWT = resignJWT(t, f.request.SessionBindingJWT, f.agentPrivate, testAgentKeyID, func(c jwt.MapClaims) {
					c["grant_hash"] = clients.IdentityGrantHash(f.request.GrantJWT)
				})
			case "binding":
				f.request.SessionBindingJWT = resignJWT(t, f.request.SessionBindingJWT, f.agentPrivate, testAgentKeyID, func(c jwt.MapClaims) {
					c["exp"] = deadline.Unix()
				})
			case "attestation":
				deadline = f.request.Attestation.ExpiresAt
			}
			ctx := t.Context()
			_, refresh, err := f.profile.VerifyForExecution(ctx, f.request)
			if err != nil {
				t.Fatal(err)
			}
			now = deadline.Add(-time.Nanosecond)
			if err := refresh(ctx); err != nil {
				t.Fatal(err)
			}
			now = deadline
			if err := refresh(ctx); !errors.Is(err, identitypolicy.ErrExpiredAssertion) || f.replay.count() != 1 {
				t.Fatalf("refresh at cutoff: %v", err)
			}
		})
	}
}

func TestVerifyForExecutionClockAndCancellation(t *testing.T) {
	for _, tc := range []struct {
		change string
		want   error
	}{
		{"rollback", ErrInvalidCurrentTime},
		{"zero during refresh", ErrInvalidCurrentTime},
		{"original cancelled", context.Canceled},
		{"use cancelled", context.Canceled},
		{"expires during refresh", identitypolicy.ErrExpiredAssertion},
	} {
		t.Run(tc.change, func(t *testing.T) {
			f := newProfileFixture(t)
			now := f.now
			f.profile.Now = func() time.Time { return now }
			ctx, stop := context.WithCancel(t.Context())
			defer stop()
			use, cancel := context.WithCancel(ctx)
			defer cancel()
			change := false
			policy := f.profile.Attestation
			f.profile.Attestation = attestationPolicyFunc(func(ctx context.Context, r AttestationResult, binder string, at time.Time) error {
				err := policy.Verify(ctx, r, binder, at)
				if change {
					switch tc.change {
					case "rollback":
						now = f.now
					case "zero during refresh":
						now = time.Time{}
					case "original cancelled":
						stop()
					case "use cancelled":
						cancel()
					case "expires during refresh":
						now = r.ExpiresAt
					}
				}
				return err
			})
			_, refresh, err := f.profile.VerifyForExecution(ctx, f.request)
			if err != nil {
				t.Fatal(err)
			}
			now = now.Add(time.Second)
			change = true
			if tc.change == "original cancelled" {
				use = t.Context()
			}
			if err := refresh(use); !errors.Is(err, tc.want) || f.replay.count() != 1 {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
}

func TestVerifyForExecutionAdmissionAtCutoff(t *testing.T) {
	f := newProfileFixture(t)
	now := f.now
	f.profile.Now = func() time.Time { return now }
	f.profile.ReplayCache = replayCacheFunc(func(key string, expiry time.Time) error {
		now = f.request.Attestation.ExpiresAt
		return f.replay.MarkUsed(key, expiry)
	})
	id, refresh, err := f.profile.VerifyForExecution(t.Context(), f.request)
	if !errors.Is(err, identitypolicy.ErrExpiredAssertion) || refresh != nil || !reflect.DeepEqual(id, AcceptedIdentity{}) || f.replay.count() != 1 {
		t.Fatalf("accepted at cutoff: %v", err)
	}
}

func TestVerifyForExecutionRollbackDuringAdmission(t *testing.T) {
	f := newProfileFixture(t)
	reads := 0
	f.profile.Now = func() time.Time {
		reads++
		if reads == 3 {
			return f.now.Add(time.Second)
		}
		return f.now
	}
	// The clock returns to the initial value after advancing. Comparing
	// every timestamp only with the initial reading would miss the rollback.
	id, refresh, err := f.profile.VerifyForExecution(t.Context(), f.request)
	if !errors.Is(err, ErrInvalidCurrentTime) || refresh != nil || !reflect.DeepEqual(id, AcceptedIdentity{}) {
		t.Fatalf("unexpected admission after rollback: %v", err)
	}
}
