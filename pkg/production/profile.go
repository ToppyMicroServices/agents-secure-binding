// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0

// Package production provides the supported production composition for the
// Direct-Agent v1 verifier. It keeps deployment-owned trust, revocation,
// attestation, and distributed replay policy outside the wire-token parser
// while enforcing them in one fail-closed acceptance transaction.
package production

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"time"

	"github.com/ToppyMicroServices/agents-secure-binding/v2/pkg/atls/identitypolicy"
	"github.com/ToppyMicroServices/agents-secure-binding/v2/pkg/clients"
)

var (
	ErrMissingTrustSource       = errors.New("production: missing trust source")
	ErrTrustSourceUnavailable   = errors.New("production: trust source unavailable")
	ErrMissingAttestation       = errors.New("production: missing attestation result")
	ErrMissingAttestationPolicy = errors.New("production: missing attestation policy")
	ErrMissingReplayCache       = errors.New("production: missing distributed replay cache")
	ErrMissingPolicy            = errors.New("production: missing identity policy")
	ErrInvalidAuthority         = errors.New("production: invalid authority policy")
	ErrInvalidTokenLifetime     = errors.New("production: invalid token lifetime")
	ErrMissingContext           = errors.New("production: missing context")
	ErrInvalidCurrentTime       = errors.New("production: invalid current time")
)

// TrustSnapshot is one fail-closed view of trusted keys and revocation state.
// Grant and binding authorities use separate snapshots so their key roles
// cannot be silently combined.
type TrustSnapshot struct {
	Keys            []clients.LocalKey
	DisabledKeyIDs  []string
	RevokedTokenIDs []string
}

// TrustSource returns the current trusted-key and revocation snapshot. A
// source error rejects the request; callers must not fall back to stale data.
type TrustSource interface {
	Snapshot(context.Context) (TrustSnapshot, error)
}

// StaticTrustSource is suitable for deployments whose immutable configuration
// is replaced atomically during key rotation or revocation updates.
type StaticTrustSource struct {
	Trust TrustSnapshot
	Err   error
}

// Snapshot returns a defensive copy of the configured trust snapshot.
func (s StaticTrustSource) Snapshot(context.Context) (TrustSnapshot, error) {
	if s.Err != nil {
		return TrustSnapshot{}, fmt.Errorf("%w: %v", ErrTrustSourceUnavailable, s.Err)
	}
	return cloneTrustSnapshot(s.Trust), nil
}

// AuthorityPolicy fixes the issuer, audience, signing algorithms, trust source,
// and verifier-local freshness bounds used for one token role.
type AuthorityPolicy struct {
	ExpectedIssuer   string
	ExpectedAudience string
	ValidMethods     []string
	TrustSource      TrustSource
	MaxTokenLifetime time.Duration
	ClockSkew        time.Duration
}

// AttestationPolicy authenticates and appraises an attestation result against
// the binding derived by the relying service from the accepted TLS session and
// exact application context.
type AttestationPolicy interface {
	Verify(context.Context, AttestationResult, string, time.Time) error
}

// Profile is the supported Direct-Agent v1 production composition.
type Profile struct {
	GrantAuthority   AuthorityPolicy
	BindingAuthority AuthorityPolicy
	IdentityPolicy   identitypolicy.Policy
	Attestation      AttestationPolicy
	ReplayCache      identitypolicy.ReplayCache
	Now              func() time.Time
}

// VerifyRequest contains untrusted wire tokens plus verifier-derived binding
// and authenticated attestation material for one protected action.
type VerifyRequest struct {
	GrantJWT          string
	SessionBindingJWT string
	ExpectedBinding   identitypolicy.Binding
	Attestation       AttestationResult
}

// AcceptedIdentity is the minimal application projection returned after every
// production gate succeeds and replay state is committed.
type AcceptedIdentity struct {
	Issuer                  string
	Agent                   string
	TaskID                  string
	DelegationID            string
	IntentRef               string
	CapabilityRef           string
	Scopes                  []string
	Resources               []string
	AuthorizationDetails    []string
	GrantExpiresAt          time.Time
	SessionBindingExpiresAt time.Time
	AttestationExpiresAt    time.Time
}

// Validate checks deployment-owned configuration without reading a token.
func (p Profile) Validate(ctx context.Context) error {
	if ctx == nil {
		return ErrMissingContext
	}
	if !p.IdentityPolicy.Enabled() {
		return ErrMissingPolicy
	}
	if err := p.IdentityPolicy.ValidateMode(); err != nil {
		return fmt.Errorf("%w: identity policy: %v", ErrInvalidAuthority, err)
	}
	if isNilInterface(p.Attestation) {
		return ErrMissingAttestationPolicy
	}
	if isNilInterface(p.ReplayCache) {
		return ErrMissingReplayCache
	}
	if _, err := p.jwtOptions(ctx, p.GrantAuthority, time.Time{}); err != nil {
		return fmt.Errorf("grant authority: %w", err)
	}
	if _, err := p.jwtOptions(ctx, p.BindingAuthority, time.Time{}); err != nil {
		return fmt.Errorf("binding authority: %w", err)
	}
	return nil
}

// Verify authenticates the grant and session proof, evaluates local policy and
// attestation, then commits one distributed replay key before returning an
// accepted identity.
func (p Profile) Verify(ctx context.Context, req VerifyRequest) (AcceptedIdentity, error) {
	if ctx == nil {
		return AcceptedIdentity{}, ErrMissingContext
	}
	if !p.IdentityPolicy.Enabled() {
		return AcceptedIdentity{}, ErrMissingPolicy
	}
	if isNilInterface(p.Attestation) {
		return AcceptedIdentity{}, ErrMissingAttestationPolicy
	}
	if isNilInterface(p.ReplayCache) {
		return AcceptedIdentity{}, ErrMissingReplayCache
	}
	if strings.TrimSpace(req.Attestation.ResultID) == "" {
		return AcceptedIdentity{}, ErrMissingAttestation
	}

	clock := p.Now
	if clock == nil {
		clock = time.Now
	}
	now := clock()
	if now.IsZero() {
		return AcceptedIdentity{}, ErrInvalidCurrentTime
	}
	if err := ctx.Err(); err != nil {
		return AcceptedIdentity{}, err
	}

	check := identityCheck{
		grantAuthority:   p.GrantAuthority,
		bindingAuthority: p.BindingAuthority,
		policy:           p.IdentityPolicy,
		grantJWT:         req.GrantJWT,
		bindingJWT:       req.SessionBindingJWT,
		expectedBinding:  req.ExpectedBinding,
	}
	verified, err := check.verify(ctx, now)
	if err != nil {
		return AcceptedIdentity{}, err
	}
	if err := p.Attestation.Verify(ctx, req.Attestation, req.ExpectedBinding.AttestationBinderSHA256, now); err != nil {
		return AcceptedIdentity{}, fmt.Errorf("verify attestation: %w", err)
	}

	// Attestation results may be renewed for the same authorization tuple, so
	// their shorter lifetime must not retire the replay tombstone. Retain it for
	// the full period in which both the grant and binding can still be accepted,
	// including each authority's configured verification skew.
	replayExpiry := identityReplayExpiry(verified, p.GrantAuthority.ClockSkew, p.BindingAuthority.ClockSkew)
	replayKey := strings.Join([]string{
		"asb.production.v1",
		verified.grant.GrantHash,
		verified.grant.Audience,
		verified.statement.Binding.RequestContextSHA256,
		verified.statement.Binding.Nonce,
	}, "\x00")
	if err := validateAcceptanceTime(ctx, clock(), verified, p.GrantAuthority.ClockSkew, p.BindingAuthority.ClockSkew); err != nil {
		return AcceptedIdentity{}, err
	}
	if err := p.Attestation.Verify(ctx, req.Attestation, req.ExpectedBinding.AttestationBinderSHA256, clock()); err != nil {
		return AcceptedIdentity{}, fmt.Errorf("recheck attestation: %w", err)
	}
	if err := p.ReplayCache.MarkUsed(replayKey, replayExpiry); err != nil {
		return AcceptedIdentity{}, fmt.Errorf("commit replay state: %w", err)
	}

	if err := check.recheck(ctx, clock, verified); err != nil {
		return AcceptedIdentity{}, err
	}

	if err := p.Attestation.Verify(ctx, req.Attestation, req.ExpectedBinding.AttestationBinderSHA256, clock()); err != nil {
		return AcceptedIdentity{}, fmt.Errorf("recheck attestation: %w", err)
	}

	if err := validateAcceptanceTime(ctx, clock(), verified, p.GrantAuthority.ClockSkew, p.BindingAuthority.ClockSkew); err != nil {
		return AcceptedIdentity{}, err
	}

	return AcceptedIdentity{
		Issuer:                  verified.assertion.Issuer,
		Agent:                   verified.assertion.Values.Agent,
		TaskID:                  verified.assertion.Values.TaskID,
		DelegationID:            verified.assertion.Values.DelegationID,
		IntentRef:               verified.assertion.Values.IntentRef,
		CapabilityRef:           verified.assertion.Values.CapabilityRef,
		Scopes:                  append([]string(nil), verified.assertion.Values.Scopes...),
		Resources:               append([]string(nil), verified.assertion.Values.Resources...),
		AuthorizationDetails:    append([]string(nil), verified.assertion.Values.AuthorizationDetails...),
		GrantExpiresAt:          verified.grant.ExpiresAt,
		SessionBindingExpiresAt: verified.statement.Binding.ExpiresAt,
		AttestationExpiresAt:    req.Attestation.ExpiresAt,
	}, nil
}

type verifiedIdentity struct {
	verifiedAt time.Time
	grant      identitypolicy.VerifiedGrant
	statement  identitypolicy.VerifiedSessionBindingStatement
	assertion  identitypolicy.Assertion
}

type identityCheck struct {
	grantAuthority   AuthorityPolicy
	bindingAuthority AuthorityPolicy
	policy           identitypolicy.Policy
	grantJWT         string
	bindingJWT       string
	expectedBinding  identitypolicy.Binding
}

// A replay commit can outlast a trust update. Read both sources again and
// reauthenticate the same tokens, including signatures in case a key was
// replaced under the same ID. Failure leaves the replay mark in place.
func (c identityCheck) recheck(ctx context.Context, clock func() time.Time, verified verifiedIdentity) error {
	now := clock()
	if err := validateAcceptanceTime(ctx, now, verified, c.grantAuthority.ClockSkew, c.bindingAuthority.ClockSkew); err != nil {
		return err
	}
	if _, err := c.verify(ctx, now); err != nil {
		return fmt.Errorf("recheck identity: %w", err)
	}
	return validateAcceptanceTime(ctx, clock(), verified, c.grantAuthority.ClockSkew, c.bindingAuthority.ClockSkew)
}

func (c identityCheck) verify(ctx context.Context, now time.Time) (verifiedIdentity, error) {
	grantAuthority, bindingAuthority := c.grantAuthority, c.bindingAuthority
	grantOpts, err := jwtOptions(ctx, grantAuthority, now)
	if err != nil {
		return verifiedIdentity{}, fmt.Errorf("grant authority: %w", err)
	}
	grant, err := clients.VerifyIdentityGrantJWT(c.grantJWT, grantOpts)
	if err != nil {
		return verifiedIdentity{}, fmt.Errorf("verify grant: %w", err)
	}
	if err := validateTokenLifetime(grant.IssuedAt, grant.ExpiresAt, grantAuthority.MaxTokenLifetime); err != nil {
		return verifiedIdentity{}, fmt.Errorf("verify grant: %w", err)
	}

	bindingOpts, err := jwtOptions(ctx, bindingAuthority, now)
	if err != nil {
		return verifiedIdentity{}, fmt.Errorf("binding authority: %w", err)
	}
	statement, err := clients.VerifySessionBindingJWT(c.bindingJWT, bindingOpts)
	if err != nil {
		return verifiedIdentity{}, fmt.Errorf("verify session binding: %w", err)
	}
	if err := validateTokenLifetime(statement.Binding.IssuedAt, statement.Binding.ExpiresAt, bindingAuthority.MaxTokenLifetime); err != nil {
		return verifiedIdentity{}, fmt.Errorf("verify session binding: %w", err)
	}

	// The authenticated JWT parsers above own iat, nbf, and exp validation
	// under each authority's configured skew. These lower-level comparators
	// have no skew setting, so omit their duplicate time checks while retaining
	// every authority, policy, and session-binding comparison. Signed times are
	// never rewritten; commit-time freshness is checked separately below.
	assertion, err := identitypolicy.NewAssertionFromSessionBinding(grant, statement, time.Time{})
	if err != nil {
		return verifiedIdentity{}, fmt.Errorf("bind grant to session: %w", err)
	}
	if err := c.policy.ValidateAssertion(assertion, c.expectedBinding, time.Time{}); err != nil {
		return verifiedIdentity{}, fmt.Errorf("verify expected identity: %w", err)
	}
	return verifiedIdentity{verifiedAt: now, grant: grant, statement: statement, assertion: assertion}, nil
}

func (p Profile) jwtOptions(ctx context.Context, authority AuthorityPolicy, now time.Time) (clients.JWTVerifyOptions, error) {
	return jwtOptions(ctx, authority, now)
}

func jwtOptions(ctx context.Context, authority AuthorityPolicy, now time.Time) (clients.JWTVerifyOptions, error) {
	if isNilInterface(authority.TrustSource) {
		return clients.JWTVerifyOptions{}, ErrMissingTrustSource
	}
	if strings.TrimSpace(authority.ExpectedIssuer) == "" ||
		strings.TrimSpace(authority.ExpectedAudience) == "" || len(authority.ValidMethods) == 0 ||
		authority.MaxTokenLifetime <= 0 || authority.ClockSkew < 0 {
		return clients.JWTVerifyOptions{}, ErrInvalidAuthority
	}
	snapshot, err := authority.TrustSource.Snapshot(ctx)
	if err != nil {
		if errors.Is(err, ErrTrustSourceUnavailable) {
			return clients.JWTVerifyOptions{}, err
		}
		return clients.JWTVerifyOptions{}, fmt.Errorf("%w: %v", ErrTrustSourceUnavailable, err)
	}
	opts := clients.JWTVerifyOptions{
		ExpectedIssuer:   authority.ExpectedIssuer,
		ExpectedAudience: authority.ExpectedAudience,
		ValidMethods:     append([]string(nil), authority.ValidMethods...),
		LocalKeys:        append([]clients.LocalKey(nil), snapshot.Keys...),
		DisabledKeyIDs:   append([]string(nil), snapshot.DisabledKeyIDs...),
		RevokedJWTIDs:    append([]string(nil), snapshot.RevokedTokenIDs...),
		Now:              now,
		ClockSkew:        authority.ClockSkew,
	}
	if err := clients.ValidateJWTVerifyOptions(opts); err != nil {
		return clients.JWTVerifyOptions{}, fmt.Errorf("%w: %v", ErrInvalidAuthority, err)
	}
	return opts, nil
}

func validateTokenLifetime(issuedAt, expiresAt time.Time, maxLifetime time.Duration) error {
	if issuedAt.IsZero() || expiresAt.IsZero() || !expiresAt.After(issuedAt) ||
		maxLifetime <= 0 || expiresAt.Sub(issuedAt) > maxLifetime {
		return ErrInvalidTokenLifetime
	}
	return nil
}

func isNilInterface(value interface{}) bool {
	if value == nil {
		return true
	}
	reflected := reflect.ValueOf(value)
	switch reflected.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Ptr, reflect.Slice:
		return reflected.IsNil()
	default:
		return false
	}
}

func cloneTrustSnapshot(in TrustSnapshot) TrustSnapshot {
	out := TrustSnapshot{
		Keys:            append([]clients.LocalKey(nil), in.Keys...),
		DisabledKeyIDs:  append([]string(nil), in.DisabledKeyIDs...),
		RevokedTokenIDs: append([]string(nil), in.RevokedTokenIDs...),
	}
	return out
}

func earliestTime(values ...time.Time) time.Time {
	var earliest time.Time
	for _, value := range values {
		if value.IsZero() {
			continue
		}
		if earliest.IsZero() || value.Before(earliest) {
			earliest = value
		}
	}
	return earliest
}

func identityReplayExpiry(verified verifiedIdentity, grantSkew, bindingSkew time.Duration) time.Time {
	return earliestTime(
		verified.grant.ExpiresAt.Add(grantSkew),
		verified.statement.Binding.ExpiresAt.Add(bindingSkew),
	)
}

// validateAcceptanceTime runs on both sides of a potentially slow replay commit.
// A consumed nonce stays consumed if the commit crosses a deadline; no identity
// outside its configured freshness window may escape to the application.
func validateAcceptanceTime(ctx context.Context, now time.Time, verified verifiedIdentity, grantSkew, bindingSkew time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	// nbf is validated by the JWT parser and is not retained in these
	// projections. JWT dates are absolute wall times: strip monotonic data
	// before checking regression so a wall-clock correction cannot make a
	// once-valid nbf future during admission.
	if now.IsZero() || now.UTC().Before(verified.verifiedAt.UTC()) {
		return ErrInvalidCurrentTime
	}
	if verified.grant.IssuedAt.After(now.Add(grantSkew)) || verified.statement.Binding.IssuedAt.After(now.Add(bindingSkew)) {
		return identitypolicy.ErrFutureAssertion
	}
	if !now.Before(verified.grant.ExpiresAt.Add(grantSkew)) || !now.Before(verified.statement.Binding.ExpiresAt.Add(bindingSkew)) {
		return identitypolicy.ErrExpiredAssertion
	}
	return nil
}
