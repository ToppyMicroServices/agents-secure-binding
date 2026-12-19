// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0

package production

import (
	"context"
	"errors"
	"time"

	"github.com/ToppyMicroServices/agents-secure-binding/v2/pkg/atls/identitypolicy"
	"github.com/ToppyMicroServices/agents-secure-binding/v2/pkg/clients"
)

var ErrDraft10StaleStatus = errors.New("production: draft-10 authority observation missing, future or stale")

// Draft10Issuer fixes one token role. Both bounds must be positive. This
// profile has zero token clock skew. Status age equal to the bound is valid.
type Draft10Issuer struct {
	Issuer                         string
	ValidMethods                   []string
	MaxTokenLifetime, MaxStatusAge time.Duration
}

// Draft10Profile is an opt-in Direct-Agent verifier for the experimental
// JWT profile. Select immutable policy per authenticated request. The
// expected authorization is the local ceiling for the requested capabilities.
// Attestation and VerifyEvidence must be trusted,
// repeatable, side-effect-free checks against current authority state.
type Draft10Profile struct {
	Audience, EndpointRole, InteractionType, PeerSPKISHA256 string
	PeerMaxStatusAge                                        time.Duration
	Grant, Proof                                            Draft10Issuer
	Policy                                                  identitypolicy.PolicyV2
	Status                                                  Draft10StatusSource
	RequireOrderedDecision                                  bool
	Replay                                                  *Draft10Replay
	ReplayTolerance                                         time.Duration
	Clock                                                   func() time.Time
	Attestation                                             clients.AttestationVerifierV2
	Requirements                                            Draft10Requirements
	VerifyEvidence                                          Draft10EvidenceVerifier
}

func (p Draft10Profile) checkAge(s Draft10Status, now time.Time) error {
	fresh := func(t time.Time, maxAge time.Duration) bool {
		return !t.IsZero() && !t.After(now) && maxAge > 0 && !t.Before(now.Add(-maxAge))
	}
	if s.ActivePeerSPKISHA256 != p.PeerSPKISHA256 {
		return ErrDraft10Channel
	}
	if !fresh(s.PeerObservedAt, p.PeerMaxStatusAge) || !fresh(s.GrantObservedAt, p.Grant.MaxStatusAge) || !fresh(s.ProofObservedAt, p.Proof.MaxStatusAge) {
		return ErrDraft10StaleStatus
	}
	return nil
}

type draft10Tokens struct {
	grant identitypolicy.VerifiedGrantV2
	proof identitypolicy.VerifiedSessionBindingStatementV2
}

func (p Draft10Profile) authenticate(ctx context.Context, req Draft10Request, s Draft10Status, now time.Time) (draft10Tokens, error) {
	var out draft10Tokens
	if err := p.checkAge(s, now); err != nil {
		return out, err
	}
	options := func(issuer Draft10Issuer, snapshot TrustSnapshot) (clients.JWTVerifyOptions, error) {
		for _, alg := range issuer.ValidMethods {
			if alg != "EdDSA" && alg != "ES256" {
				return clients.JWTVerifyOptions{}, ErrInvalidAuthority
			}
		}
		return jwtOptions(ctx, AuthorityPolicy{
			ExpectedIssuer: issuer.Issuer, ExpectedAudience: p.Audience, ValidMethods: issuer.ValidMethods,
			MaxTokenLifetime: issuer.MaxTokenLifetime, TrustSource: StaticTrustSource{Trust: snapshot},
		}, now)
	}
	grant, err := options(p.Grant, s.Grant)
	if err != nil {
		return out, err
	}
	proof, err := options(p.Proof, s.Proof)
	if err != nil {
		return out, err
	}
	out.grant, err = clients.VerifyIdentityGrantJWTV2(req.GrantJWT, grant)
	if err != nil {
		return out, err
	}
	if err = validateTokenLifetime(out.grant.IssuedAt, out.grant.ExpiresAt, p.Grant.MaxTokenLifetime); err != nil {
		return out, err
	}
	out.proof, err = clients.VerifySessionBindingJWTV2(req.ProofJWT, proof)
	if err != nil {
		return out, err
	}
	b := out.proof.Binding
	return out, validateTokenLifetime(b.IssuedAt, b.ExpiresAt, p.Proof.MaxTokenLifetime)
}

type draft10Preparation struct {
	identitypolicy.PreparedAssertionV2
	appraisal *identitypolicy.VerifiedAttestationResultV2
}

func (p Draft10Profile) prepare(req Draft10Request, expected identitypolicy.BindingV2, tokens draft10Tokens, now time.Time) (draft10Preparation, error) {
	var empty draft10Preparation
	assertion, err := identitypolicy.NewAssertionFromSessionBindingV2(tokens.grant, tokens.proof, now)
	if err != nil {
		return empty, err
	}
	if tokens.grant.Values.DelegationID != "" && p.Policy.Expected.DelegationID == "" {
		return empty, ErrDraft10Evidence
	}
	if err = identitypolicy.ValidateAcceptedBindingV2(tokens.proof.Binding, expected, now); err != nil {
		return empty, err
	}
	f := req.Freshness
	if req.NonceExpiresAt.IsZero() || f.LocalPolicyExpiresAt.IsZero() {
		return empty, identitypolicy.ErrMissingAcceptanceInputV2
	}
	for _, cert := range req.TLS.VerifiedChains[0] {
		if cert == nil || now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) {
			return empty, ErrDraft10Channel
		}
		f.EndpointCredentialExpiresAt = earliestTime(f.EndpointCredentialExpiresAt, cert.NotAfter)
	}
	f.LocalPolicyExpiresAt = earliestTime(f.LocalPolicyExpiresAt, req.NonceExpiresAt, req.Interaction.PreviousExpiry)
	inputs := identitypolicy.AcceptanceInputsV2{
		Profile:   identitypolicy.ProfileSelectionV2{ProfileType: clients.TokenTypeSessionBinding, ProfileVersion: clients.ProfileVersionV2, BindingProfile: "draft-10-direct", ProtocolID: draft10Protocol},
		Freshness: f,
	}
	if p.Attestation != nil {
		result, err := p.Attestation(tokens.grant, tokens.proof, expected)
		if err != nil {
			return empty, err
		}
		inputs.AttestationResult = &result
	} else if p.Requirements.requiresAttestation() {
		return empty, ErrMissingAttestationPolicy
	}
	policy, err := p.Policy.ForRequestedAuthorization(req.RequestedAuthorization)
	if err != nil {
		return empty, err
	}
	prepared, err := identitypolicy.PrepareAssertionV2(policy, assertion, expected, now, inputs)
	if err != nil {
		return empty, err
	}
	return draft10Preparation{prepared, inputs.AttestationResult}, nil
}

// Extend retention independently of the earliest assertion expiry. Changing
// any field other than audience and nonce never changes the replay key.
type draft10Retention struct {
	replay *Draft10Replay
	until  time.Time
}

func (r draft10Retention) MarkUsed(key string, until time.Time) error {
	if r.until.Before(until) {
		return identitypolicy.ErrReplayUnavailable
	}
	return r.replay.MarkUsed(key, r.until)
}

// Verify returns the zero assertion on every failure. A late rejection
// leaves all possible and confirmed reservations intact.
func (p Draft10Profile) Verify(ctx context.Context, req Draft10Request) (identitypolicy.AcceptedAssertionV2, error) {
	var empty identitypolicy.AcceptedAssertionV2
	if ctx == nil {
		return empty, ErrMissingContext
	}
	if err := ctx.Err(); err != nil {
		return empty, err
	}
	if p.Clock == nil || p.ReplayTolerance < 0 {
		return empty, ErrInvalidCurrentTime
	}
	if !p.Policy.Enabled() || !p.Policy.Require.D3 || !p.Policy.Require.D6 || !p.Policy.Require.D7 {
		return empty, ErrMissingPolicy
	}
	if (p.Requirements.ParentGrantHash != "") != (p.Policy.Expected.DelegationID != "") {
		return empty, ErrDraft10Evidence
	}
	if isNilInterface(p.Status) {
		return empty, ErrMissingTrustSource
	}
	authority, ordered := p.Status.(Draft10DecisionAuthority)
	if p.RequireOrderedDecision && !ordered {
		return empty, ErrInvalidAuthority
	}
	epoch := p.Replay.Epoch()
	if epoch == 0 {
		return empty, identitypolicy.ErrReplayUnavailable
	}
	expected, err := p.Binding(req)
	if err != nil {
		return empty, err
	}
	initial, err := p.Status.Snapshot(ctx)
	if err != nil {
		return empty, err
	}
	start := p.Clock()
	if start.IsZero() {
		return empty, ErrInvalidCurrentTime
	}
	tokens, err := p.authenticate(ctx, req, initial, start)
	if err != nil {
		return empty, err
	}
	prepared, err := p.prepare(req, expected, tokens, start)
	if err != nil {
		return empty, err
	}
	scope := Draft10Scope{Actor: tokens.grant.Values.Agent, GrantHash: tokens.grant.GrantHash, BindingContextSHA256: expected.BindingContextSHA256, TLSExporterSHA256: expected.TLSExporterSHA256}
	evidenceExpiry, err := p.Requirements.check(ctx, scope, p.VerifyEvidence, start)
	if err != nil {
		return empty, err
	}
	until := prepared.ReplayRetainUntil()
	if req.NonceExpiresAt.After(until) {
		until = req.NonceExpiresAt
	}
	until = until.Add(p.ReplayTolerance)
	if err = ctx.Err(); err != nil {
		return empty, err
	}
	if !evidenceExpiry.IsZero() && !p.Clock().Before(evidenceExpiry) {
		return empty, identitypolicy.ErrExpiredAssertion
	}
	if p.Replay.Epoch() != epoch {
		return empty, identitypolicy.ErrReplayUnavailable
	}
	accepted, err := identitypolicy.CommitPreparedAssertionV2(draft10Retention{p.Replay, until}, prepared.PreparedAssertionV2, p.Clock)
	if err != nil {
		return empty, err
	}
	accepted.ReplayCommit.RetainUntil = until

	// Refresh external appraisals outside the decision authority's lock.
	// Neither a refresh nor a channel replacement can extend an old deadline.
	if p.Attestation != nil {
		again, err := p.Attestation(tokens.grant, tokens.proof, expected)
		if err != nil {
			return empty, err
		}
		// Reappraise the same result. A changed appraisal needs a fresh attempt.
		if again != *prepared.appraisal {
			return empty, identitypolicy.ErrInvalidAttestationV2
		}
	}
	finalEvidence, err := p.Requirements.check(ctx, scope, p.VerifyEvidence, p.Clock())
	if err != nil {
		return empty, err
	}
	accepted.Expiry = earliestTime(accepted.Expiry, evidenceExpiry, finalEvidence)

	// Under ordered semantics the decision linearizes inside Decide. For
	// snapshot semantics, later updates take effect at the next read.
	var final Draft10Status
	release := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if p.Replay.Epoch() != epoch {
			return identitypolicy.ErrReplayUnavailable
		}
		now := p.Clock()
		if now.Before(start) {
			return ErrInvalidCurrentTime
		}
		if !now.Before(accepted.Expiry) {
			return identitypolicy.ErrExpiredAssertion
		}
		return p.checkAge(final, now)
	}
	decide := func(status Draft10Status) error {
		final = status
		if _, err := p.authenticate(ctx, req, final, p.Clock()); err != nil {
			return err
		}
		return release()
	}
	if p.RequireOrderedDecision {
		called := false
		var decisionErr error
		err = authority.Decide(ctx, func(status Draft10Status) error {
			if called {
				decisionErr = ErrInvalidAuthority
			} else {
				called = true
				decisionErr = decide(status)
			}
			return decisionErr
		})
		if err != nil {
			return empty, err
		}
		if !called {
			return empty, ErrInvalidAuthority
		}
		if decisionErr != nil {
			return empty, decisionErr
		}
	} else {
		status, err := p.Status.Snapshot(ctx)
		if err != nil {
			return empty, err
		}
		if err = decide(status); err != nil {
			return empty, err
		}
	}
	if err = release(); err != nil {
		return empty, err
	}
	return accepted, nil
}
