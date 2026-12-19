// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0

package agtp

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/ToppyMicroServices/agents-secure-binding/v2/pkg/agtp/gatewayroute"
	"github.com/ToppyMicroServices/agents-secure-binding/v2/pkg/atls/identitypolicy"
	"github.com/ToppyMicroServices/agents-secure-binding/v2/pkg/atls/sbaipv2"
)

// Draft10GatewayProfile is a private, experimental JWT adapter for the routed
// cases in draft-10. It retains the legacy JWT envelopes and claim checks.
// It does not implement the full draft-10 session-proof wire format.
const Draft10GatewayProfile = "asb-experimental-routed-jwt-10"

// Draft10GatewayValidity bounds a trusted status result. ObservedAt is the
// oldest source observation used, never the time a cache entry was read.
// ExpiresAt includes the earliest applicable key or credential expiry.
type Draft10GatewayValidity struct {
	Current               bool
	ObservedAt, ExpiresAt time.Time
}

// Draft10GatewaySignerStatus is a complete, issuer-scoped trust snapshot
// for one JWT role, including key status and token revocations.
type Draft10GatewaySignerStatus struct {
	Draft10GatewayValidity
	Keys          []LocalKey
	RevokedJWTIDs []string
}

// Draft10GatewayStatus supplies independent final reads for the request.
// Updates take effect at each source's final read. There is no global ordering.
type Draft10GatewayStatus struct {
	Grant, Holder, Route Draft10GatewaySignerStatus
	Upstream, Gateway    Draft10GatewayValidity
}

// Draft10GatewayOptions is verifier-local policy for one attempt. Configure
// separate issuer-scoped signing keys per role, and bind the route issuer to
// GatewaySPKI (SHA-256 of the TLS client SPKI). The holder uses its TLS key
// for signing, with the local SHA-256 SPKI pin as its kid. Nonces are
// independent, unpredictable challenges in the same audience namespace,
// encoded as unpadded base64url. Their shared deadline is exclusive, with no
// clock tolerance. MaxTTL runs from the first check. MaxStatusAge is inclusive
// at release. Clock overrides all per-JWT test clocks.
//
// FinalStatus is a trusted, mandatory post-reservation lookup. It must check
// the exact upstream credential identified by the signed observation, and
// the gateway credential identified by the SHA-256 of its leaf DER. A legacy
// route alone supplies no upstream credential expiry. Fail if unavailable.
type Draft10GatewayOptions struct {
	Profile                 string
	EarlyData               bool // original arrival, supplied by the receiving transport
	Grant, Holder, Route    JWTVerifyOptions
	Expected                gatewayroute.ExpectedRoute
	GatewaySPKI             [sha256.Size]byte
	HolderNonce, RouteNonce string
	ChallengeExpiresAt      time.Time
	Clock                   func() time.Time
	ReserveBoth             gatewayroute.ReserveBoth
	MaxTTL, MaxStatusAge    time.Duration
	FinalStatus             func(gatewayroute.Assertion, [sha256.Size]byte) (Draft10GatewayStatus, error)
}

// Draft10GatewayResult identifies the peer separately from the actor whose
// grant was exercised. No human attribution or application approval is inferred.
type Draft10GatewayResult struct {
	Peer, Actor, GrantHash, RequestContextSHA256, RouteID string
	ExpiresAt                                             time.Time
}

// VerifyDraft10GatewayRouteJWT checks the routed identity for an authenticated,
// canonical operation on the backend's current mTLS connection. The caller
// supplies that connection's server-side state and the exact operation bytes
// including the task and target. It must map the operation to the local route
// and required scope. The gateway's signed agent-hok-verified observation
// attests to its own channel checks on the exact holder JWT. The backend also
// verifies that JWT and reserves both challenges. This gate does not authorize
// external effects, appraise attestation or implement a revocation service.
func VerifyDraft10GatewayRouteJWT(grantJWT, holderJWT, routeJWT string, operation []byte, state *tls.ConnectionState, opts Draft10GatewayOptions) (Draft10GatewayResult, error) {
	var reject Draft10GatewayResult
	if opts.Profile != Draft10GatewayProfile {
		return reject, ErrUnsupportedVersion
	}
	if opts.ReserveBoth == nil {
		return reject, ErrMissingReplayCache
	}
	if opts.FinalStatus == nil || opts.MaxStatusAge <= 0 || opts.MaxTTL <= 0 {
		return reject, gatewayroute.ErrMissingExpected
	}
	if opts.Clock == nil {
		opts.Clock = time.Now
	}
	now := opts.Clock()
	if now.IsZero() || !now.Before(opts.ChallengeExpiresAt) {
		return reject, gatewayroute.ErrExpired
	}
	if len(operation) == 0 || routeJWT == "" || holderJWT == "" || grantJWT == "" {
		return reject, gatewayroute.ErrMissingObserved
	}
	if err := opts.validateLocalRoute(); err != nil {
		return reject, err
	}
	if opts.EarlyData || state == nil || !state.HandshakeComplete || state.DidResume || state.Version != tls.VersionTLS13 ||
		len(state.VerifiedChains) == 0 || len(state.VerifiedChains[0]) == 0 || len(state.PeerCertificates) == 0 ||
		state.PeerCertificates[0] == nil || state.VerifiedChains[0][0] == nil ||
		!state.PeerCertificates[0].Equal(state.VerifiedChains[0][0]) ||
		sha256.Sum256(state.PeerCertificates[0].RawSubjectPublicKeyInfo) != opts.GatewaySPKI {
		return reject, gatewayroute.ErrMismatch
	}
	opts.Grant.Now, opts.Holder.Now, opts.Route.Now = now, now, now
	grant, err := VerifyIdentityGrantJWT(grantJWT, opts.Grant)
	if err != nil {
		return reject, err
	}
	holder, err := VerifySessionBindingJWT(holderJWT, opts.Holder)
	if err != nil {
		return reject, err
	}
	if err := identitypolicy.ValidateSessionBindingStatement(grant, holder, now); err != nil {
		return reject, err
	}
	route, err := VerifyGatewayRouteAssertionJWT(routeJWT, opts.Route)
	if err != nil {
		return reject, err
	}
	channel, err := draft10HopBinding(state, "gateway-to-verifier", grantJWT, operation, opts.Expected, opts.RouteNonce)
	if err != nil {
		return reject, err
	}
	if err := validateGatewayRouteAcceptance(route, grant.GrantHash, channel, draft10SHA256([]byte(holderJWT)), true); err != nil {
		return reject, err
	}
	if err := opts.validateObservation(grant, holder, route, operation, now); err != nil {
		return reject, err
	}
	// A store call can cross a deadline. Withhold the result on expiry both
	// before and after insertion, preserving all possible commits.
	deadline := now.Add(opts.MaxTTL)
	retainUntil := opts.ChallengeExpiresAt
	if retainUntil.Before(deadline) {
		deadline = retainUntil
	}
	for _, end := range []time.Time{grant.ExpiresAt, holder.Binding.ExpiresAt, route.ExpiresAt} {
		if end.Before(deadline) {
			deadline = end
		}
		if end.After(retainUntil) {
			retainUntil = end
		}
	}
	for _, cert := range state.VerifiedChains[0] {
		if cert == nil || now.Before(cert.NotBefore) {
			return reject, gatewayroute.ErrMismatch
		}
		if cert.NotAfter.Before(deadline) {
			deadline = cert.NotAfter
		}
	}
	confirmed, err := opts.commit(now, deadline, retainUntil)
	if err != nil {
		return reject, err
	}
	status, err := opts.FinalStatus(route, sha256.Sum256(state.PeerCertificates[0].Raw))
	if err != nil {
		return reject, err
	}
	expiry, err := opts.finalCheck(status, confirmed, deadline, grantJWT, holderJWT, routeJWT)
	if err != nil {
		return reject, err
	}
	return Draft10GatewayResult{
		Peer: route.Issuer, Actor: grant.Values.Agent, GrantHash: grant.GrantHash,
		RequestContextSHA256: route.RequestContextSHA256, RouteID: route.RouteID, ExpiresAt: expiry,
	}, nil
}

func (o Draft10GatewayOptions) validateLocalRoute() error {
	e := o.Expected
	for _, value := range []string{
		e.Issuer, e.Audience, e.RouteID, e.PolicyID, e.TaskID,
		e.Tenant, e.AuthorityScope, e.TargetAgent, e.TargetWorkload, e.TargetAgentKeyThumbprint,
	} {
		if strings.TrimSpace(value) == "" {
			return gatewayroute.ErrMissingExpected
		}
	}
	if e.Issuer == e.TargetAgent || o.Route.ExpectedIssuer != e.Issuer || o.Holder.ExpectedIssuer != e.TargetAgent ||
		o.Route.ExpectedAudience != e.Audience || o.Grant.ExpectedAudience != e.Audience || o.Holder.ExpectedAudience != e.Audience ||
		o.HolderNonce == o.RouteNonce {
		return gatewayroute.ErrMismatch
	}
	for _, nonce := range []string{o.HolderNonce, o.RouteNonce} {
		raw, err := base64.RawURLEncoding.Strict().DecodeString(nonce)
		if err != nil || len(raw) < sbaipv2.MinVerifierNonceLength || base64.RawURLEncoding.EncodeToString(raw) != nonce {
			return gatewayroute.ErrMismatch
		}
	}
	return nil
}

func (o Draft10GatewayOptions) validateObservation(grant identitypolicy.VerifiedGrant, holder identitypolicy.VerifiedSessionBindingStatement, route gatewayroute.Assertion, operation []byte, now time.Time) error {
	e := o.Expected
	request := draft10SHA256(operation)
	if grant.IssuedAt.IsZero() || holder.Binding.IssuedAt.IsZero() ||
		grant.Values.Agent != e.TargetAgent || grant.Values.Workload != e.TargetWorkload ||
		grant.Values.Tenant != e.Tenant || grant.Values.TaskID != e.TaskID ||
		!slices.Contains(grant.Values.Scopes, e.AuthorityScope) ||
		grant.ConfirmationKey != holder.SignerKey || holder.SignerKey != e.TargetAgentKeyThumbprint ||
		holder.Binding.LeafPublicKeySHA256 != e.TargetAgentKeyThumbprint ||
		!draft10Digest(e.TargetAgentKeyThumbprint) || !draft10Digest(holder.Binding.TLSExporterSHA256) ||
		route.UpstreamAuthn != "agent-hok-verified" || route.UpstreamPeer != e.TargetAgent || route.NextHop != e.Audience ||
		route.Nonce != o.RouteNonce || holder.Binding.Nonce != o.HolderNonce ||
		holder.Binding.RequestContextSHA256 != request || holder.Binding.AttestationBinderSHA256 != "" ||
		(e.RequestContextSHA256 != "" && e.RequestContextSHA256 != request) {
		return gatewayroute.ErrMismatch
	}
	e.RequestContextSHA256 = request
	// Validate just the signed route here. The legacy optional holder check
	// requires a shared nonce. The mandatory, independently signed holder
	// above has its own challenge and is linked by its exact JWT digest.
	e.RequireAgentHolderOfKeyProof = false
	return gatewayroute.Validate(route, nil, e, gatewayroute.Options{Now: now})
}

func draft10HopBinding(state *tls.ConnectionState, hop, grantJWT string, operation []byte, e gatewayroute.ExpectedRoute, nonce string) (string, error) {
	rawNonce, err := base64.RawURLEncoding.Strict().DecodeString(nonce)
	if err != nil {
		return "", err
	}
	context, err := sbaipv2.EncodeContext(sbaipv2.ContextInputs{
		EndpointRole: "client-tls-endpoint", InteractionType: hop,
		ProtocolID: Draft10GatewayProfile, Audience: e.Audience,
		GrantHash:   sha256.Sum256([]byte(identityGrantJWTHashSeed + grantJWT)),
		TaskContext: operation, TargetContext: []byte(e.TargetAgent), VerifierNonce: rawNonce,
	})
	if err != nil {
		return "", err
	}
	ekm, err := state.ExportKeyingMaterial("EXPERIMENTAL-ASB-Routed-JWT-10", context, sbaipv2.ExporterLength)
	if err != nil {
		return "", err
	}
	return draft10SHA256(ekm), nil
}

func draft10SHA256(data []byte) string {
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func draft10Digest(value string) bool {
	raw, err := hex.DecodeString(strings.TrimPrefix(value, "sha256:"))
	return err == nil && len(raw) == sha256.Size && value == "sha256:"+hex.EncodeToString(raw)
}

func (o Draft10GatewayOptions) commit(start, deadline, retainUntil time.Time) (time.Time, error) {
	key := func(nonce string) (string, error) {
		return identitypolicy.SessionReplayKeyV2(identitypolicy.VerifiedSessionBindingStatementV2{
			Audience: o.Expected.Audience, Binding: identitypolicy.BindingV2{VerifierNonce: nonce},
		})
	}
	holder, err := key(o.HolderNonce)
	if err != nil {
		return time.Time{}, err
	}
	route, err := key(o.RouteNonce)
	if err != nil {
		return time.Time{}, err
	}
	before := o.Clock()
	if before.Before(start) || !before.Before(deadline) {
		return time.Time{}, gatewayroute.ErrExpired
	}
	if err := o.ReserveBoth(holder, route, retainUntil); err != nil {
		if errors.Is(err, identitypolicy.ErrReplayDetected) {
			return time.Time{}, gatewayroute.ErrReplayDetected
		}
		return time.Time{}, err
	}
	after := o.Clock()
	if after.Before(before) || !after.Before(deadline) {
		return time.Time{}, gatewayroute.ErrExpired
	}
	return after, nil
}

func (o Draft10GatewayOptions) finalCheck(s Draft10GatewayStatus, confirmed, deadline time.Time, grant, holder, route string) (time.Time, error) {
	// Recheck the same bytes under the original issuer, audience and method
	// restrictions, using only the new snapshot for signing keys and status.
	current := func(opts JWTVerifyOptions, status Draft10GatewaySignerStatus) JWTVerifyOptions {
		opts.Now, opts.KeyFunc, opts.LocalKeys = confirmed, nil, status.Keys
		opts.RevokedJWTIDs = status.RevokedJWTIDs
		return opts
	}
	if _, err := VerifyIdentityGrantJWT(grant, current(o.Grant, s.Grant)); err != nil {
		return time.Time{}, err
	}
	if _, err := VerifySessionBindingJWT(holder, current(o.Holder, s.Holder)); err != nil {
		return time.Time{}, err
	}
	if _, err := VerifyGatewayRouteAssertionJWT(route, current(o.Route, s.Route)); err != nil {
		return time.Time{}, err
	}
	at := o.Clock()
	for _, v := range []Draft10GatewayValidity{
		s.Grant.Draft10GatewayValidity, s.Holder.Draft10GatewayValidity, s.Route.Draft10GatewayValidity, s.Upstream, s.Gateway,
	} {
		if !v.Current || v.ObservedAt.IsZero() || v.ObservedAt.After(at) || v.ObservedAt.Before(at.Add(-o.MaxStatusAge)) {
			return time.Time{}, gatewayroute.ErrMismatch
		}
		if v.ExpiresAt.Before(deadline) {
			deadline = v.ExpiresAt
		}
	}
	if at.Before(confirmed) || !at.Before(deadline) {
		return time.Time{}, gatewayroute.ErrExpired
	}
	return deadline, nil
}
