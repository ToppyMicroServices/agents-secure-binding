// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0

package production

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"

	"github.com/ToppyMicroServices/agents-secure-binding/v2/pkg/atls/identitypolicy"
	"github.com/ToppyMicroServices/agents-secure-binding/v2/pkg/clients"
	"github.com/golang-jwt/jwt/v5"
)

type direct10 struct {
	p        Draft10Profile
	r        Draft10Request
	now      time.Time
	key      ed25519.PrivateKey
	server   *httptest.Server
	registry *Draft10Registry
	store    *recordingReplayCache
	onCommit func()
}

func (f *direct10) MarkUsed(key string, until time.Time) error {
	if err := f.store.MarkUsed(key, until); err != nil {
		return err
	}
	if f.onCommit != nil {
		f.onCommit()
	}
	return nil
}

func (f *direct10) connect(t *testing.T) *tls.ConnectionState {
	t.Helper()
	c := f.server.Client()
	c.CloseIdleConnections()
	resp, err := c.Get(f.server.URL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.TLS == nil || resp.TLS.Version != tls.VersionTLS13 || len(resp.TLS.VerifiedChains) == 0 {
		t.Fatal("expected verified TLS 1.3 server")
	}
	return resp.TLS
}

func sign10(t *testing.T, key ed25519.PrivateKey, kid, typ string, claims jwt.MapClaims) string {
	t.Helper()
	token := jwt.NewWithClaims(jwt.SigningMethodEdDSA, claims)
	token.Header["kid"], token.Header["typ"] = kid, typ
	s, err := token.SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func newDirect10(t *testing.T) *direct10 {
	t.Helper()
	return newDirect10WithGrant(t, nil)
}

func newDirect10WithGrant(t *testing.T, configure func(jwt.MapClaims)) *direct10 {
	t.Helper()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	t.Cleanup(server.Close)
	manager, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	actor, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	f := &direct10{now: now, key: key, server: server, store: &recordingReplayCache{seen: make(map[string]time.Time)}}
	state := f.connect(t)
	spki := draft10Hash(sha256.Sum256(state.PeerCertificates[0].RawSubjectPublicKeyInfo))
	f.registry = NewDraft10Registry(Draft10Status{
		Grant:           TrustSnapshot{Keys: []clients.LocalKey{{KeyID: testManagerKeyID, Key: manager}}},
		Proof:           TrustSnapshot{Keys: []clients.LocalKey{{KeyID: testAgentKeyID, Key: actor}}},
		GrantObservedAt: now, ProofObservedAt: now, ActivePeerSPKISHA256: spki, PeerObservedAt: now,
	})
	clock := func() time.Time { return f.now }
	f.p = Draft10Profile{
		Audience: testAudience, EndpointRole: "server-tls-endpoint", InteractionType: "agent-to-tool",
		PeerSPKISHA256: spki, PeerMaxStatusAge: 2 * time.Minute,
		Grant: Draft10Issuer{testManagerIssuer, []string{"EdDSA"}, 2 * time.Minute, 10 * time.Second},
		Proof: Draft10Issuer{"agent-a", []string{"EdDSA"}, 2 * time.Minute, 2 * time.Minute},
		Policy: identitypolicy.PolicyV2{
			Mode: identitypolicy.ModeRequired, SetMode: identitypolicy.SetModeContainsAll,
			Require:               identitypolicy.RequirementsV2{D3: true, D4: true, D5: true, D6: true, D7: true},
			Expected:              identitypolicy.Values{Service: "billing", Agent: "agent-a", TaskID: "dispute-1"},
			ExpectedTarget:        identitypolicy.TargetV2{Resource: "invoice:17", Operation: "invoice:read"},
			ExpectedAuthorization: identitypolicy.AuthorizationV2{Scopes: []string{"invoice:read"}},
		},
		Replay: NewDraft10Replay(clock), Clock: clock, Status: f.registry,
	}
	qualifyReplayForTest(t, f.p.Replay, f)
	f.r = Draft10Request{
		TLS: state, TaskContext: []byte("dispute-1"), TargetContext: []byte("invoice:17/read"),
		Interaction:            Draft10Interaction{Kind: "direct"},
		RequestedAuthorization: identitypolicy.AuthorizationV2{Scopes: []string{"invoice:read"}},
		VerifierNonce:          NewDraft10Nonce(), NonceExpiresAt: now.Add(40 * time.Second),
		Freshness: identitypolicy.FreshnessInputsV2{EvidenceChallengeExpiresAt: now.Add(50 * time.Second), LocalPolicyExpiresAt: now.Add(time.Minute)},
	}
	grant := jwt.MapClaims{
		"iss": testManagerIssuer, "aud": testAudience, "sub": "agent-a", "jti": "grant-1", "iat": now.Unix(), "exp": now.Add(time.Minute).Unix(),
		clients.ClaimTokenType: clients.TokenTypeIdentityGrant, clients.ClaimProfileVersion: clients.ProfileVersion,
		"cnf": map[string]string{"kid": testAgentKeyID}, "service": "billing", "agent": "agent-a", "task_id": "dispute-1",
		"target_resource": "invoice:17", "target_operation": "invoice:read", "scope": "invoice:read invoice:update",
	}
	if configure != nil {
		configure(grant)
	}
	f.r.GrantJWT = sign10(t, priv, testManagerKeyID, clients.IdentityGrantJWTTypeV2, grant)
	f.sign(t, "proof-1")
	return f
}

func (f *direct10) sign(t *testing.T, id string) {
	t.Helper()
	b, err := f.p.Binding(f.r)
	if err != nil {
		t.Fatal(err)
	}
	f.signBinding(t, id, b)
}

func (f *direct10) signBinding(t *testing.T, id string, b identitypolicy.BindingV2) {
	t.Helper()
	claims := jwt.MapClaims{
		"iss": "agent-a", "aud": testAudience, "jti": id, "iat": f.now.Unix(), "exp": f.now.Add(time.Minute).Unix(),
		clients.ClaimTokenType: clients.TokenTypeSessionBinding, clients.ClaimProfileVersion: clients.ProfileVersionV2,
		"grant_hash": clients.IdentityGrantHash(f.r.GrantJWT), "endpoint_role": b.EndpointRole, "interaction_type": b.InteractionType,
		"accepted_endpoint_spki_sha256": b.AcceptedEndpointSPKISHA256, "tls_exporter_sha256": b.TLSExporterSHA256,
		"binding_context_sha256": b.BindingContextSHA256, "verifier_nonce": b.VerifierNonce,
	}
	if b.AttestationBinderSHA256 != "" {
		claims["attestation_binder_sha256"] = b.AttestationBinderSHA256
	}
	f.r.ProofJWT = sign10(t, f.key, testAgentKeyID, clients.SessionBindingJWTTypeV2, claims)
}

func (f *direct10) reject(t *testing.T, want error, marks int) {
	t.Helper()
	a, err := f.p.Verify(t.Context(), f.r)
	if !errors.Is(err, want) || !reflect.DeepEqual(a, identitypolicy.AcceptedAssertionV2{}) || f.store.count() != marks {
		t.Fatalf("expected %v, zero assertion and %d marks, got %v, actor %q and %d marks", want, marks, err, a.AcceptedActor.ID, f.store.count())
	}
}

func (f *direct10) accept(t *testing.T) identitypolicy.AcceptedAssertionV2 {
	t.Helper()
	a, err := f.p.Verify(t.Context(), f.r)
	if err != nil || a.AcceptedActor.ID != "agent-a" || !reflect.DeepEqual(a.EffectiveAuthorization.Scopes, []string{"invoice:read"}) || f.store.count() == 0 {
		t.Fatalf("acceptance: %v, actor %q, scopes %v, marks %d", err, a.AcceptedActor.ID, a.EffectiveAuthorization.Scopes, f.store.count())
	}
	return a
}

func TestDraft10Case19ReverseParent(t *testing.T) {
	f := newDirect10(t)
	i := Draft10Interaction{Kind: "reverse", MessageDirection: "recipient-to-caller", ParentTaskRef: "task-1", AuthorizedReverseOperation: "invoice:read"}
	f.r.Interaction = i
	f.reject(t, ErrDraft10Context, 0)
	i.ParentInvocationID = "parent-1"
	f.r.Interaction = i
	// A correctly signed proof over this operation and connection omits
	// only the parent invocation from its length-prefixed task tuple.
	var task []byte
	for _, v := range []string{string(f.r.TaskContext), i.Kind, i.MessageDirection, i.ParentTaskRef, i.AuthorizedReverseOperation} {
		task = binary.BigEndian.AppendUint32(task, uint32(len(v)))
		task = append(task, v...)
	}
	b, err := f.p.bindingForTask(f.r, task)
	if err != nil {
		t.Fatal(err)
	}
	f.signBinding(t, "missing-parent", b)
	f.reject(t, identitypolicy.ErrMismatch, 0)
	f.sign(t, "reverse")
	f.r.Interaction.ParentInvocationID = "parent-2"
	f.reject(t, identitypolicy.ErrMismatch, 0)
	f.r.Interaction = i
	f.accept(t)
}

func TestDraft10Case20Callback(t *testing.T) {
	f := newDirect10(t)
	f.accept(t)
	f.r.TLS = f.connect(t)
	// Even before changing the callback context the exporter must differ.
	f.reject(t, identitypolicy.ErrMismatch, 1)
	f.r.Interaction = Draft10Interaction{Kind: "callback", MessageDirection: "recipient-to-caller", ParentInvocationID: "parent-1", ParentTaskRef: "task-1"}
	f.reject(t, identitypolicy.ErrMismatch, 1)
	f.r.VerifierNonce = NewDraft10Nonce()
	f.sign(t, "callback")
	f.accept(t)
}

func TestDraft10Case21Continuation(t *testing.T) {
	f := newDirect10(t)
	f.r.NonceExpiresAt = f.now.Add(20 * time.Second)
	previous := f.accept(t)
	for _, id := range []string{"continued-1", "continued-2"} {
		f.r.TLS = f.connect(t)
		f.r.VerifierNonce = NewDraft10Nonce()
		f.r.NonceExpiresAt = f.now.Add(50 * time.Second)
		f.r.Interaction = Draft10Interaction{Kind: "continuation", SessionRef: "session-7", PreviousExpiry: previous.Expiry}
		f.r.ProofJWT = ""
		f.reject(t, clients.ErrInvalidJWTEncoding, f.store.count())
		f.sign(t, id)
		previous = f.accept(t)
		if !previous.Expiry.Equal(f.now.Add(20 * time.Second)) {
			t.Fatal("continuation extended prior expiry")
		}
	}
}

func (f *direct10) change(t *testing.T, update func(*Draft10Status)) {
	t.Helper()
	s, err := f.registry.Snapshot(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	update(&s)
	if err = f.registry.Replace(s); err != nil {
		t.Fatal(err)
	}
}

func TestDraft10Case33DisabledKey(t *testing.T) {
	f := newDirect10(t)
	f.onCommit = func() { f.change(t, func(s *Draft10Status) { s.Proof.DisabledKeyIDs = []string{testAgentKeyID} }) }
	f.reject(t, clients.ErrDisabledKeyID, 1)
	f.change(t, func(s *Draft10Status) { s.Proof.DisabledKeyIDs = nil })
	f.reject(t, identitypolicy.ErrReplayDetected, 1)
}

func TestDraft10Case34GrantStatusAge(t *testing.T) {
	f := newDirect10(t)
	f.onCommit = func() { f.now = f.now.Add(f.p.Grant.MaxStatusAge + time.Nanosecond) }
	f.reject(t, ErrDraft10StaleStatus, 1)
	f.change(t, func(s *Draft10Status) { s.GrantObservedAt = f.now })
	f.reject(t, identitypolicy.ErrReplayDetected, 1)
}

func TestDraft10Case35EarlyData(t *testing.T) {
	f := newDirect10(t)
	f.r.EarlyData = true
	f.reject(t, ErrDraft10Channel, 0)
	f.r.EarlyData = false
	f.accept(t)
}

func TestDraft10Case40StaleCache(t *testing.T) {
	f := newDirect10(t)
	f.now = f.now.Add(12 * time.Second)
	f.p.Grant.MaxStatusAge = time.Minute
	f.p.Proof.MaxStatusAge = 10 * time.Second
	f.reject(t, ErrDraft10StaleStatus, 0)
	f.change(t, func(s *Draft10Status) { s.ProofObservedAt = f.now })
	f.accept(t)
}

type ordered10 struct {
	*Draft10Registry
	beforeDecision func()
	afterDecision  func()
}

func (a ordered10) Decide(ctx context.Context, decide func(Draft10Status) error) error {
	if a.beforeDecision != nil {
		a.beforeDecision()
	}
	err := a.Draft10Registry.Decide(ctx, decide)
	if a.afterDecision != nil {
		a.afterDecision()
	}
	return err
}

func TestDraft10Case41OrderedRevocation(t *testing.T) {
	f := newDirect10(t)
	f.p.RequireOrderedDecision = true
	f.p.Status = ordered10{Draft10Registry: f.registry, beforeDecision: func() {
		// A successful read is followed by an authoritative change before
		// the serialized decision. An earlier snapshot cannot decide it.
		s, err := f.registry.Snapshot(t.Context())
		if err != nil || len(s.Grant.DisabledKeyIDs) != 0 || f.store.count() != 1 {
			t.Fatal("expected a live key after reservation")
		}
		f.change(t, func(s *Draft10Status) { s.Grant.DisabledKeyIDs = []string{testManagerKeyID} })
	}}
	f.reject(t, clients.ErrDisabledKeyID, 1)
}

func TestDraft10Case15RequestedAuthorization(t *testing.T) {
	f := newDirect10(t)
	f.r.RequestedAuthorization.Scopes = []string{"invoice:read", "invoice:update"}
	f.sign(t, "update")
	// The signed grant covers both scopes. The trusted local ceiling
	// admits only a read. Grant surplus must never extend local policy.
	f.reject(t, identitypolicy.ErrMismatch, 0)
	f.r.RequestedAuthorization.Scopes = []string{"invoice:read"}
	f.reject(t, identitypolicy.ErrMismatch, 0) // changed request needs a different proof
	f.sign(t, "read")
	f.accept(t)
}

func (f *direct10) attachAppraisal(t *testing.T) {
	t.Helper()
	issued := f.now
	f.p.Attestation = func(_ identitypolicy.VerifiedGrantV2, _ identitypolicy.VerifiedSessionBindingStatementV2, b identitypolicy.BindingV2) (identitypolicy.VerifiedAttestationResultV2, error) {
		return identitypolicy.VerifiedAttestationResultV2{
			ProfileType: "appraisal", ProfileVersion: "1", ResultID: "result:1", Issuer: "attester", Subject: "agent-a",
			SignerKeyID: "attester:k1", Audience: testAudience, AppraisalPolicyID: "policy:1", BinderSHA256: b.AttestationBinderSHA256,
			IssuedAt: issued, ExpiresAt: issued.Add(time.Minute),
		}, nil
	}
	f.sign(t, "appraised")
}

func TestDraft10DirectEvidence(t *testing.T) {
	f := newDirect10(t)
	f.p.Requirements = Draft10Requirements{
		HumanApprover: draft10TestHumanApprover, ExternalProducer: "checker", Prerequisites: []string{"risk"},
		ModelUse: Draft10Invocation, StartingState: "model:A", UpdateRule: "rule:1", RequireCurrentGeneration: true,
	}
	f.reject(t, ErrMissingAttestationPolicy, 0)
	f.attachAppraisal(t)
	f.reject(t, ErrDraft10Evidence, 0)
	expiry := f.now.Add(9 * time.Second)
	e := Draft10Evidence{
		ExpiresAt: expiry, StartingState: "model:A", ExternalProducer: "checker", ExternalVerified: true,
		ChallengeGeneration: 1, AppraisalGeneration: 1, CurrentGeneration: 1,
	}
	f.p.VerifyEvidence = func(_ context.Context, scope Draft10Scope) (Draft10Evidence, error) {
		if scope.Actor != "agent-a" || scope.GrantHash != clients.IdentityGrantHash(f.r.GrantJWT) {
			t.Fatal("scope differs from authenticated grant")
		}
		result := e
		result.Scope = scope
		return result, nil
	}
	f.reject(t, ErrDraft10Evidence, 0) // missing human approval
	e.ApprovedBy = draft10TestHumanApprover
	f.reject(t, ErrDraft10Evidence, 0) // unresolved prerequisite
	e.Prerequisites = map[string]bool{"risk": true}
	f.reject(t, ErrDraft10Evidence, 0) // checkpoint alone
	e.UpdateRule = "rule:1"
	e.RuntimeEnforced = true
	f.onCommit = func() { e.CurrentGeneration = 3 }
	f.reject(t, ErrDraft10Evidence, 1) // A -> B -> A during commit
	f.r.VerifierNonce = NewDraft10Nonce()
	f.sign(t, "generation-3")
	e.ChallengeGeneration, e.AppraisalGeneration = 3, 3
	a := f.accept(t)
	if a.AttestationResult == nil || !a.Expiry.Equal(expiry) {
		t.Fatal("lost appraisal or evidence expiry")
	}
}

func TestDraft10AppraisalChangedAfterCommit(t *testing.T) {
	f := newDirect10(t)
	f.attachAppraisal(t)
	initial := f.p.Attestation
	f.p.Attestation = func(g identitypolicy.VerifiedGrantV2, s identitypolicy.VerifiedSessionBindingStatementV2, b identitypolicy.BindingV2) (identitypolicy.VerifiedAttestationResultV2, error) {
		result, err := initial(g, s, b)
		if f.store.count() > 0 {
			result.AppraisalPolicyID = "policy:2"
		}
		return result, err
	}
	f.reject(t, identitypolicy.ErrInvalidAttestationV2, 1)
}

func TestDraft10LateChecks(t *testing.T) {
	t.Run("endpoint disabled", func(t *testing.T) {
		f := newDirect10(t)
		f.onCommit = func() { f.change(t, func(s *Draft10Status) { s.ActivePeerSPKISHA256 = "" }) }
		f.reject(t, ErrDraft10Channel, 1)
	})
	t.Run("grant revoked", func(t *testing.T) {
		f := newDirect10(t)
		f.onCommit = func() { f.change(t, func(s *Draft10Status) { s.Grant.RevokedTokenIDs = []string{"grant-1"} }) }
		f.reject(t, clients.ErrRevokedJWTID, 1)
	})
	t.Run("new backend after commit", func(t *testing.T) {
		f := newDirect10(t)
		f.p.RequireOrderedDecision = true
		f.p.Status = ordered10{Draft10Registry: f.registry, beforeDecision: func() { qualifyReplayForTest(t, f.p.Replay, f) }}
		f.reject(t, identitypolicy.ErrReplayUnavailable, 1)
	})
	t.Run("snapshot source cannot serialize", func(t *testing.T) {
		f := newDirect10(t)
		f.p.RequireOrderedDecision = true
		f.p.Status = struct{ Draft10StatusSource }{f.registry}
		f.reject(t, ErrInvalidAuthority, 0)
	})
	t.Run("delivery after decision", func(t *testing.T) {
		f := newDirect10(t)
		f.p.RequireOrderedDecision = true
		f.p.Status = ordered10{Draft10Registry: f.registry, afterDecision: func() { f.change(t, func(s *Draft10Status) { s.Proof.DisabledKeyIDs = []string{testAgentKeyID} }) }}
		f.accept(t)
		f.r.VerifierNonce = NewDraft10Nonce()
		f.sign(t, "next")
		f.reject(t, clients.ErrDisabledKeyID, 1)
	})
}

func TestDraft10ReleaseBoundaries(t *testing.T) {
	const statusLimit = "status"
	for _, limit := range []string{"nonce", "challenge", statusLimit, "policy", "endpoint"} {
		for _, delta := range []time.Duration{-1, 0, 1} {
			t.Run(limit+"/"+delta.String(), func(t *testing.T) {
				f := newDirect10(t)
				f.p.RequireOrderedDecision = true
				cutoff := f.now.Add(10 * time.Second)
				f.p.ReplayTolerance = time.Second
				f.r.NonceExpiresAt = f.now.Add(90 * time.Second)
				f.r.Freshness.EvidenceChallengeExpiresAt = f.now.Add(80 * time.Second)
				f.p.Grant.MaxStatusAge = time.Minute
				switch limit {
				case "nonce":
					f.r.NonceExpiresAt = cutoff
				case "challenge":
					f.r.Freshness.EvidenceChallengeExpiresAt = cutoff
				case statusLimit:
					f.p.Grant.MaxStatusAge = 10 * time.Second
				case "policy":
					f.r.Freshness.LocalPolicyExpiresAt = cutoff
				case "endpoint":
					f.r.Freshness.EndpointCredentialExpiresAt = cutoff
				}
				f.p.Status = ordered10{Draft10Registry: f.registry, afterDecision: func() { f.now = cutoff.Add(delta) }}
				wantRetention := f.now.Add(91 * time.Second)
				if limit == "nonce" {
					wantRetention = f.now.Add(81 * time.Second)
				}
				switch {
				case limit == statusLimit && delta > 0:
					f.reject(t, ErrDraft10StaleStatus, 1)
				case limit != statusLimit && delta >= 0:
					f.reject(t, identitypolicy.ErrExpiredAssertion, 1)
				default:
					a := f.accept(t)
					if !a.ReplayCommit.RetainUntil.Equal(wantRetention) || (limit != statusLimit && !a.Expiry.Equal(cutoff)) {
						t.Fatal("unexpected deadline")
					}
				}
				for _, until := range f.store.seen {
					if !until.Equal(wantRetention) {
						t.Fatalf("retained until %v, want %v", until, wantRetention)
					}
				}
			})
		}
	}
}

func TestDraft10DerivedGrantAtRelease(t *testing.T) {
	const childID = "child:1"
	f := newDirect10WithGrant(t, func(g jwt.MapClaims) { g["delegation_id"] = childID })
	f.p.Policy.Expected.DelegationID = childID
	f.reject(t, ErrDraft10Evidence, 0)
	parent := testHash("authenticated-parent")
	f.p.Requirements = Draft10Requirements{ParentTaskRef: "parent:1", ParentGrantHash: parent, InheritedConditions: []string{"redaction"}}
	e := Draft10Evidence{ParentTaskRef: "parent:1", ExpiresAt: f.now.Add(time.Minute)}
	f.p.VerifyEvidence = func(_ context.Context, scope Draft10Scope) (Draft10Evidence, error) {
		e.Scope = scope
		return e, nil
	}
	f.reject(t, ErrDraft10Evidence, 0)
	e.DerivedGrantVerified = true
	e.ParentGrantHash = parent
	f.reject(t, ErrDraft10Evidence, 0)
	e.InheritedConditions = []string{"redaction"}
	a := f.accept(t)
	if a.AcceptedDelegation == nil || a.AcceptedDelegation.DelegationID != childID {
		t.Fatal("missing verified child")
	}
}
