// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/ToppyMicroServices/agents-secure-binding/v2/pkg/atls/identitypolicy"
	"github.com/ToppyMicroServices/agents-secure-binding/v2/pkg/atls/sbaipv2"
	"github.com/ToppyMicroServices/agents-secure-binding/v2/pkg/clients"
	"github.com/ToppyMicroServices/agents-secure-binding/v2/pkg/operationjournal"
	"github.com/golang-jwt/jwt/v5"
)

// This test-only refund profile uses the example's A2A canonicalization,
// ES256 verifier and durable replay + operation transaction. Channel inputs
// are synthetic. The example's read-only demo grant is never used for refunds.
const refundResource = "urn:test:payment:123"

func refundRequest(id, units string) a2aSendMessageRequest {
	req := newTaskRequestV2()
	req.Message.MessageID = id
	req.Message.Parts[0].Metadata["resource"] = refundResource
	req.Message.Parts[0].Metadata["operation"] = "refund"
	req.Message.Parts[0].Text = units
	return req
}

type refundFixture struct {
	*operationjournal.FileStore
	agent    *ecdsa.PrivateKey
	grant    string
	options  clients.SessionIdentityJWTOptionsV2
	attempts []operationjournal.AcceptanceReservation
	// The simulated payment service records every call, without deduplication.
	// The verifier and retry decision have no access to this observation.
	payments []string
}

func (f *refundFixture) ReserveAcceptance(ctx context.Context, req operationjournal.AcceptanceReservation) (operationjournal.Record, bool, error) {
	f.attempts = append(f.attempts, req)
	return f.FileStore.ReserveAcceptance(ctx, req)
}

func newRefundFixture(t *testing.T) *refundFixture {
	t.Helper()
	key := func() *ecdsa.PrivateKey {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	manager, agent := key(), key()
	now := time.Now().UTC().Truncate(time.Second)
	until := now.Add(time.Minute)
	grant, err := signJWT(demoManagerKeyID, manager, jwt.MapClaims{
		"iss": demoManagerIssuer, "sub": demoAgentIssuer, "aud": demoAudience,
		"jti": "refund-grant", "iat": now.Unix(), "exp": until.Unix(),
		"profile_type": clients.TokenTypeIdentityGrant, "profile_version": clients.ProfileVersion,
		"cnf":     map[string]any{"kid": demoAgentKeyID},
		"service": demoService, "deployment": demoDeployment, "workload": demoWorkload,
		"agent": demoAgentIssuer, "task_id": demoTaskID, "thread_id": demoThreadID, "intent_ref": "urn:test:intent:refund",
		"capability_ref": "urn:test:capability:refund", "scope": "refund", "resource": refundResource,
		"target_resource": refundResource, "target_operation": "refund",
	})
	if err != nil {
		t.Fatal(err)
	}
	policy := receiverPolicyV2()
	policy.Expected.IntentRef = "urn:test:intent:refund"
	policy.ExpectedTarget = identitypolicy.TargetV2{Resource: refundResource, Operation: "refund"}
	policy.ExpectedAuthorization = identitypolicy.AuthorizationV2{
		CapabilityRef: "urn:test:capability:refund", Scopes: []string{"refund"}, Resources: []string{refundResource},
	}
	verify := func(issuer, kid string, k *ecdsa.PrivateKey) clients.JWTVerifyOptions {
		return clients.JWTVerifyOptions{
			ExpectedIssuer: issuer, ExpectedAudience: demoAudience, ValidMethods: []string{"ES256"},
			LocalKeys: []clients.LocalKey{{KeyID: kid, Key: &k.PublicKey}},
		}
	}
	return &refundFixture{
		FileStore: openOperationAcceptanceTestStore(t), agent: agent, grant: grant,
		options: clients.SessionIdentityJWTOptionsV2{
			Grant:          verify(demoManagerIssuer, demoManagerKeyID, manager),
			SessionBinding: verify(demoAgentIssuer, demoAgentKeyID, agent),
			Policy:         policy, Now: now, Clock: time.Now,
			AcceptedProfile: identitypolicy.ProfileSelectionV2{
				ProfileType: clients.TokenTypeSessionBinding, ProfileVersion: clients.ProfileVersionV2,
				BindingProfile: "test-draft10-refund", ProtocolID: v2ProtocolID,
			},
			Freshness: identitypolicy.FreshnessInputsV2{
				EndpointCredentialExpiresAt: until, EvidenceChallengeExpiresAt: until, LocalPolicyExpiresAt: until,
			},
		},
	}
}

// Both peers recompute the stable tuple from their own request. The nonce
// belongs to the session context only, never to the application digest.
func (f *refundFixture) binding(t *testing.T, req a2aSendMessageRequest, nonce []byte) (identitypolicy.BindingV2, operationjournal.Reservation) {
	t.Helper()
	contexts, err := canonicalRequestContextsV2(req)
	if err != nil {
		t.Fatal(err)
	}
	op, err := applicationOperationV2(req, contexts)
	if err != nil {
		t.Fatal(err)
	}
	task, err := operationjournal.Draft10TaskContext(contexts.Task, op)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := sbaipv2.EncodeContext(sbaipv2.ContextInputs{
		EndpointRole: v2EndpointRole, InteractionType: v2InteractionType, ProtocolID: v2ProtocolID,
		Audience: demoAudience, GrantHash: clients.IdentityGrantDigest(f.grant),
		TaskContext: task, TargetContext: contexts.Target, VerifierNonce: nonce,
	})
	if err != nil {
		t.Fatal(err)
	}
	return identitypolicy.BindingV2{
		EndpointRole: v2EndpointRole, InteractionType: v2InteractionType,
		AcceptedEndpointSPKISHA256: sha256String([]byte("test endpoint")),
		TLSExporterSHA256:          sha256String([]byte("test exporter")),
		BindingContextSHA256:       sha256String(encoded), VerifierNonce: base64.RawURLEncoding.EncodeToString(nonce),
	}, op
}

type refundProof struct {
	nonce []byte
	token string
}

func (f *refundFixture) sign(t *testing.T, req a2aSendMessageRequest) refundProof {
	t.Helper()
	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		t.Fatal(err)
	}
	b, _ := f.binding(t, req, nonce)
	token, err := signJWTWithTypeV2(demoAgentKeyID, clients.SessionBindingJWTTypeV2, f.agent, jwt.MapClaims{
		"iss": demoAgentIssuer, "aud": demoAudience, "jti": "proof-" + b.VerifierNonce,
		"iat": f.options.Now.Unix(), "exp": f.options.Freshness.EvidenceChallengeExpiresAt.Unix(),
		"profile_type": clients.TokenTypeSessionBinding, "profile_version": clients.ProfileVersionV2,
		"grant_hash":    clients.IdentityGrantHash(f.grant),
		"endpoint_role": b.EndpointRole, "interaction_type": b.InteractionType,
		"accepted_endpoint_spki_sha256": b.AcceptedEndpointSPKISHA256,
		"tls_exporter_sha256":           b.TLSExporterSHA256, "binding_context_sha256": b.BindingContextSHA256,
		"verifier_nonce": b.VerifierNonce,
	})
	if err != nil {
		t.Fatal(err)
	}
	return refundProof{nonce, token}
}

func (f *refundFixture) submit(t *testing.T, req a2aSendMessageRequest, proof refundProof, replyErr error) error {
	t.Helper()
	opts := f.options
	expected, op := f.binding(t, req, proof.nonce)
	session := newOperationSessionV2(t.Context(), newOperationAcceptanceTestClient(t, f), op)
	opts.ExpectedBinding, opts.ReplayCache = expected, session
	verified, err := clients.VerifySessionIdentityJWTV2(f.grant, proof.token, opts)
	if err != nil {
		return err
	}
	result, err := session.executeOnce(t.Context(), verified.Accepted.Expiry, time.Now, func(ctx context.Context) (operationResultV2, error) {
		f.checkRecord(ctx, t, op, operationjournal.StateRunning)
		f.payments = append(f.payments, req.Message.Parts[0].Text)
		if replyErr != nil {
			return operationResultV2{}, replyErr
		}
		return testOperationResultV2(t, "refund paid"), nil
	})
	if (err == nil) != (len(result.Body) > 0) {
		t.Fatalf("result length = %d, error = %v", len(result.Body), err)
	}
	return err
}

func (f *refundFixture) checkRecord(ctx context.Context, t *testing.T, op operationjournal.Reservation, want operationjournal.State) operationjournal.Record {
	t.Helper()
	record, err := f.Lookup(ctx, op.OperationID, op.RequestDigest)
	if err != nil || record.State != want {
		t.Fatalf("lookup = %+v, %v, want %s", record, err, want)
	}
	return record
}

func TestDraft10Case17RefundDigestMismatch(t *testing.T) {
	f := newRefundFixture(t)
	ten, twenty := refundRequest("A", "10"), refundRequest("A", "20")
	proof := f.sign(t, ten)
	err := f.submit(t, twenty, proof, nil)
	var validation identitypolicy.ValidationErrors
	if !errors.As(err, &validation) || !validation.Has("binding", identitypolicy.FieldBindingContextHash, identitypolicy.ErrMismatch) {
		t.Fatalf("expected signed context mismatch, got %v", err)
	}
	if len(f.attempts) != 0 || len(f.payments) != 0 {
		t.Fatalf("mismatched request reached journal or payment service: attempts=%d payments=%v", len(f.attempts), f.payments)
	}
	// The same signature on the original request must still work.
	if err := f.submit(t, ten, proof, nil); err != nil || !slices.Equal(f.payments, []string{"10"}) {
		t.Fatalf("matching request: %v, payments=%v", err, f.payments)
	}
}

func TestDraft10Case18RefundOperationConflict(t *testing.T) {
	f := newRefundFixture(t)
	ten, twenty := refundRequest("A", "10"), refundRequest("A", "20")
	if err := f.submit(t, ten, f.sign(t, ten), nil); err != nil || len(f.attempts) != 1 {
		t.Fatalf("initial operation: %v, attempts=%d", err, len(f.attempts))
	}
	first := f.attempts[0]
	before := f.checkRecord(t.Context(), t, first.Operation, operationjournal.StateSucceeded)
	if err := f.submit(t, twenty, f.sign(t, twenty), nil); !errors.Is(err, operationjournal.ErrConflict) || len(f.attempts) != 2 {
		t.Fatalf("expected journal conflict after valid verification, got %v, attempts=%d", err, len(f.attempts))
	}
	second := f.attempts[1]
	if first.ReplayKey == second.ReplayKey || first.Operation.OperationID != second.Operation.OperationID || first.Operation.RequestDigest == second.Operation.RequestDigest {
		t.Fatalf("expected fresh attempt with same ID and changed digest: %+v", f.attempts)
	}
	if f.checkRecord(t.Context(), t, first.Operation, operationjournal.StateSucceeded) != before || !slices.Equal(f.payments, []string{"10"}) {
		t.Fatalf("conflict changed the original record or payment: %v", f.payments)
	}
	other := refundRequest("B", "20")
	if err := f.submit(t, other, f.sign(t, other), nil); err != nil || !slices.Equal(f.payments, []string{"10", "20"}) {
		t.Fatalf("distinct operation: %v, payments=%v", err, f.payments)
	}
}

func TestDraft10Case44RefundLostReply(t *testing.T) {
	f := newRefundFixture(t)
	req := refundRequest("A", "10")
	lost := errors.New("payment service reply lost")
	if err := f.submit(t, req, f.sign(t, req), lost); !errors.Is(err, lost) || len(f.attempts) != 1 || !slices.Equal(f.payments, []string{"10"}) {
		t.Fatalf("expected payment followed by lost reply, got %v, payments=%v", err, f.payments)
	}
	first := f.attempts[0]
	before := f.checkRecord(t.Context(), t, first.Operation, operationjournal.StateIndeterminate)
	err := f.submit(t, req, f.sign(t, req), nil)
	var state *operationStateV2Error
	if !errors.As(err, &state) || state.Record != before || len(f.attempts) != 2 {
		t.Fatalf("fresh authenticated retry must return original unknown state: %v, attempts=%d", err, len(f.attempts))
	}
	second := f.attempts[1]
	if second.ReplayKey == first.ReplayKey || second.Operation != first.Operation {
		t.Fatalf("expected fresh attempt for identical operation: %+v", f.attempts)
	}
	if f.checkRecord(t.Context(), t, first.Operation, operationjournal.StateIndeterminate) != before || !slices.Equal(f.payments, []string{"10"}) {
		t.Fatalf("retry changed unknown outcome or repeated payment: %v", f.payments)
	}

	t.Run("known success permits result recovery", func(t *testing.T) {
		control := newRefundFixture(t)
		for range 2 {
			if err := control.submit(t, req, control.sign(t, req), nil); err != nil {
				t.Fatal(err)
			}
		}
		if len(control.attempts) != 2 || !slices.Equal(control.payments, []string{"10"}) {
			t.Fatalf("expected two authentications and one payment, got %d and %v", len(control.attempts), control.payments)
		}
	})
}
