// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0

package clients

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/ToppyMicroServices/agents-secure-binding/v2/pkg/atls/identitypolicy"
	"github.com/golang-jwt/jwt/v5"
)

// The numbers refer to the working SBAIP-10 §15.2 list. These tests exercise
// signed tokens against the experimental V2 verifier with synthetic, trusted
// channel inputs. See also TestVerifySessionIdentityJWTV2AttestationAndReplayOrder
// (01), TestVerifySessionIdentityJWTV2ConfiguredVerifierRequiresBinder (12)
// and TestVerifySessionIdentityJWTV2CommitExpiry (32).
func TestDraft10Direct(t *testing.T) {
	f := newJWTV2Fixture()
	grant := f.signGrant(t, nil)
	proof := f.signProof(t, grant, nil, nil)

	reject := func(t *testing.T, grant, proof string, opts SessionIdentityJWTOptionsV2, want error, field string) {
		t.Helper()
		store := &v2ReplaySpy{}
		opts.ReplayCache = store
		result, err := VerifySessionIdentityJWTV2(grant, proof, opts)
		checkV2Decision(t, result, err, want)
		if field != "" {
			var failures identitypolicy.ValidationErrors
			if !errors.As(err, &failures) || !failures.Has("", field, want) {
				t.Fatalf("expected rejection of %s, got %v", field, err)
			}
		}
		if store.calls != 0 {
			t.Fatalf("verification failure reached replay store %d times", store.calls)
		}
	}

	t.Run("02 sender-constrained grant without proof", func(t *testing.T) {
		reject(t, grant, "", f.sessionOptions(nil), ErrInvalidJWTEncoding, "")
	})
	t.Run("03 reserialized grant", func(t *testing.T) {
		// Start from an authenticated but non-compact JSON payload. Both
		// grants have the same claims, with independently valid signatures.
		original := rewriteJWTV2Payload(t, grant, testV2ManagerSecret, func(payload string) string {
			var claims jwt.MapClaims
			if err := json.Unmarshal([]byte(payload), &claims); err != nil {
				t.Fatal(err)
			}
			indented, err := json.MarshalIndent(claims, "", "  ")
			if err != nil {
				t.Fatal(err)
			}
			return string(indented)
		})
		reject(t, original, proof, f.sessionOptions(nil), identitypolicy.ErrMismatch, identitypolicy.FieldGrantHash)
		result, err := VerifySessionIdentityJWTV2(original, f.signProof(t, original, nil, nil), f.sessionOptions(&v2ReplaySpy{}))
		checkV2Decision(t, result, err, nil)
	})
	t.Run("04 peer metadata cannot supply service", func(t *testing.T) {
		noService := f.signGrant(t, func(c jwt.MapClaims) {
			delete(c, "service")
			c["peer_metadata"] = map[string]string{"service": "document-service"}
		})
		reject(t, noService, f.signProof(t, noService, nil, nil), f.sessionOptions(nil), identitypolicy.ErrMissingObserved, identitypolicy.FieldService)
	})
	t.Run("05 other worker at same endpoint", func(t *testing.T) {
		opts := f.sessionOptions(nil)
		opts.Policy.Expected.Agent = "agent-c"
		reject(t, grant, proof, opts, identitypolicy.ErrMismatch, identitypolicy.FieldAgent)
	})
	t.Run("06 same endpoint key but wrong role", func(t *testing.T) {
		opts := f.sessionOptions(nil)
		opts.ExpectedBinding.EndpointRole = "server-tls-endpoint"
		reject(t, grant, proof, opts, identitypolicy.ErrMismatch, identitypolicy.FieldEndpointRole)
	})
	t.Run("07 wrong interaction", func(t *testing.T) {
		opts := f.sessionOptions(nil)
		opts.ExpectedBinding.InteractionType = "agent-to-service"
		reject(t, grant, proof, opts, identitypolicy.ErrMismatch, identitypolicy.FieldInteractionType)
	})
	t.Run("08 second dispute over same invoice", func(t *testing.T) {
		first := f.signGrant(t, func(c jwt.MapClaims) {
			c["task_id"] = "dispute-1"
			c["target_resource"] = "invoice:17"
		})
		opts := f.sessionOptions(nil)
		opts.Policy.ExpectedTarget.Resource = "invoice:17"
		opts.Policy.Expected.TaskID = "dispute-2"
		reject(t, first, f.signProof(t, first, nil, nil), opts, identitypolicy.ErrMismatch, identitypolicy.FieldTaskID)
	})
	t.Run("09 target resource", func(t *testing.T) {
		opts := f.sessionOptions(nil)
		opts.Policy.ExpectedTarget.Resource = "queue:payments"
		reject(t, grant, proof, opts, identitypolicy.ErrMismatch, identitypolicy.FieldTargetResource)
	})
	t.Run("09 target operation", func(t *testing.T) {
		opts := f.sessionOptions(nil)
		opts.Policy.ExpectedTarget.Operation = "message:delete"
		reject(t, grant, proof, opts, identitypolicy.ErrMismatch, identitypolicy.FieldTargetOperation)
	})
	t.Run("11 signed appraisal without channel binding", func(t *testing.T) {
		// Authenticate the test result independently. Pass it through an
		// incomplete adapter to exercise the verifier's own binder check.
		type appraisal struct {
			jwt.RegisteredClaims
			Result identitypolicy.VerifiedAttestationResultV2
		}
		for _, binder := range []string{"", testV2Hash("9"), f.binding.AttestationBinderSHA256} {
			claims := appraisal{Result: f.attestationResult()}
			claims.Result.BinderSHA256 = binder
			signed, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(testV2AlternateKeySecret)
			if err != nil {
				t.Fatal(err)
			}
			var authenticated appraisal
			if _, err := jwt.ParseWithClaims(signed, &authenticated, func(*jwt.Token) (any, error) {
				return testV2AlternateKeySecret, nil
			}, jwt.WithValidMethods([]string{"HS256"})); err != nil {
				t.Fatal(err)
			}
			opts := f.sessionOptions(&v2ReplaySpy{})
			opts.AttestationVerifier = func(identitypolicy.VerifiedGrantV2, identitypolicy.VerifiedSessionBindingStatementV2, identitypolicy.BindingV2) (identitypolicy.VerifiedAttestationResultV2, error) {
				return authenticated.Result, nil
			}
			if binder != f.binding.AttestationBinderSHA256 {
				reject(t, grant, proof, opts, identitypolicy.ErrInvalidAttestationV2, "")
				continue
			}
			result, err := VerifySessionIdentityJWTV2(grant, proof, opts)
			checkV2Decision(t, result, err, nil)
		}
	})
	t.Run("15 write-only grant under read-only policy", func(t *testing.T) {
		// In this fixture the requested update is the sole granted scope.
		update := f.signGrant(t, func(c jwt.MapClaims) {
			c["target_operation"] = "document:update"
		})
		updateProof := f.signProof(t, update, nil, nil)
		opts := f.sessionOptions(&v2ReplaySpy{})
		opts.Policy.ExpectedTarget.Operation = "document:update"
		result, err := VerifySessionIdentityJWTV2(update, updateProof, opts)
		checkV2Decision(t, result, err, nil)
		opts.Policy.ExpectedAuthorization.Scopes = []string{"document:read"}
		reject(t, update, updateProof, opts, identitypolicy.ErrMismatch, identitypolicy.FieldScopes)
	})
	t.Run("16 changed proof ID with consumed nonce", func(t *testing.T) {
		opts := f.sessionOptions(identitypolicy.NewMemoryReplayCacheWithClock(func() time.Time { return f.now }))
		result, err := VerifySessionIdentityJWTV2(grant, proof, opts)
		checkV2Decision(t, result, err, nil)
		second := f.signProof(t, grant, func(c jwt.MapClaims) { c["jti"] = "proof-v2-2" }, nil)
		result, err = VerifySessionIdentityJWTV2(grant, second, opts)
		checkV2Decision(t, result, err, identitypolicy.ErrReplayDetected)
	})
	t.Run("24 signed audit record cannot replace grant", func(t *testing.T) {
		audit := signJWTV2(t, testV2ManagerKeyID, testV2ManagerSecret, "audit+jwt", jwt.MapClaims{
			"iss": "manager", "task_id": "task-1", "target_resource": testV2Target, "target_operation": "message:send",
		}, nil)
		reject(t, audit, f.signProof(t, audit, nil, nil), f.sessionOptions(nil), ErrInvalidProtectedHeader, "")
		reject(t, "", proof, f.sessionOptions(nil), ErrInvalidJWTEncoding, "")
	})
	t.Run("27 proof of possession without creator isolation", func(t *testing.T) {
		opts := f.sessionOptions(nil)
		opts.Policy.RequireCreatorIsolatedKey = true
		reject(t, grant, proof, opts, identitypolicy.ErrCreatorIsolationUnverified, identitypolicy.FieldCreatorIsolatedKey)
	})
}
