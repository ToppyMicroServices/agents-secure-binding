// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0

package production

import (
	"context"
	"errors"
	"testing"
	"time"
)

const (
	producer                 = "verifier:1"
	draft10TestHumanApprover = "human:alice"
)

type draft10EvidenceCase struct {
	now   time.Time
	scope Draft10Scope
	r     Draft10Requirements
	e     Draft10Evidence
}

func newDraft10EvidenceCase() draft10EvidenceCase {
	now := time.Unix(1760000000, 0).UTC()
	scope := Draft10Scope{
		Actor: "agent:billing", GrantHash: testHash("billing-grant"),
		BindingContextSHA256: testHash("invoice:17:refund"), TLSExporterSHA256: testHash("channel"),
	}
	return draft10EvidenceCase{now: now, scope: scope, e: Draft10Evidence{Scope: scope, ExpiresAt: now.Add(time.Minute)}}
}

func (c draft10EvidenceCase) check(t *testing.T, allow bool) {
	t.Helper()
	called := false
	exp, err := c.r.check(t.Context(), c.scope, func(_ context.Context, scope Draft10Scope) (Draft10Evidence, error) {
		called = true
		if scope != c.scope {
			t.Fatalf("unexpected evidence query for %+v", scope)
		}
		return c.e, nil
	}, c.now)
	if !called {
		t.Fatal("required evidence was never requested")
	}
	if allow {
		if err != nil || !exp.Equal(c.e.ExpiresAt) {
			t.Fatalf("expected acceptance until %v, got %v, %v", c.e.ExpiresAt, exp, err)
		}
	} else if !errors.Is(err, ErrDraft10Evidence) || !exp.IsZero() {
		t.Fatalf("expected evidence rejection, got %v, %v", exp, err)
	}
}

func TestDraft10Case13RuntimeEnforcement(t *testing.T) {
	c := newDraft10EvidenceCase()
	c.r = Draft10Requirements{ModelUse: Draft10Invocation, StartingState: "checkpoint:A", UpdateRule: "base-only"}
	if !c.r.requiresAttestation() {
		t.Fatal("model invocation requires attestation")
	}
	c.e.StartingState = c.r.StartingState
	c.check(t, false) // Only the checkpoint was appraised.
	c.e.UpdateRule = c.r.UpdateRule
	c.check(t, false) // The correct rule is named but enforcement is unverified.
	c.e.RuntimeEnforced = true
	c.check(t, true)
	c.e.StartingState = "checkpoint:A+adapter"
	c.check(t, false)
}

func TestDraft10Case14PredictionUpdates(t *testing.T) {
	const runID = "run:7"
	c := newDraft10EvidenceCase()
	c.r = Draft10Requirements{
		ModelUse: Draft10Prediction, StartingState: "checkpoint:A",
		UpdateRule: "test-time-training:v1", PredictionID: "prediction:17",
	}
	if !c.r.requiresAttestation() {
		t.Fatal("reliance on predictions requires attestation")
	}
	c.e.StartingState = c.r.StartingState
	c.e.PredictionID, c.e.RunID, c.e.PredictionRunID = "prediction:17", runID, runID
	c.check(t, false) // Prediction is linked to a run, appraisal covers only the checkpoint.
	c.e.UpdateRule, c.e.RuntimeEnforced = c.r.UpdateRule, true
	c.check(t, false) // Prospective enforcement alone cannot establish the actual updates.
	c.e.UpdatesVerified = true
	c.check(t, true)
	c.e.PredictionRunID = "run:8"
	c.check(t, false)
	c.e.PredictionRunID, c.e.PredictionID = runID, "prediction:18"
	c.check(t, false)
}

func TestDraft10Case22DerivedGrant(t *testing.T) {
	c := newDraft10EvidenceCase()
	c.r = Draft10Requirements{ParentTaskRef: "task:parent", ParentGrantHash: testHash("parent")}
	c.e.ParentTaskRef = c.r.ParentTaskRef
	c.check(t, false) // Matching task reference only.
	c.e.ParentGrantHash = c.r.ParentGrantHash
	c.check(t, false) // Even matching identifiers do not establish verified derivation.
	c.e.DerivedGrantVerified = true
	c.check(t, true)
	c.e.ParentGrantHash = testHash("other-parent")
	c.check(t, false)
}

func TestDraft10Case23InheritedCondition(t *testing.T) {
	c := newDraft10EvidenceCase()
	c.r.ParentGrantHash, c.r.InheritedConditions = testHash("parent"), []string{"region:eu", "limit:10"}
	c.e.ParentGrantHash, c.e.DerivedGrantVerified = c.r.ParentGrantHash, true
	c.e.InheritedConditions = []string{"region:eu", "limit:10"}
	c.check(t, true)
	c.e.InheritedConditions = []string{"region:eu"}
	c.check(t, false) // Transfer omits the second condition.
	c.e.AuthorizedReplacements = map[string]string{"region:eu": "region:ee"}
	c.check(t, false)
	c.e.AuthorizedReplacements = map[string]string{"limit:10": "limit:5"}
	c.check(t, true)
	c.e.DerivedGrantVerified = false
	c.check(t, false)
}

func TestDraft10Case25ExternalPrerequisite(t *testing.T) {
	c := newDraft10EvidenceCase()
	c.r.ExternalProducer, c.r.Prerequisites = producer, []string{"eligibility", "review"}
	c.e.ExternalProducer, c.e.ExternalVerified = c.r.ExternalProducer, true
	c.e.Prerequisites = map[string]bool{"eligibility": true}
	c.check(t, false) // External success, required review unresolved.
	c.e.Prerequisites["review"] = false
	c.check(t, false)
	c.e.Prerequisites["review"] = true
	c.check(t, true)
	c.e.Prerequisites["review:source"] = false
	c.check(t, false)
	c.e.Prerequisites["review:source"] = true
	c.e.ExternalProducer = "verifier:2"
	c.check(t, false)
	c.e.ExternalProducer, c.e.ExternalVerified = c.r.ExternalProducer, false
	c.check(t, false)
}

func TestDraft10Case26HumanApproval(t *testing.T) {
	c := newDraft10EvidenceCase()
	c.r.HumanApprover = draft10TestHumanApprover
	if c.r.requiresAttestation() {
		t.Fatal("human approval alone does not select a model policy")
	}
	c.check(t, false) // The authenticated actor has no independent approval.
	c.e.ApprovedBy = "human:bob"
	c.check(t, false)
	c.e.ApprovedBy = c.r.HumanApprover
	c.check(t, true)
	c.e.Scope.BindingContextSHA256 = testHash("invoice:18:refund")
	c.check(t, false)
}

func TestDraft10EvidenceCurrentGeneration(t *testing.T) {
	c := newDraft10EvidenceCase()
	c.r = Draft10Requirements{
		ModelUse: Draft10Invocation, StartingState: "checkpoint:A", UpdateRule: "fixed",
		RequireCurrentGeneration: true,
	}
	c.e.StartingState, c.e.UpdateRule, c.e.RuntimeEnforced = c.r.StartingState, c.r.UpdateRule, true
	c.check(t, false) // No generations available.
	c.e.ChallengeGeneration, c.e.AppraisalGeneration, c.e.CurrentGeneration = 7, 7, 7
	c.check(t, true)
	c.e.CurrentGeneration = 9 // Approval A -> B -> A, same checkpoint.
	c.check(t, false)
	c.e.ChallengeGeneration = 9
	c.check(t, false)
	c.e.AppraisalGeneration = 9
	c.check(t, true)
	c.e.ChallengeGeneration = 7
	c.check(t, false)
}

func TestDraft10EvidenceScopeAndExpiry(t *testing.T) {
	c := newDraft10EvidenceCase()
	if exp, err := c.r.check(t.Context(), c.scope, nil, c.now); err != nil || !exp.IsZero() {
		t.Fatalf("optional evidence changed deadline: %v, %v", exp, err)
	}
	c.r.HumanApprover, c.e.ApprovedBy = draft10TestHumanApprover, draft10TestHumanApprover
	if exp, err := c.r.check(t.Context(), c.scope, nil, c.now); !errors.Is(err, ErrDraft10Evidence) || !exp.IsZero() {
		t.Fatalf("missing required verifier: %v, %v", exp, err)
	}
	failed := errors.New("appraiser unavailable")
	exp, err := c.r.check(t.Context(), c.scope, func(context.Context, Draft10Scope) (Draft10Evidence, error) {
		return c.e, failed
	}, c.now)
	if !errors.Is(err, failed) || !errors.Is(err, ErrDraft10Evidence) || !exp.IsZero() {
		t.Fatalf("evidence returned with failure: %v, %v", exp, err)
	}
	c.e.Scope.Actor = "agent:other"
	c.check(t, false)
	c.e.Scope = c.scope
	c.e.Scope.GrantHash = testHash("other-grant")
	c.check(t, false)
	c.e.Scope = c.scope
	c.e.Scope.TLSExporterSHA256 = testHash("other-channel")
	c.check(t, false)
	c.e.Scope = c.scope
	c.e.ExpiresAt = c.now
	c.check(t, false)
	c.e.ExpiresAt = time.Time{}
	c.check(t, false)
}

func TestDraft10EvidenceCombinedPolicy(t *testing.T) {
	c := newDraft10EvidenceCase()
	c.r.HumanApprover, c.e.ApprovedBy = draft10TestHumanApprover, draft10TestHumanApprover
	c.r.ParentGrantHash, c.e.ParentGrantHash = testHash("parent"), testHash("parent")
	c.e.DerivedGrantVerified = true
	c.r.Prerequisites = []string{"review"}
	c.e.Prerequisites = map[string]bool{"review": true}
	c.e.ExternalVerified = true
	c.check(t, false) // No local producer selected.
	c.r.ExternalProducer, c.e.ExternalProducer = producer, producer
	c.check(t, true)
	c.e.DerivedGrantVerified = false
	c.check(t, false)
	c.e.DerivedGrantVerified = true
	c.r.RequireCurrentGeneration = true
	c.check(t, false) // Generation alone cannot select a model policy.
}
