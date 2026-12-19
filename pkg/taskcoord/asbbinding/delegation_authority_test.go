// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0

package asbbinding_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/ToppyMicroServices/agents-secure-binding/v2/pkg/policydecision"
	"github.com/ToppyMicroServices/agents-secure-binding/v2/pkg/taskcoord"
	"github.com/ToppyMicroServices/agents-secure-binding/v2/pkg/taskcoord/asbbinding"
)

func authorityDigest(t *testing.T, a asbbinding.DelegationAuthority) string {
	t.Helper()
	digest, err := a.Digest()
	if err != nil {
		t.Fatal(err)
	}
	return digest.String()
}

func TestDraft10Case43AuthorityDigest(t *testing.T) {
	const read, write = "invoice:17:read", "invoice:17:write"
	a := asbbinding.DelegationAuthority{PolicyVersion: "urn:billing:v1", Rights: []string{write, read}}
	const want = "a3424d07c66914c2c6740c75b00105037210986fa42206141bf9edc57b8f857e"
	if got := authorityDigest(t, a); got != want || a.Rights[0] != write {
		t.Fatalf("digest %s or original order %v changed", got, a.Rights)
	}
	a.Rights = []string{read, write}
	if got := authorityDigest(t, a); got != want {
		t.Fatalf("digest depends on order: %s", got)
	}
	a.PolicyVersion = "urn:billing:v2"
	if authorityDigest(t, a) == want {
		t.Fatal("policy version not bound")
	}
	for _, bad := range []asbbinding.DelegationAuthority{
		{Rights: []string{read}},
		{PolicyVersion: a.PolicyVersion},
		{PolicyVersion: a.PolicyVersion, Rights: []string{read, read}},
		{PolicyVersion: a.PolicyVersion, Rights: []string{" " + read}},
	} {
		if _, err := bad.Digest(); err == nil {
			t.Fatalf("accepted invalid authority %+v", bad)
		}
	}
}

func TestDraft10Case43Verifier(t *testing.T) {
	read := asbbinding.DelegationAuthority{PolicyVersion: "urn:billing:v1", Rights: []string{"invoice:17:read"}}
	both := asbbinding.DelegationAuthority{PolicyVersion: read.PolicyVersion, Rights: []string{"invoice:17:read", "invoice:17:write"}}
	newVersion := asbbinding.DelegationAuthority{PolicyVersion: "urn:billing:v2", Rights: []string{"invoice:17:read"}}
	now := time.Unix(1000, 0).UTC()
	parent := taskcoord.Assignment{
		AssignmentID: "assignment:parent", TaskID: "task:parent", ParticipantID: "human:alice",
		Revision: 2, AuthorityDigest: authorityDigest(t, both),
	}
	request := asbbinding.DelegationRequest{
		ParentTaskID: parent.TaskID, ParentAssignmentID: parent.AssignmentID, ExpectedRevision: parent.Revision,
		ParticipantID: parent.ParticipantID, TargetParticipantID: "agent:reviewer", DecisionID: "decision:review",
		ChildAssignmentID: "assignment:child", AuthorityDigest: authorityDigest(t, read),
	}
	permit := asbbinding.DelegationDecision{
		Outcome: policydecision.Permit,
		Verified: taskcoord.VerifiedDelegation{
			DecisionID: request.DecisionID, ParentAssignmentID: parent.AssignmentID, ChildAssignmentID: request.ChildAssignmentID,
			FromParticipantID: parent.ParticipantID, ToParticipantID: request.TargetParticipantID,
			ParentAuthorityDigest: parent.AuthorityDigest, ChildAuthorityDigest: request.AuthorityDigest,
			PolicyRef: "urn:policy:review", EvidenceRef: "urn:evidence:review", VerifiedAt: now,
		},
	}
	result := permit
	var verifierErr error
	decisions := asbbinding.DelegationDecisionVerifierFunc(func(context.Context, taskcoord.Assignment, asbbinding.DelegationRequest, time.Time) (asbbinding.DelegationDecision, error) {
		return result, verifierErr
	})
	if _, err := asbbinding.NewDraft10DelegationVerifier(nil, both); !errors.Is(err, asbbinding.ErrMissingDelegationVerifier) {
		t.Fatalf("missing decision verifier: %v", err)
	}
	if _, err := asbbinding.NewDraft10DelegationVerifier(decisions); err == nil {
		t.Fatal("accepted empty registry")
	}

	check := func(want asbbinding.DelegationDecision, registry ...asbbinding.DelegationAuthority) {
		t.Helper()
		v, err := asbbinding.NewDraft10DelegationVerifier(decisions, registry...)
		if err != nil {
			t.Fatal(err)
		}
		got, err := v.VerifyDelegation(t.Context(), parent, request, now)
		if !errors.Is(err, verifierErr) || got != want {
			t.Fatalf("got %+v, %v, want %+v, %v", got, err, want, verifierErr)
		}
	}
	unknown := asbbinding.DelegationDecision{Outcome: policydecision.Indeterminate}
	check(permit, both, read)
	check(unknown, read)
	check(unknown, both)
	t.Run("matching permit exceeds registered parent", func(t *testing.T) {
		narrowParent := parent
		narrowParent.AuthorityDigest = request.AuthorityDigest
		expanded := request
		expanded.AuthorityDigest = parent.AuthorityDigest
		result.Verified.ParentAuthorityDigest = narrowParent.AuthorityDigest
		result.Verified.ChildAuthorityDigest = expanded.AuthorityDigest
		defer func() { result = permit }()
		registered := both
		registered.Rights = []string{"invoice:17:read", "invoice:17:write"}
		v, err := asbbinding.NewDraft10DelegationVerifier(decisions, read, registered)
		if err != nil {
			t.Fatal(err)
		}
		// Subsequent changes to caller-owned input cannot narrow a registered
		// child to fit its parent while retaining the original digest.
		registered.Rights[1] = registered.Rights[0]
		got, err := v.VerifyDelegation(t.Context(), narrowParent, expanded, now)
		if err != nil || got != (asbbinding.DelegationDecision{Outcome: policydecision.Deny}) {
			t.Fatalf("expected denial without a projection, got %+v, %v", got, err)
		}
	})
	request.AuthorityDigest = authorityDigest(t, newVersion)
	result.Verified.ChildAuthorityDigest = request.AuthorityDigest
	check(unknown, both, newVersion)
	request.AuthorityDigest = parent.AuthorityDigest
	result = permit
	check(unknown, both, read) // Child differs from the decision even though it fits the parent.
	request.AuthorityDigest = permit.Verified.ChildAuthorityDigest
	result.Verified.ParentAuthorityDigest = request.AuthorityDigest
	check(unknown, both, read) // Parent differs from the current assignment.
	for _, outcome := range []policydecision.Outcome{policydecision.Deny, policydecision.NotApplicable, policydecision.Indeterminate} {
		result = asbbinding.DelegationDecision{Outcome: outcome}
		check(result, both, read)
	}
	result = permit
	verifierErr = errors.New("policy unavailable")
	check(asbbinding.DelegationDecision{}, both, read)
}
