// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0

package asbbinding_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ToppyMicroServices/agents-secure-binding/v2/pkg/policydecision"
	"github.com/ToppyMicroServices/agents-secure-binding/v2/pkg/taskcoord"
	"github.com/ToppyMicroServices/agents-secure-binding/v2/pkg/taskcoord/asbbinding"
	"github.com/ToppyMicroServices/agents-secure-binding/v2/pkg/taskcoord/sqlitestore"
)

// A valid gateway grant covers an exact request. Delegating also requires a
// matching policy decision. Derive that decision from a fixed policy fixture,
// independently of the incoming request. Scope semantics belong to the verifier.
func TestSQLiteGatewayDelegationChain(t *testing.T) {
	runSQLiteGatewayDelegation(t, delegationFixture{
		parent: strings.Repeat("a", 64), child: strings.Repeat("b", 64), requested: strings.Repeat("a", 64),
	})
}

func TestDraft10Case43SQLiteDelegation(t *testing.T) {
	read := asbbinding.DelegationAuthority{PolicyVersion: "urn:billing:v1", Rights: []string{"invoice:17:read"}}
	both := asbbinding.DelegationAuthority{PolicyVersion: read.PolicyVersion, Rights: []string{"invoice:17:read", "invoice:17:write"}}
	readDigest := authorityDigest(t, read)
	bothDigest := authorityDigest(t, both)
	registry := []asbbinding.DelegationAuthority{read, both}
	t.Run("request exceeds decision but fits parent", func(t *testing.T) {
		runSQLiteGatewayDelegation(t, delegationFixture{
			parent: bothDigest, child: readDigest, requested: bothDigest, registry: registry,
		})
	})
	t.Run("matching decision exceeds parent", func(t *testing.T) {
		runSQLiteGatewayDelegation(t, delegationFixture{
			parent: readDigest, child: readDigest, requested: bothDigest, matchingPermit: true, registry: registry,
		})
	})
}

type delegationFixture struct {
	parent, child, requested string
	matchingPermit           bool
	registry                 []asbbinding.DelegationAuthority
}

func runSQLiteGatewayDelegation(t *testing.T, fixture delegationFixture) {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	path := filepath.Join(t.TempDir(), "delegation.db")
	open := func() *sqlitestore.Store {
		t.Helper()
		store, err := sqlitestore.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = store.Close() })
		return store
	}
	store := open()
	const human, gateway, reviewer = "human:alice", "gateway:1", "agent:reviewer"
	for _, p := range []taskcoord.Participant{
		{
			Schema: taskcoord.ParticipantSchemaV1, ParticipantID: human, IdentityRef: "urn:identity:alice",
			Kind: taskcoord.ParticipantHuman, Status: taskcoord.ParticipantActive, MayDelegate: true, RegisteredAt: now.Add(-time.Hour),
		},
		{
			Schema: taskcoord.ParticipantSchemaV1, ParticipantID: reviewer, IdentityRef: "urn:identity:reviewer",
			Kind: taskcoord.ParticipantAgent, Status: taskcoord.ParticipantActive, RegisteredAt: now.Add(-time.Hour),
		},
	} {
		if err := store.RegisterParticipant(ctx, p); err != nil {
			t.Fatal(err)
		}
	}

	permit := taskcoord.VerifiedDelegation{
		DecisionID: "decision:review", ParentAssignmentID: "assignment:parent", ChildAssignmentID: "assignment:child",
		FromParticipantID: human, ToParticipantID: reviewer, ParentAuthorityDigest: fixture.parent,
		ChildAuthorityDigest: fixture.child, PolicyRef: "urn:policy:review", EvidenceRef: "urn:evidence:review", VerifiedAt: now,
	}
	expanded := permit
	expanded.DecisionID = "decision:expanded"
	expanded.ChildAuthorityDigest = fixture.requested
	var decisions atomic.Int32
	server, client, _ := sqliteIngressServer(t, store, now, false, nil, func(i *asbbinding.Ingress) {
		i.Policy.DelegationVerifier = asbbinding.DelegationDecisionVerifierFunc(func(
			_ context.Context, _ taskcoord.Assignment, req asbbinding.DelegationRequest, _ time.Time,
		) (asbbinding.DelegationDecision, error) {
			decisions.Add(1)
			if fixture.matchingPermit && req.DecisionID == expanded.DecisionID {
				return asbbinding.DelegationDecision{Outcome: policydecision.Permit, Verified: expanded}, nil
			}
			return asbbinding.DelegationDecision{Outcome: policydecision.Permit, Verified: permit}, nil
		})
		if len(fixture.registry) != 0 {
			verifier, err := asbbinding.NewDraft10DelegationVerifier(i.Policy.DelegationVerifier, fixture.registry...)
			if err != nil {
				t.Fatal(err)
			}
			i.Policy.DelegationVerifier = verifier
		}
	})
	execute := func(kind string, request any, digest asbbinding.Digest, want int) string {
		t.Helper()
		input := sqliteSignedRequest(t, client, server.URL, now, kind, request, digest, gateway)
		code, body := sqlitePost(t, client, server.URL+asbbinding.IngressExecutePath, input)
		if code != want {
			t.Fatalf("%s: got %d, want %d: %s", kind, code, want, body)
		}
		return input.ChallengeID
	}
	offer := asbbinding.OfferRequest{
		ParticipantID: human, EventID: "event:offer", TaskID: "task:parent", AssignmentID: permit.ParentAssignmentID,
		TargetParticipantID: human, Role: taskcoord.RoleAssignee, AuthorityDigest: permit.ParentAuthorityDigest,
	}
	digest, err := asbbinding.OfferDigest(offer)
	if err != nil {
		t.Fatal(err)
	}
	execute(asbbinding.OperationAssignmentOffer, offer, digest, http.StatusOK)
	accept := asbbinding.TransitionRequest{
		ParticipantID: human, EventID: "event:accept", TaskID: offer.TaskID, AssignmentID: offer.AssignmentID,
		Operation: taskcoord.OperationAccept, ExpectedRevision: 1,
	}
	digest, err = asbbinding.TransitionDigest(accept)
	if err != nil {
		t.Fatal(err)
	}
	execute(asbbinding.OperationAssignmentTransition, accept, digest, http.StatusOK)
	request := asbbinding.DelegationRequest{
		ParticipantID: human, EventID: "event:delegate", ParentTaskID: offer.TaskID, ParentAssignmentID: offer.AssignmentID,
		ExpectedRevision: 2, DecisionID: permit.DecisionID, ChildEventID: "event:child", ChildTaskID: "task:review",
		ChildAssignmentID: permit.ChildAssignmentID, TargetParticipantID: reviewer, Role: taskcoord.RoleReviewer,
		AuthorityDigest: permit.ChildAuthorityDigest,
	}
	// The proof and grant authorize the exact expanded request. The trusted
	// decision and its containment in the parent are separate requirements.
	other := request
	other.AuthorityDigest = fixture.requested
	if fixture.matchingPermit {
		other.DecisionID = expanded.DecisionID
	}
	digest, err = asbbinding.DelegationDigest(other)
	if err != nil {
		t.Fatal(err)
	}
	execute(asbbinding.OperationAssignmentDelegation, other, digest, http.StatusForbidden)
	if decisions.Load() != 1 {
		t.Fatal("request did not reach the delegation decision")
	}
	if parent, err := store.LoadAssignment(ctx, offer.AssignmentID); err != nil || parent.Revision != 2 ||
		parent.Status != taskcoord.AssignmentAccepted {
		t.Fatalf("parent after denial = %+v, %v", parent, err)
	}
	if _, err := store.LoadAssignment(ctx, request.ChildAssignmentID); !errors.Is(err, taskcoord.ErrNotFound) {
		t.Fatalf("child after denial: %v", err)
	}
	if _, err := store.LoadDelegation(ctx, request.EventID); !errors.Is(err, taskcoord.ErrNotFound) {
		t.Fatalf("edge after denial: %v", err)
	}

	digest, err = asbbinding.DelegationDigest(request)
	if err != nil {
		t.Fatal(err)
	}
	challenge := execute(asbbinding.OperationAssignmentDelegation, request, digest, http.StatusOK)
	if decisions.Load() != 2 {
		t.Fatal("expected a new decision on the corrected request")
	}
	server.Close()
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	store = open()
	parent, err := store.LoadAssignment(ctx, offer.AssignmentID)
	if err != nil || parent.Revision != 3 || parent.Status != taskcoord.AssignmentAccepted ||
		parent.AuthorityDigest != permit.ParentAuthorityDigest ||
		parent.ParticipantID != human || parent.LastTransition.EventID != request.EventID {
		t.Fatalf("parent = %+v, %v", parent, err)
	}
	child, err := store.LoadAssignment(ctx, request.ChildAssignmentID)
	if err != nil || child.Revision != 1 || child.Status != taskcoord.AssignmentOffered ||
		child.ParticipantID != reviewer || child.ParentAssignmentID != parent.AssignmentID ||
		child.AuthorityDigest != permit.ChildAuthorityDigest || child.LastTransition.EventID != request.ChildEventID {
		t.Fatalf("child = %+v, %v", child, err)
	}
	edge, err := store.LoadDelegation(ctx, request.EventID)
	if err != nil || edge.DecisionID != permit.DecisionID || edge.EventID != request.EventID ||
		edge.ParentAssignmentID != parent.AssignmentID || edge.ChildAssignmentID != child.AssignmentID ||
		edge.FromParticipantID != human || edge.ToParticipantID != reviewer ||
		edge.ParentAuthorityDigest != permit.ParentAuthorityDigest || edge.ChildAuthorityDigest != permit.ChildAuthorityDigest ||
		edge.PolicyRef != permit.PolicyRef || edge.EvidenceRef != permit.EvidenceRef {
		t.Fatalf("edge = %+v, %v", edge, err)
	}
	assurance := taskcoord.AssuranceProvenance{ProfileID: taskcoord.HumanRequestProfileV1, AssuranceLevel: taskcoord.HumanAssuranceGatewayAssertedForHuman}
	if edge.Assurance == nil || *edge.Assurance != assurance {
		t.Fatalf("delegation assurance = %+v", edge.Assurance)
	}
	for _, event := range []taskcoord.TransitionRecord{parent.LastTransition, child.LastTransition} {
		if event.ParticipantID != human || event.ActorID != gateway ||
			event.ProofID != "proof:"+challenge || event.AuthorizationID != "authorization:"+challenge ||
			event.Assurance == nil || *event.Assurance != assurance {
			t.Fatalf("incorrect attribution: %+v", event)
		}
	}
	deliveries, err := store.PollOutbox(ctx, taskcoord.OutboxPoll{
		ConsumerID: "consumer:review", LeaseID: "lease:review", Limit: 10, LeaseDuration: time.Minute,
	})
	if err != nil || len(deliveries) != 3 {
		t.Fatalf("outbox: got %d deliveries, want 3: %v", len(deliveries), err)
	}
	want := taskcoord.DelegationTransition{
		Parent: parent, ParentRecord: parent.LastTransition,
		Child: child, ChildRecord: child.LastTransition, Delegation: edge,
	}
	var count int
	for _, delivery := range deliveries {
		if delivery.Event.Kind != taskcoord.OutboxDelegationCommitted {
			continue
		}
		count++
		var published taskcoord.DelegationTransition
		if err := json.Unmarshal(delivery.Event.Payload, &published); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(published, want) {
			t.Fatal("published delegation differs from reopened parent, child or edge")
		}
	}
	if count != 1 {
		t.Fatalf("got %d delegation notifications, want 1", count)
	}
}
