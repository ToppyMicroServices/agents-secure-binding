// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0

package asbbinding

import (
	"bytes"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	lp "github.com/ToppyMicroServices/agents-secure-binding/v2/pkg/leastprivilege"
)

// The operator either revokes the original mandate or leaves it alone.
// Keep the operation, capability and in-memory policy authority across reopen.
func TestApprovalJournalRevocation(t *testing.T) {
	for _, policy := range []struct {
		name  string
		prior bool
	}{
		{"confirm_each", false},
		{"prior_approval", true},
	} {
		for _, tc := range []struct {
			name                string
			interrupted, revoke bool
		}{
			{"interrupted/active", true, false},
			{"interrupted/revoked", true, true},
			{"committed/active", false, false},
			{"committed/revoked", false, true},
		} {
			t.Run(policy.name+"/"+tc.name, func(t *testing.T) {
				checkRevocationRetry(t, policy.prior, tc.interrupted, tc.revoke)
			})
		}
	}
}

func checkRevocationRetry(t *testing.T, prior, interrupted, revoke bool) {
	t.Helper()
	var trace scopeTrace
	a := newScopeTrial(t, &trace, interrupted)
	op := a.f.op
	capability := a.approve(t, op, prior)
	authority := a.f.policies

	// Derive the expected receipt from the fixture, never from an HTTP reply.
	const line = `["operation-1","agent:reader","task:reports","reports.read","report:1","{\"version\":1}"]` + "\n"
	m := a.f.record.Mandate
	md, err := lp.DigestMandate(m)
	if err != nil {
		t.Fatal(err)
	}
	req := lp.Request{ActorID: m.ActorID, TaskID: m.TaskID, Action: op.Action}
	rd, err := lp.DigestExecution(op.ID, m, req)
	if err != nil {
		t.Fatal(err)
	}
	receipt := lp.ExecutionRecord{
		OperationID: op.ID, RequestDigest: rd, MandateID: m.ID, MandateDigest: md,
		ExpiresAt: m.ExpiresAt.UTC(), State: lp.ExecutionSucceeded, EvidenceDigest: testDigest(line),
	}
	success, err := json.Marshal(HTTPResponse{Execution: &receipt})
	if err != nil {
		t.Fatal(err)
	}
	var lastChallenge string
	execute := func(wantStatus int, wantBody string, runs int32, deliveries int) {
		t.Helper()
		c := a.challenge(t, a.client, "execute")
		if c.ChallengeID == "" || c.ChallengeID == lastChallenge {
			t.Fatal("missing fresh execution challenge")
		}
		lastChallenge = c.ChallengeID
		a.challenges++
		a.checkOutbox(t)
		status, raw, _ := a.post(t, a.client, "/execute", HTTPExecuteRequest{
			ChallengeID: c.ChallengeID, Operation: op, Proof: a.proof(t, c, nil), Capability: capability,
		})
		n, data := a.box.snapshot(t)
		calls := a.store.runs.Load()
		t.Logf("status=%d total_runs=%d total_dispatches=%d total_lines=%d", status, calls, n, strings.Count(data, "\n"))
		if n != deliveries || data != strings.Repeat(line, deliveries) {
			t.Fatal("unexpected dispatch or outbox contents")
		}
		if status != wantStatus || string(raw) != wantBody+"\n" || calls != runs {
			t.Fatal("unexpected response, receipt or store call count")
		}
		a.dispatches, a.delivered = n, data
		if deliveries == 0 {
			a.noAdmission(t, op.ID)
		} else {
			a.receipts[m.ID] = receipt
			if got, err := a.f.store.Lookup(t.Context(), op.ID, rd); err != nil || got != receipt {
				t.Fatal("trusted lookup did not preserve the exact receipt")
			}
		}
		a.checkJournalUses(t)
	}

	first := 1
	if interrupted {
		first = 0
		execute(http.StatusServiceUnavailable, `{"error":"unavailable"}`, 1, first)
	} else {
		execute(http.StatusOK, string(success), 1, first)
	}
	_, before := a.journal(t)
	if revoke {
		if err := authority.Revoke(op.MandateID); err != nil {
			t.Fatal(err)
		}
	}
	a.reopenJournal(t, "retry")
	if a.f.service.policies != authority {
		t.Fatal("reopen changed the policy authority")
	}
	unchanged := func() {
		t.Helper()
		if _, raw := a.journal(t); !bytes.Equal(before, raw) {
			t.Fatal("unexpected journal change")
		}
	}
	unchanged()
	if revoke {
		execute(http.StatusForbidden, `{"error":"authorization_denied"}`, 1, first)
		unchanged()
	} else {
		// A completed active retry reads the old receipt without another line.
		execute(http.StatusOK, string(success), 2, 1)
	}
	a.finish(t, "retry")
	a.checkJournalUses(t)
	if revoke {
		unchanged()
	}

	want := scopeCounts{issued: 1, used: 1, authorizations: 2, challenges: 4}
	prompts := 1
	if prior {
		want.setup, want.authorizations, want.challenges, prompts = 1, 1, 3, 0
	}
	if interrupted && revoke {
		want.used, want.unused = 0, 1
	}
	if trace.scopeCounts != want || !slices.Equal(trace.holds, []int{prompts}) {
		t.Fatal("unexpected approval, use or challenge accounting")
	}
	t.Logf("prompts=%d %+v", trace.holds[0], trace.scopeCounts)
}
