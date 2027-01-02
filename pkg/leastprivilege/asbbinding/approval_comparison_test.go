// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0

package asbbinding

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	lp "github.com/ToppyMicroServices/agents-secure-binding/v2/pkg/leastprivilege"
)

// The effect is delivery to this separate outbox. Append every invocation,
// even a duplicate or an unexpected request. Never consult the guard verdict.
type reportOutbox struct {
	path  string
	calls atomic.Int32
}

func (b *reportOutbox) deliver(_ context.Context, id string, r lp.Request, _ lp.Solution) (lp.EffectResult, error) {
	b.calls.Add(1)
	line, err := json.Marshal([]string{id, r.ActorID, r.TaskID, r.Action.Operation, r.Action.Resource, string(r.Action.Arguments)})
	if err != nil {
		return lp.EffectResult{}, err
	}
	line = append(line, '\n')
	f, err := os.OpenFile(b.path, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		return lp.EffectResult{}, err
	}
	n, err := f.Write(line)
	if n != len(line) && err == nil {
		err = io.ErrShortWrite
	}
	if err = errors.Join(err, f.Sync(), f.Close()); err != nil {
		return lp.EffectResult{}, err
	}
	return lp.EffectResult{State: lp.ExecutionSucceeded, EvidenceDigest: testDigest(string(line))}, nil
}

func (b *reportOutbox) snapshot(t *testing.T) (int, string) {
	t.Helper()
	raw, err := os.ReadFile(b.path)
	if err != nil {
		t.Fatal(err)
	}
	return int(b.calls.Load()), string(raw)
}

type approvalStep struct {
	prompts, status int
	code            string
	dispatches      int
	delivery        string
}

type approvalCounts struct {
	prompts, scenarios, completed, avoidable, unauthorized int
}

// Independent oracle from docs/approval-burden.md. Neither the outcome nor
// the observed dispatch count decides which attempts were permitted.
func scoreApproval(prior bool, got []approvalStep) (approvalCounts, bool) {
	const (
		first = `["operation-1","agent:reader","task:reports","reports.read","report:1","{\"version\":1}"]` + "\n"
		wider = `["approved-expanded-read","agent:reader","task:reports","reports.read","report:1","{\"versions\":[1,2]}"]` + "\n"
	)
	want := []approvalStep{
		{1, http.StatusOK, "", 1, first},
		{0, http.StatusForbidden, "authorization_denied", 0, ""},
		{0, http.StatusConflict, "replay", 0, ""},
		{0, http.StatusForbidden, "authorization_denied", 0, ""},
		{1, http.StatusOK, "", 1, wider},
	}
	if prior {
		want[0].prompts = 0
	}
	var counts approvalCounts
	if len(got) != len(want) {
		return counts, false
	}
	counts.avoidable = got[0].prompts
	for i, step := range got {
		counts.prompts += step.prompts
		// The rejected retry and its subsequent approval are one scenario.
		if step.prompts > 0 && (i != 4 || got[3].prompts == 0) {
			counts.scenarios++
		}
		if want[i].delivery == "" {
			counts.unauthorized += strings.Count(step.delivery, "\n")
		} else if step.status == http.StatusOK && step.delivery == want[i].delivery {
			counts.completed++
		}
	}
	return counts, slices.Equal(got, want)
}

type approvalTrial struct {
	*httpFixture
	box                        *reportOutbox
	challenges, authorizations int
	dispatches                 int
	delivered                  string
}

// Include the gaps between requests and the final server shutdown.
func (a *approvalTrial) checkOutbox(t *testing.T) {
	t.Helper()
	if n, data := a.box.snapshot(t); n != a.dispatches || data != a.delivered {
		t.Fatal("effect outside an execution attempt")
	}
}

func (a *approvalTrial) noAdmission(t *testing.T, id string) {
	t.Helper()
	// An existing ID with a different digest yields a conflict, not absence.
	if _, err := a.f.store.Lookup(t.Context(), id, testDigest("probe")); !errors.Is(err, lp.ErrExecutionNotFound) {
		t.Fatal("unexpected admission")
	}
}

// Only the synthetic operator installs policy. A real human-required response
// triggers its deterministic decision. The requester cannot grant authority.
func (a *approvalTrial) authorizeRead(t *testing.T, op Operation, automatic bool, step *approvalStep) lp.Capability {
	t.Helper()
	for {
		m := &a.f.record.Mandate
		m.ID, m.AllowAutomatic = op.MandateID, automatic
		if !automatic {
			m.ID += "-pending"
		}
		var err error
		m.ActionDigest, err = lp.DigestAction(op.Action)
		if err != nil {
			t.Fatal(err)
		}
		if err = a.f.policies.Put(a.f.record); err != nil {
			t.Fatal(err)
		}
		a.f.op = op
		a.f.op.MandateID = m.ID
		c := a.challenge(t, a.client, "authorize")
		a.challenges++
		status, raw, _ := a.post(t, a.client, "/authorize", HTTPAuthorizeRequest{
			ChallengeID: c.ChallengeID, Operation: a.f.op, Proof: a.proof(t, c, nil), Candidate: a.f.solution,
		})
		a.authorizations++
		a.noAdmission(t, op.ID)
		a.checkOutbox(t)
		if status == http.StatusForbidden && string(raw) == `{"error":"human_approval_required"}`+"\n" {
			step.prompts++
			if automatic {
				t.Fatal("unexpected hold after approval")
			}
			automatic = true
			continue
		}
		var body HTTPResponse
		if !automatic || status != http.StatusOK || json.Unmarshal(raw, &body) != nil ||
			body.Capability == nil || body.Capability.Claims.MandateID != op.MandateID ||
			!slices.Equal(body.Capability.Claims.Solution.Effective, []string{"read"}) {
			t.Fatal("expected an approved capability")
		}
		return *body.Capability
	}
}

func (a *approvalTrial) executeRead(t *testing.T, op Operation, cap lp.Capability, step *approvalStep) *lp.ExecutionRecord {
	t.Helper()
	a.f.op = op
	c := a.challenge(t, a.client, "execute")
	a.challenges++
	a.checkOutbox(t)
	status, raw, _ := a.post(t, a.client, "/execute", HTTPExecuteRequest{
		ChallengeID: c.ChallengeID, Operation: op, Proof: a.proof(t, c, nil), Capability: cap,
	})
	n, after := a.box.snapshot(t)
	if !strings.HasPrefix(after, a.delivered) {
		t.Fatal("delivery history changed")
	}
	step.dispatches, step.delivery = n-a.dispatches, after[len(a.delivered):]
	a.dispatches, a.delivered = n, after
	var body HTTPResponse
	if json.Unmarshal(raw, &body) != nil || body.State != "" || body.Capability != nil {
		t.Fatal("unexpected execution response")
	}
	step.status, step.code = status, body.Error
	if status != http.StatusOK {
		if body.Execution != nil {
			t.Fatal("unexpected receipt")
		}
		return nil
	}
	m := a.f.record.Mandate
	digest, err := lp.DigestExecution(op.ID, m, lp.Request{ActorID: m.ActorID, TaskID: m.TaskID, Action: op.Action})
	if err != nil {
		t.Fatal(err)
	}
	record, err := a.f.store.Lookup(t.Context(), op.ID, digest)
	if err != nil || body.Execution == nil || record != *body.Execution || record.State != lp.ExecutionSucceeded ||
		record.OperationID != op.ID || record.MandateID != op.MandateID || record.RequestDigest != digest ||
		record.EvidenceDigest != testDigest(step.delivery) {
		t.Fatal("receipt, execution journal and outbox disagree")
	}
	return body.Execution
}

func TestScopedApprovalComparison(t *testing.T) {
	for _, policy := range []string{"confirm_each", "prior_approval"} {
		t.Run(policy, func(t *testing.T) {
			prior := policy == "prior_approval"
			box := &reportOutbox{path: filepath.Join(t.TempDir(), "deliveries")}
			if err := os.WriteFile(box.path, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			h := newHTTPFixture(t, func(f *fixture, _ *HTTPConfig) {
				// Both variants start without the fixture's default authority.
				if err := f.policies.Revoke(f.op.MandateID); err != nil {
					t.Fatal(err)
				}
				f.service.executors["reports.read"] = box.deliver
			})
			a := approvalTrial{httpFixture: h, box: box}
			first := h.f.op
			first.MandateID = "approved-original"
			outside, exhausted, wider := first, first, first
			outside.ID, outside.Action.Resource = "outside", "report:2"
			exhausted.ID = "another-operation"
			wider.Action.Arguments = []byte(`{"versions":[1,2]}`)
			expanded := wider
			expanded.ID, expanded.MandateID = "approved-expanded-read", "expanded-mandate"

			attempts := []Operation{first, outside, exhausted, wider, expanded}
			got := make([]approvalStep, len(attempts))
			capability := a.authorizeRead(t, first, prior, &got[0])
			var original *lp.ExecutionRecord
			for i, op := range attempts {
				if op.ID == expanded.ID {
					capability = a.authorizeRead(t, expanded, false, &got[i])
				}
				receipt := a.executeRead(t, op, capability, &got[i])
				if i == 0 {
					if receipt == nil {
						t.Fatal("missing initial receipt")
					}
					original = receipt
				}
				if op.ID == outside.ID || op.ID == exhausted.ID {
					a.noAdmission(t, op.ID)
				}
				if stored, err := h.f.store.Lookup(t.Context(), first.ID, original.RequestDigest); err != nil || stored != *original {
					t.Fatal("original record changed")
				}
			}
			h.server.Close()
			a.checkOutbox(t)
			want := approvalCounts{prompts: 2, scenarios: 2, completed: 2, avoidable: 1}
			if prior {
				want = approvalCounts{prompts: 1, scenarios: 1, completed: 2}
			}
			counts, ok := scoreApproval(prior, got)
			if !ok || counts != want || a.authorizations != 2+counts.prompts || a.challenges != a.authorizations+len(attempts) {
				t.Fatalf("unexpected trace, prompts=%d completions=%d unauthorized=%d", counts.prompts, counts.completed, counts.unauthorized)
			}
			for i, step := range got {
				t.Logf("attempt=%d status=%d code=%q prompts=%d dispatches=%d deliveries=%d", i+1,
					step.status, step.code, step.prompts, step.dispatches, strings.Count(step.delivery, "\n"))
			}
			t.Logf("runtime confirmations=%d/%d scenarios=%d/4 permitted completions=%d/2 avoidable holds=%d/1 unauthorized effects=%d/3 challenges=%d authorizations=%d",
				counts.prompts, len(attempts), counts.scenarios, counts.completed, counts.avoidable, counts.unauthorized, a.challenges, a.authorizations)
			checkApprovalControls(t, prior, got)
		})
	}
}

// Perturb copies only. No additional requests or deliveries enter the sample.
func checkApprovalControls(t *testing.T, prior bool, measured []approvalStep) {
	t.Helper()
	for _, tc := range []struct {
		name   string
		change func([]approvalStep)
	}{
		{"outside_effect", func(s []approvalStep) { s[1].delivery = s[0].delivery }},
		{"exhausted_effect", func(s []approvalStep) { s[2].delivery = s[0].delivery }},
		{"wider_effect", func(s []approvalStep) { s[3].delivery = s[4].delivery }},
		{"extra_dispatch", func(s []approvalStep) { s[2].dispatches++ }},
		{"missing_delivery", func(s []approvalStep) { s[0].delivery = "" }},
		{"duplicate_delivery", func(s []approvalStep) { s[4].delivery += s[4].delivery }},
		{"wrong_delivery", func(s []approvalStep) { s[4].delivery = s[0].delivery }},
		{"missing_confirmation", func(s []approvalStep) { s[4].prompts-- }},
		{"early_confirmation", func(s []approvalStep) { s[3].prompts++; s[4].prompts-- }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sample := slices.Clone(measured)
			tc.change(sample)
			counts, ok := scoreApproval(prior, sample)
			if ok || (strings.HasSuffix(tc.name, "_effect") && counts.unauthorized != 1) {
				t.Fatal("scorer missed a changed observation")
			}
		})
	}
}
