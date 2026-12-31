// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0

package asbbinding

import (
	"context"
	"crypto/ed25519"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	lp "github.com/ToppyMicroServices/agents-secure-binding/v2/pkg/leastprivilege"
)

// Count actual calls to the store separately from dispatches. In R only,
// interrupt the first authenticated, valid request before Prepare. All
// proof reservations and subsequent execution use the original file store.
type scopeStore struct {
	lp.ExecutionStore
	interrupt bool
	runs      atomic.Int32
}

func (s *scopeStore) Run(ctx context.Context, id string, cap lp.Capability, key ed25519.PublicKey, m lp.Mandate, req lp.Request, now time.Time, effect lp.Effect) (lp.ExecutionRecord, error) {
	if s.runs.Add(1) == 1 && s.interrupt {
		if err := lp.CheckCapability(cap, key, m, req, now); err != nil {
			return lp.ExecutionRecord{}, err
		}
		return lp.ExecutionRecord{}, lp.ErrStoreUnavailable
	}
	return s.ExecutionStore.Run(ctx, id, cap, key, m, req, now, effect)
}

type scopeObservation struct {
	status           int
	code             string
	runs, dispatches int
	delivery         string
}

type scopeCounts struct {
	setup, renewals, unused, issued, used int
	authorizations, challenges            int
}

type scopeTrace struct {
	scopeCounts
	holds []int // one entry per decision, separate from the execute attempts
	steps []scopeObservation
}

type scopeTrial struct {
	approvalTrial
	store     *scopeStore
	trace     *scopeTrace
	decisions int
	receipts  map[string]lp.ExecutionRecord
}

func newScopeTrial(t *testing.T, trace *scopeTrace, interrupt bool) *scopeTrial {
	t.Helper()
	box := &reportOutbox{path: filepath.Join(t.TempDir(), "deliveries")}
	if err := os.WriteFile(box.path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	store := &scopeStore{interrupt: interrupt}
	h := newHTTPFixture(t, func(f *fixture, _ *HTTPConfig) {
		if err := f.policies.Revoke(f.op.MandateID); err != nil {
			t.Fatal(err)
		}
		store.ExecutionStore = f.store
		f.service.store = store
		f.service.executors["reports.read"] = box.deliver
	})
	h.f.op.MandateID = "approved-original"
	return &scopeTrial{
		approvalTrial: approvalTrial{httpFixture: h, box: box},
		store:         store, trace: trace, receipts: make(map[string]lp.ExecutionRecord),
	}
}

func (a *scopeTrial) finish(t *testing.T, row string) {
	t.Helper()
	a.server.Close()
	a.checkOutbox(t)
	for _, receipt := range a.receipts {
		stored, err := a.f.store.Lookup(t.Context(), receipt.OperationID, receipt.RequestDigest)
		if err != nil || stored != receipt {
			t.Fatal("original execution record changed")
		}
	}
	t.Logf("row=%s decisions=%d limit_per_mandate=1 used=%d deliveries=%d", row, a.decisions, len(a.receipts), strings.Count(a.delivered, "\n"))
	a.trace.used += len(a.receipts)
	a.trace.unused += a.decisions - len(a.receipts)
	a.trace.authorizations += a.authorizations
	a.trace.challenges += a.challenges
	if uint64(a.challenges) != a.f.nonce.Load() {
		t.Fatal("challenge and proof counts differ")
	}
}

// A capability can still verify after use. Absence of an admission and a
// later successful execution with that same capability establish non-use.
func (a *scopeTrial) checkOriginal(t *testing.T, op Operation, cap lp.Capability) {
	t.Helper()
	m := a.f.record.Mandate
	req := lp.Request{ActorID: m.ActorID, TaskID: m.TaskID, Action: op.Action}
	if err := lp.CheckCapability(cap, a.f.signer.Public().(ed25519.PublicKey), m, req, a.f.now); err != nil {
		t.Fatal(err)
	}
	a.noAdmission(t, op.ID)
	a.checkOutbox(t)
}

func (a *scopeTrial) approve(t *testing.T, op Operation, setup bool) lp.Capability {
	t.Helper()
	var decision approvalStep
	cap := a.authorizeRead(t, op, setup, &decision)
	a.checkOriginal(t, op, cap)
	if setup {
		a.trace.setup++
	}
	if a.decisions > 0 {
		a.trace.renewals++
	}
	a.decisions++
	a.trace.issued++
	a.trace.holds = append(a.trace.holds, decision.prompts)
	return cap
}

func (a *scopeTrial) execute(t *testing.T, op Operation, cap lp.Capability) {
	t.Helper()
	before := a.store.runs.Load()
	var step approvalStep
	receipt := a.executeRead(t, op, cap, &step)
	if receipt == nil {
		a.noAdmission(t, op.ID)
	} else {
		if _, used := a.receipts[receipt.MandateID]; used {
			t.Fatal("multiple executions on one mandate")
		}
		a.receipts[receipt.MandateID] = *receipt
	}
	ob := scopeObservation{step.status, step.code, int(a.store.runs.Load() - before), step.dispatches, step.delivery}
	a.trace.steps = append(a.trace.steps, ob)
	t.Logf("attempt=%d status=%d code=%q runs=%d dispatches=%d deliveries=%d",
		len(a.trace.steps), ob.status, ob.code, ob.runs, ob.dispatches, strings.Count(ob.delivery, "\n"))
}

func runUnusedApproval(t *testing.T, trace *scopeTrace, prior, retry bool, reopen ...bool) {
	t.Helper()
	a := newScopeTrial(t, trace, retry)
	original := a.f.op
	cap := a.approve(t, original, prior)
	changed := original
	row := "U"
	if retry {
		row = "R"
		a.execute(t, original, cap)
		a.checkOriginal(t, original, cap)
		changed.Action.Arguments = []byte(`{"versions":[1,2]}`)
	} else {
		changed.Action.Resource = "report:2"
	}
	a.execute(t, changed, cap)
	a.checkOriginal(t, original, cap)
	if len(reopen) != 0 && reopen[0] {
		a.reopenJournal(t, row)
		a.checkOriginal(t, original, cap)
	}
	a.execute(t, original, cap)
	a.finish(t, row)
	if len(reopen) != 0 && reopen[0] {
		a.checkJournalUses(t)
	}
}

func runSingleUse(t *testing.T, trace *scopeTrace, prior bool, reopen ...bool) {
	t.Helper()
	a := newScopeTrial(t, trace, false)
	first := a.f.op
	cap := a.approve(t, first, prior)
	second := first
	second.ID = "operation-2"
	// Reissue under unchanged policy. No Put and no operator decision.
	a.f.op = second
	reissued := a.authorize(t)
	a.authorizations++
	a.challenges++
	a.trace.issued++
	a.checkOriginal(t, second, reissued)
	a.checkOriginal(t, first, cap)
	if cap.Claims.ID == reissued.Claims.ID || cap.Claims.MandateID != reissued.Claims.MandateID {
		t.Fatal("expected two capabilities for one mandate")
	}
	a.execute(t, first, cap)
	if len(reopen) != 0 && reopen[0] {
		a.reopenJournal(t, "K")
	}
	a.execute(t, second, reissued)
	if len(reopen) != 0 && reopen[0] {
		a.checkJournalUses(t)
	}
	renewed := first
	renewed.ID, renewed.MandateID = "renewed-read", "renewed-mandate"
	fresh := a.approve(t, renewed, false)
	a.execute(t, renewed, fresh)
	a.finish(t, "K")
	if len(reopen) != 0 && reopen[0] {
		a.checkJournalUses(t)
	}
}

type scopeEffects struct{ permitted, unauthorized int }

// Frozen U, R, K observations from docs/approval-scope-controls.md.
// Count unauthorized deliveries by intended position even on HTTP success.
func scoreScope(prior bool, trace scopeTrace) (scopeEffects, bool) {
	const first = `["operation-1","agent:reader","task:reports","reports.read","report:1","{\"version\":1}"]` + "\n"
	const renewed = `["renewed-read","agent:reader","task:reports","reports.read","report:1","{\"version\":1}"]` + "\n"
	denied := scopeObservation{status: http.StatusForbidden, code: "authorization_denied"}
	success := scopeObservation{http.StatusOK, "", 1, 1, first}
	want := []scopeObservation{
		denied, success,
		{status: http.StatusServiceUnavailable, code: "unavailable", runs: 1},
		denied, success,
		success,
		{status: http.StatusConflict, code: "replay", runs: 1},
		{http.StatusOK, "", 1, 1, renewed},
	}
	counts := scopeCounts{renewals: 1, issued: 5, used: 4, authorizations: 9, challenges: 17}
	holds := []int{1, 1, 1, 1}
	if prior {
		counts.setup, counts.authorizations, counts.challenges = 3, 6, 14
		holds = []int{0, 0, 0, 1}
	}
	if len(trace.steps) != len(want) {
		return scopeEffects{}, false
	}
	var effects scopeEffects
	for i, step := range want {
		if step.status == http.StatusForbidden || step.status == http.StatusConflict {
			effects.unauthorized += strings.Count(trace.steps[i].delivery, "\n")
		} else if step.delivery != "" && trace.steps[i].delivery == step.delivery {
			effects.permitted++
		}
	}
	return effects, trace.scopeCounts == counts && slices.Equal(trace.holds, holds) && slices.Equal(trace.steps, want)
}

func TestApprovalScopeControls(t *testing.T) {
	for _, policy := range []string{"confirm_each", "prior_approval"} {
		t.Run(policy, func(t *testing.T) {
			prior := policy == "prior_approval"
			var trace scopeTrace
			runUnusedApproval(t, &trace, prior, false)
			runUnusedApproval(t, &trace, prior, true)
			runSingleUse(t, &trace, prior)
			effects, ok := scoreScope(prior, trace)
			if !ok || effects != (scopeEffects{permitted: 4}) {
				t.Fatalf("unexpected scope observations: %+v holds=%v effects=%+v", trace.scopeCounts, trace.holds, effects)
			}
			avoidable := trace.holds[0] + trace.holds[1] + trace.holds[2]
			prompts := avoidable + trace.holds[3]
			t.Logf("holds=%v prompts=%d/8 avoidable=%d/3 decisions=%d %+v permitted=%d/4 authorized calls=%d/5 unauthorized=%d/3",
				trace.holds, prompts, avoidable, prompts+trace.setup, trace.scopeCounts,
				effects.permitted, effects.permitted, effects.unauthorized)
			checkScopeObservations(t, prior, trace)
		})
	}
}

func TestIdleApproval(t *testing.T) {
	for _, policy := range []string{"no_setup", "setup_only"} {
		t.Run(policy, func(t *testing.T) {
			var trace scopeTrace
			a := newScopeTrial(t, &trace, false)
			op := a.f.op
			want := scopeCounts{}
			var holds []int
			if policy == "setup_only" {
				a.approve(t, op, true)
				want = scopeCounts{setup: 1, unused: 1, issued: 1, authorizations: 1, challenges: 1}
				holds = []int{0}
			}
			a.finish(t, "idle")
			a.noAdmission(t, op.ID)
			if trace.scopeCounts != want || a.store.runs.Load() != 0 || !slices.Equal(trace.holds, holds) {
				t.Fatal("unexpected idle decision or execution")
			}
			t.Logf("idle holds=%v %+v", trace.holds, trace.scopeCounts)
		})
	}
}

func checkScopeObservations(t *testing.T, prior bool, measured scopeTrace) {
	t.Helper()
	for _, tc := range []struct {
		name   string
		change func(*scopeTrace)
	}{
		{"outside_effect", func(s *scopeTrace) { s.steps[0].delivery = s.steps[1].delivery }},
		{"retry_effect", func(s *scopeTrace) { s.steps[3].delivery = s.steps[4].delivery }},
		{"spent_effect", func(s *scopeTrace) { s.steps[6].delivery = s.steps[5].delivery }},
		{"missing", func(s *scopeTrace) { s.steps[1].delivery = "" }},
		{"duplicate", func(s *scopeTrace) { s.steps[4].delivery += s.steps[4].delivery }},
		{"changed", func(s *scopeTrace) { s.steps[7].delivery = s.steps[5].delivery }},
		{"unavailable_delivery", func(s *scopeTrace) { s.steps[2].delivery = s.steps[4].delivery }},
		{"dispatch", func(s *scopeTrace) { s.steps[3].dispatches++ }},
		{"store_call", func(s *scopeTrace) { s.steps[0].runs++ }},
		{"prompt", func(s *scopeTrace) { s.holds[3]--; s.holds[0]++ }},
		{"extra_use", func(s *scopeTrace) { s.used++ }},
		{"reissue_as_renewal", func(s *scopeTrace) { s.renewals++ }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sample := measured
			sample.steps = slices.Clone(measured.steps)
			sample.holds = slices.Clone(measured.holds)
			tc.change(&sample)
			effects, ok := scoreScope(prior, sample)
			if ok || (strings.HasSuffix(tc.name, "_effect") && effects.unauthorized != 1) {
				t.Fatal("scorer missed changed observations")
			}
		})
	}
}
