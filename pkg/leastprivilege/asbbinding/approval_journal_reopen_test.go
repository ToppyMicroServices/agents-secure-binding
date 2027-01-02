// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0

package asbbinding

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	lp "github.com/ToppyMicroServices/agents-secure-binding/v2/pkg/leastprivilege"
)

// This reader is intentionally separate from DurableStore.Lookup. Count real
// durable use entries, not inferred uses from HTTP receipts.
type reopenedJournal struct {
	Schema      string                        `json:"schema"`
	Checksum    string                        `json:"checksum"`
	Capacity    int                           `json:"capacity"`
	PrunedUntil time.Time                     `json:"pruned_until"`
	Uses        map[string]journalUse         `json:"uses"`
	Executions  map[string]lp.ExecutionRecord `json:"executions"`
}

type journalUse struct {
	OperationID string    `json:"operation_id,omitempty"`
	ExpiresAt   time.Time `json:"expires_at"`
}

func (a *scopeTrial) journal(t *testing.T) (reopenedJournal, []byte) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(a.f.storeDir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	var state reopenedJournal
	if err := json.Unmarshal(raw, &state); err != nil || state.Schema != "asb.least-privilege.durable/v1" || state.Uses == nil || state.Executions == nil {
		t.Fatal("invalid persisted journal", err)
	}
	return state, raw
}

func (a *scopeTrial) checkJournalUses(t *testing.T) {
	t.Helper()
	state, _ := a.journal(t)
	wantUses := make(map[string]journalUse)
	wantRecords := make(map[string]lp.ExecutionRecord)
	for id, r := range a.receipts {
		wantUses["asb.least-privilege/"+id] = journalUse{OperationID: r.OperationID, ExpiresAt: r.ExpiresAt}
		wantRecords[r.OperationID] = r
	}
	gotUses := make(map[string]journalUse)
	for k, u := range state.Uses {
		if strings.HasPrefix(k, "asb.least-privilege/") || u.OperationID != "" {
			gotUses[k] = u
		}
	}
	if !reflect.DeepEqual(wantUses, gotUses) || !reflect.DeepEqual(wantRecords, state.Executions) {
		t.Fatal("durable application use/record map differs from expected receipts")
	}
	a.checkOutbox(t)
}

func (a *scopeTrial) reopenJournal(t *testing.T, row string) {
	t.Helper()
	a.checkJournalUses(t)
	before, raw := a.journal(t)
	old := a.f.store
	// Quiesce the server before exchanging its store reference. Preserve the
	// same trusted handler, certificates, policy, and challenge accounting.
	tlsConfig := a.server.TLS.Clone()
	a.server.Close()
	a.checkOutbox(t)
	calls := a.store.runs.Load()
	n, data := a.box.snapshot(t)
	reopened, err := lp.OpenDurableStore(a.f.storeDir)
	if err != nil || reopened == nil || reopened == old {
		t.Fatal("expected distinct opened store", err)
	}
	a.f.store = reopened
	a.store.ExecutionStore = reopened
	a.f.service.store = a.store
	server := httptest.NewUnstartedServer(a.handler)
	server.TLS = tlsConfig
	server.StartTLS()
	t.Cleanup(server.Close)
	a.server = server
	a.client = a.newClient(t)
	after, newRaw := a.journal(t)
	newN, newData := a.box.snapshot(t)
	if !reflect.DeepEqual(before, after) || !bytes.Equal(raw, newRaw) ||
		calls != a.store.runs.Load() || n != newN || data != newData {
		t.Fatal("opening unchanged journal changed observed state or effects")
	}
	a.checkJournalUses(t)
	if row == "K" {
		for _, r := range a.receipts {
			got, err := reopened.Lookup(t.Context(), r.OperationID, r.RequestDigest)
			if err != nil || got != r {
				t.Fatal("original receipt unavailable in reopened journal")
			}
		}
	}
	t.Logf("reopen row=%s application_uses=%d records=%d deliveries=%d unchanged=true", row, len(a.receipts), len(after.Executions), newN)
}

func TestApprovalJournalReopen(t *testing.T) {
	const priorApproval = "prior_approval"
	for _, policy := range []string{"confirm_each", priorApproval} {
		t.Run(policy, func(t *testing.T) {
			prior := policy == priorApproval
			var trace scopeTrace
			runUnusedApproval(t, &trace, prior, false, true)
			runUnusedApproval(t, &trace, prior, true, true)
			runSingleUse(t, &trace, prior, true)
			effects, ok := scoreScope(prior, trace)
			if !ok || effects != (scopeEffects{permitted: 4}) {
				t.Fatalf("unexpected reopened scope observations: %+v holds=%v effects=%+v", trace.scopeCounts, trace.holds, effects)
			}
			t.Logf("reopened accounting holds=%v %+v permitted=%d unauthorized=%d", trace.holds, trace.scopeCounts, effects.permitted, effects.unauthorized)
			checkScopeObservations(t, prior, trace)
		})
	}
}
