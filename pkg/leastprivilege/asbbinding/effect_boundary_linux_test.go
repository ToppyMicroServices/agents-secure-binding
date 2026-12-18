// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0

package asbbinding

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	lp "github.com/ToppyMicroServices/agents-secure-binding/v2/pkg/leastprivilege"
)

// One appended line is one durable increment. This separate downstream file
// deliberately has no deduplication. Neither SQLite nor the HTTP response can
// establish the number of increments, and a second dispatch cannot hide.
type incrementSink struct {
	path                string
	mandate             lp.Mandate
	loseReply           bool
	dispatches, queries atomic.Int32
}

func (s *incrementSink) execute(_ context.Context, id string, request lp.Request, solution lp.Solution) (lp.EffectResult, error) {
	s.dispatches.Add(1)
	if request.Action.Operation != "counter.increment" || request.Action.Resource != "counter:local" ||
		!slices.Equal(solution.Effective, []string{"increment"}) {
		return lp.EffectResult{}, lp.ErrBinding
	}
	digest, err := lp.DigestExecution(id, s.mandate, request)
	if err != nil {
		return lp.EffectResult{}, err
	}
	f, err := os.OpenFile(s.path, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		return lp.EffectResult{}, err
	}
	line := id + " " + digest + "\n"
	_, writeErr := f.WriteString(line)
	if err := errors.Join(writeErr, f.Sync(), f.Close()); err != nil {
		return lp.EffectResult{}, err
	}
	if s.loseReply {
		return lp.EffectResult{}, errors.New("synthetic acknowledgement lost")
	}
	return lp.EffectResult{State: lp.ExecutionSucceeded, EvidenceDigest: testDigest(line)}, nil
}

func (s *incrementSink) reconcile(_ context.Context, record lp.ExecutionRecord, request lp.Request) (lp.EffectResult, error) {
	if s.queries.Add(1) == 1 {
		return lp.EffectResult{}, errors.New("synthetic downstream temporarily unavailable")
	}
	digest, err := lp.DigestExecution(record.OperationID, s.mandate, request)
	if err != nil || digest != record.RequestDigest {
		return lp.EffectResult{}, lp.ErrBinding
	}
	b, err := os.ReadFile(s.path)
	if err != nil || string(b) != record.OperationID+" "+digest+"\n" {
		return lp.EffectResult{}, lp.ErrOutcomeUnknown
	}
	return lp.EffectResult{State: lp.ExecutionSucceeded, EvidenceDigest: testDigest(string(b))}, nil
}

func (s *incrementSink) check(t *testing.T, line string, count, queries int) {
	t.Helper()
	b, err := os.ReadFile(s.path)
	if err != nil || string(b) != strings.Repeat(line, count) || int(s.dispatches.Load()) != count || int(s.queries.Load()) != queries {
		t.Fatalf("unexpected effect boundary: dispatches=%d bytes=%d queries=%d err=%v", s.dispatches.Load(), len(b), s.queries.Load(), err)
	}
}

// On restart only the operator's configuration, keys and the two on-disk
// stores survive. The service, handler, challenges and TLS connection are new.
func incrementApp(t *testing.T, store *lp.SQLiteStore, sink *incrementSink, previous *fixture) *httpFixture {
	t.Helper()
	return newHTTPFixture(t, func(f *fixture, c *HTTPConfig) {
		f.op = Operation{
			ID: store.Namespace() + "/increment", MandateID: store.Namespace() + "/mandate",
			Action: lp.Action{Operation: "counter.increment", Resource: "counter:local"},
		}
		f.record.Problem = lp.Problem{
			Schema:      lp.ProblemSchemaV1,
			Permissions: []lp.Permission{{ID: "increment", Cost: 1}},
			Grants:      []lp.Grant{{ID: "counter", Permissions: []string{"increment"}}},
			Required:    []string{"increment"}, Allowed: []string{"increment"},
		}
		var err error
		f.solution, err = lp.Solve(t.Context(), f.record.Problem, 2)
		if err != nil {
			t.Fatal(err)
		}
		m := &f.record.Mandate
		m.ID, m.PolicyRef, m.ActorID, m.TaskID = f.op.MandateID, "policy:increment", "agent:counter", "task:increment"
		m.ProblemDigest = f.solution.ProblemDigest
		m.ActionDigest, err = lp.DigestAction(f.op.Action)
		if err != nil {
			t.Fatal(err)
		}
		if previous != nil {
			f.record = previous.record
			f.signer, f.authority, f.actor = previous.signer, previous.authority, previous.actor
			f.nonce.Store(previous.nonce.Load())
		} else {
			sink.mandate = f.record.Mandate
		}
		f.policies = NewPolicies()
		if err = f.policies.Put(f.record); err != nil {
			t.Fatal(err)
		}
		if err = store.SyncMandates(t.Context(), []lp.Mandate{f.record.Mandate}); err != nil {
			t.Fatal(err)
		}
		c.Service, err = NewService(Config{
			Policies: f.policies, Store: store, Issuer: "authority", Audience: "executor", SigningKey: f.signer,
			GrantKeys:      map[string]ed25519.PublicKey{"authority-key": f.authority.Public().(ed25519.PublicKey)},
			ActorKeys:      map[string]ed25519.PublicKey{"actor-key": f.actor.Public().(ed25519.PublicKey)},
			MaxEvaluations: 2, Clock: f.service.clock,
			Executors:   map[string]Executor{f.op.Action.Operation: sink.execute},
			Reconcilers: map[string]Reconciler{f.op.Action.Operation: sink.reconcile},
		})
		if err != nil {
			t.Fatal(err)
		}
	})
}

func TestO08AdmissionAtEffectBoundary(t *testing.T) {
	for _, scenario := range []string{"revoked", "changed_policy", "success", "lost_reply"} {
		t.Run(scenario, func(t *testing.T) {
			ctx := t.Context()
			dir := t.TempDir()
			sink := &incrementSink{path: filepath.Join(dir, "downstream"), loseReply: scenario == "lost_reply"}
			if err := os.WriteFile(sink.path, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, "journal")
			store, err := lp.CreateSQLiteStore(ctx, path)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = store.Close() })
			h := incrementApp(t, store, sink, nil)
			capability := h.authorize(t)
			if scenario == "revoked" {
				if err := h.f.policies.Revoke(h.f.op.MandateID); err != nil {
					t.Fatal(err)
				}
			}
			if scenario == "changed_policy" {
				// The proof binds the current policy. The earlier capability does not.
				h.f.record.Mandate.PolicyRef = "policy:new-revision"
				if err := h.f.policies.Put(h.f.record); err != nil {
					t.Fatal(err)
				}
			}
			op, m := h.f.op, h.f.record.Mandate
			digest, err := lp.DigestExecution(op.ID, m, lp.Request{ActorID: m.ActorID, TaskID: m.TaskID, Action: op.Action})
			if err != nil {
				t.Fatal(err)
			}
			line := op.ID + " " + digest + "\n"
			request := func(mode string, status int, code string) *lp.ExecutionRecord {
				t.Helper()
				c := h.challenge(t, h.client, mode)
				p := h.proof(t, c, nil)
				var input any
				if mode == "reconcile" {
					input = HTTPReconcileRequest{ChallengeID: c.ChallengeID, Operation: h.f.op, Proof: p}
				} else {
					input = HTTPExecuteRequest{ChallengeID: c.ChallengeID, Operation: h.f.op, Proof: p, Capability: capability}
				}
				got, raw, _ := h.post(t, h.client, "/"+mode, input)
				var result HTTPResponse
				var expected lp.ExecutionState
				if code == "outcome_unknown" {
					expected = lp.ExecutionUnknown
				}
				if got != status || json.Unmarshal(raw, &result) != nil || result.Error != code || result.Capability != nil ||
					(result.Execution != nil) != (status == http.StatusOK) || result.State != expected {
					t.Fatalf("%s returned HTTP %d, expected %d and %q", mode, got, status, code)
				}
				return result.Execution
			}
			if scenario == "revoked" || scenario == "changed_policy" {
				request("execute", http.StatusForbidden, "authorization_denied")
				if _, err = store.Lookup(ctx, op.ID, digest); !errors.Is(err, lp.ErrExecutionNotFound) {
					t.Fatalf("denial recorded an execution: %v", err)
				}
				sink.check(t, line, 0, 0)
				return
			}
			var receipt *lp.ExecutionRecord
			queries := 0
			if sink.loseReply {
				unknown := func(mode string, reads int) {
					t.Helper()
					request(mode, http.StatusConflict, "outcome_unknown")
					entry, err := store.Lookup(ctx, op.ID, digest)
					if err != nil || entry.State != lp.ExecutionUnknown || entry.EvidenceDigest != "" {
						t.Fatal("uncertainty not retained", err)
					}
					sink.check(t, line, 1, reads)
				}
				unknown("execute", 0)
				h.server.Close()
				if err = store.Close(); err != nil {
					t.Fatal(err)
				}
				reopened, err := lp.OpenSQLiteStore(ctx, path)
				if err != nil {
					t.Fatal(err)
				}
				store = reopened
				h = incrementApp(t, store, sink, h.f)
				unknown("execute", 0)
				// A second valid mandate changes the request digest, even for
				// the same action and operation ID. Neither path may reuse it.
				original := capability
				h.f.record.Mandate.ID += "-other"
				h.f.op.MandateID = h.f.record.Mandate.ID
				if err := h.f.policies.Put(h.f.record); err != nil {
					t.Fatal(err)
				}
				if err := store.SyncMandates(ctx, []lp.Mandate{m, h.f.record.Mandate}); err != nil {
					t.Fatal(err)
				}
				capability = h.authorize(t)
				request("execute", http.StatusForbidden, "authorization_denied")
				request("reconcile", http.StatusForbidden, "authorization_denied")
				sink.check(t, line, 1, 0)
				h.f.record.Mandate, h.f.op, capability = m, op, original
				// An execute authorization is not a recovery authorization. The
				// caller's reported outcome must not become the recovery source.
				c := h.challenge(t, h.client, "execute")
				status, _, _ := h.post(t, h.client, "/reconcile", HTTPReconcileRequest{
					ChallengeID: c.ChallengeID, Operation: op, Proof: h.proof(t, c, nil),
				})
				if status != http.StatusForbidden {
					t.Fatal("expected distinct recovery authorization")
				}
				c = h.challenge(t, h.client, "reconcile")
				status, _, _ = h.post(t, h.client, "/reconcile", struct {
					HTTPReconcileRequest
					State lp.ExecutionState `json:"state"`
				}{HTTPReconcileRequest{ChallengeID: c.ChallengeID, Operation: op, Proof: h.proof(t, c, nil)}, lp.ExecutionFailed})
				if status != http.StatusBadRequest {
					t.Fatal("caller outcome accepted as input")
				}
				sink.check(t, line, 1, 0)
				unknown("reconcile", 1)
				unknown("execute", 1)
				receipt = request("reconcile", http.StatusOK, "")
				queries = 2
			} else {
				receipt = request("execute", http.StatusOK, "")
			}
			entry, err := store.Lookup(ctx, op.ID, digest)
			if err != nil || entry != *receipt || entry.State != lp.ExecutionSucceeded || entry.EvidenceDigest != testDigest(line) {
				t.Fatal("receipt differs from authoritative increment", err)
			}
			for _, mode := range []string{"execute", "reconcile"} {
				if *request(mode, http.StatusOK, "") != entry {
					t.Fatal("terminal receipt changed")
				}
				sink.check(t, line, 1, queries)
			}
		})
	}
}
