// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0

package asbbinding

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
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

// One appended line is one durable increment. This separate downstream file
// deliberately has no deduplication. Neither SQLite nor the HTTP response can
// establish the number of increments, and a second dispatch cannot hide.
type incrementSink struct {
	path                string
	mandate             lp.Mandate
	loseReply           bool
	paired, refuse      bool
	dispatches, queries atomic.Int32
	synced, lost        atomic.Int32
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
	path, line := s.path, id+" "+digest+"\n"
	if s.refuse {
		// A separate positive refusal record is required. An empty
		// increment file alone cannot establish that nothing happened.
		path, line = s.path+".refused", "refused "+line
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		return lp.EffectResult{}, err
	}
	return s.replyAfterAppend(f, line)
}

type decisionFile interface {
	io.StringWriter
	Sync() error
	Close() error
}

// A line may be visible even if Sync or Close failed. Never count that
// as a successful append followed by a deliberately lost acknowledgement.
func (s *incrementSink) replyAfterAppend(f decisionFile, line string) (lp.EffectResult, error) {
	n, writeErr := f.WriteString(line)
	if n != len(line) && writeErr == nil {
		writeErr = io.ErrShortWrite
	}
	if err := errors.Join(writeErr, f.Sync(), f.Close()); err != nil {
		return lp.EffectResult{}, err
	}
	s.synced.Add(1)
	if s.loseReply {
		s.lost.Add(1)
		return lp.EffectResult{}, errors.New("synthetic acknowledgement lost")
	}
	if s.refuse {
		return lp.EffectResult{State: lp.ExecutionFailed, EvidenceDigest: testDigest(line)}, nil
	}
	return lp.EffectResult{State: lp.ExecutionSucceeded, EvidenceDigest: testDigest(line)}, nil
}

func (s *incrementSink) reconcile(_ context.Context, record lp.ExecutionRecord, request lp.Request) (lp.EffectResult, error) {
	query := s.queries.Add(1)
	if query == 1 {
		return lp.EffectResult{}, errors.New("synthetic downstream temporarily unavailable")
	}
	digest, err := lp.DigestExecution(record.OperationID, s.mandate, request)
	if err != nil || digest != record.RequestDigest {
		return lp.EffectResult{}, lp.ErrBinding
	}
	line := record.OperationID + " " + digest + "\n"
	increments, err := os.ReadFile(s.path)
	if err != nil {
		return lp.EffectResult{}, lp.ErrOutcomeUnknown
	}
	refusals, err := os.ReadFile(s.path + ".refused")
	if err != nil {
		return lp.EffectResult{}, lp.ErrOutcomeUnknown
	}
	// Change only the lookup view, never either file. Derive the
	// response from the visible evidence, without consulting s.refuse.
	if s.paired {
		switch query {
		case 2:
			increments, refusals = nil, nil
		case 3:
			increments, refusals = []byte(line), []byte("refused "+line)
		}
	}
	switch {
	case string(increments) == line && len(refusals) == 0:
		return lp.EffectResult{State: lp.ExecutionSucceeded, EvidenceDigest: testDigest(string(increments))}, nil
	case len(increments) == 0 && string(refusals) == "refused "+line:
		return lp.EffectResult{State: lp.ExecutionFailed, EvidenceDigest: testDigest(string(refusals))}, nil
	default:
		return lp.EffectResult{}, lp.ErrOutcomeUnknown
	}
}

func (s *incrementSink) check(t *testing.T, line string, count, queries int) {
	t.Helper()
	effects, refusals := strings.Repeat(line, count), ""
	if s.refuse {
		effects, refusals = "", strings.Repeat("refused "+line, count)
	}
	b, err := os.ReadFile(s.path)
	r, refusalErr := os.ReadFile(s.path + ".refused")
	lost := 0
	if s.loseReply {
		lost = count
	}
	if err != nil || refusalErr != nil || string(b) != effects || string(r) != refusals ||
		int(s.synced.Load()) != count || int(s.lost.Load()) != lost ||
		int(s.dispatches.Load()) != count || int(s.queries.Load()) != queries {
		t.Fatalf("unexpected effect boundary: dispatches=%d queries=%d synced=%d lost=%d",
			s.dispatches.Load(), s.queries.Load(), s.synced.Load(), s.lost.Load())
	}
}

// The service, handler, challenges and TLS connection are new on restart.
// The operator configuration, keys, SQLite and downstream files survive.
func incrementApp(t *testing.T, store *lp.SQLiteStore, sink *incrementSink, previous *fixture, out io.Writer) *httpFixture {
	t.Helper()
	return newHTTPFixtureWithLog(t, out, func(f *fixture, c *HTTPConfig) {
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
		}
		sink.mandate = f.record.Mandate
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
	const lostRefusal = "lost_refusal"
	var image []byte
	var originalFixture *fixture
	var pairedRequest, pairedEvidence string
	for _, scenario := range []string{"revoked", "changed_policy", "success", "lost_reply", "lost_commit", lostRefusal} {
		t.Run(scenario, func(t *testing.T) {
			ctx := t.Context()
			dir := t.TempDir()
			paired := scenario == "lost_commit" || scenario == lostRefusal
			// Share the request and initial authority for both comparisons:
			// the same decision with/without its ACK, and two lost decisions.
			sameInput := paired || scenario == "success"
			sink := &incrementSink{
				path: filepath.Join(dir, "downstream"), paired: paired,
				loseReply: paired || scenario == "lost_reply", refuse: scenario == lostRefusal,
			}
			for _, name := range []string{sink.path, sink.path + ".refused"} {
				if err := os.WriteFile(name, nil, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			path := filepath.Join(dir, "journal")
			var store *lp.SQLiteStore
			var err error
			if sameInput {
				if image == nil {
					image = emptyIncrementJournal(t)
				}
				if err := os.Mkdir(path, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(path, "journal.sqlite"), image, 0o600); err != nil {
					t.Fatal(err)
				}
				store, err = lp.OpenSQLiteStore(ctx, path)
			} else {
				store, err = lp.CreateSQLiteStore(ctx, path)
			}
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = store.Close() })
			// Capture the same ordinary HTTP error stream across restart.
			// The two controls bracket every scenario, including denials.
			var diagnostics bytes.Buffer
			var previous *fixture
			if sameInput {
				previous = originalFixture
			}
			h := incrementApp(t, store, sink, previous, &diagnostics)
			if sameInput && originalFixture == nil {
				originalFixture = h.f
			}
			before := refusedPeer(t, h)
			defer func() {
				if t.Failed() {
					return
				}
				after := refusedPeer(t, h)
				h.server.Close()
				if !matchesRecoveryLog(diagnostics.String(), before, after) {
					t.Fatal("unexpected or incomplete HTTP diagnostics")
				}
			}()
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
			var lastQuery HTTPReconcileRequest
			request := func(mode string, status int, code string) *lp.ExecutionRecord {
				t.Helper()
				c := h.challenge(t, h.client, mode)
				p := h.proof(t, c, nil)
				var input any
				if mode == "reconcile" {
					lastQuery = HTTPReconcileRequest{ChallengeID: c.ChallengeID, Operation: h.f.op, Proof: p}
					input = lastQuery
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
				if code != "" {
					body, err := json.Marshal(HTTPResponse{Error: code, State: expected})
					if err != nil || !bytes.Equal(raw, append(body, '\n')) {
						t.Fatal("unexpected nonterminal response fields")
					}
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
			if scenario == "lost_reply" || paired {
				checkUnknown := func(reads int) {
					t.Helper()
					entry, err := store.Lookup(ctx, op.ID, digest)
					if err != nil || entry.OperationID != op.ID || entry.RequestDigest != digest ||
						entry.State != lp.ExecutionUnknown || entry.EvidenceDigest != "" {
						t.Fatal("uncertainty not retained", err)
					}
					sink.check(t, line, 1, reads)
				}
				unknown := func(mode string, reads int) {
					t.Helper()
					request(mode, http.StatusConflict, "outcome_unknown")
					checkUnknown(reads)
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
				h = incrementApp(t, store, sink, h.f, &diagnostics)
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
				checkUnknown(0)
				h.f.record.Mandate, h.f.op, capability = m, op, original
				// An execute authorization is not a recovery authorization. The
				// caller's reported outcome must not become the recovery source.
				c := h.challenge(t, h.client, "execute")
				status, raw, _ := h.post(t, h.client, "/reconcile", HTTPReconcileRequest{
					ChallengeID: c.ChallengeID, Operation: op, Proof: h.proof(t, c, nil),
				})
				if status != http.StatusForbidden || string(raw) != `{"error":"authorization_denied"}`+"\n" {
					t.Fatal("expected distinct recovery authorization")
				}
				checkUnknown(0)
				c = h.challenge(t, h.client, "reconcile")
				status, raw, _ = h.post(t, h.client, "/reconcile", struct {
					HTTPReconcileRequest
					State lp.ExecutionState `json:"state"`
				}{HTTPReconcileRequest{ChallengeID: c.ChallengeID, Operation: op, Proof: h.proof(t, c, nil)}, lp.ExecutionFailed})
				if status != http.StatusBadRequest || string(raw) != `{"error":"invalid_request"}`+"\n" {
					t.Fatal("caller outcome accepted as input")
				}
				checkUnknown(0)
				unknown("reconcile", 1)
				unknown("execute", 1)
				queries = 2
				if paired {
					// Reuse of the consumed, unavailable lookup cannot
					// advance the query count or disclose a result.
					status, raw, _ := h.post(t, h.client, "/reconcile", lastQuery)
					if status != http.StatusConflict || string(raw) != `{"error":"replay"}`+"\n" {
						t.Fatal("unexpected response to consumed recovery challenge")
					}
					checkUnknown(1)
					unknown("reconcile", 2) // missing
					unknown("reconcile", 3) // conflicting
					queries = 4
				}
				receipt = request("reconcile", http.StatusOK, "")
			} else {
				receipt = request("execute", http.StatusOK, "")
			}
			entry, err := store.Lookup(ctx, op.ID, digest)
			want, evidence := lp.ExecutionSucceeded, testDigest(line)
			// Check the outcome required by the scenario independently
			// of the executor's configured decision.
			if scenario == lostRefusal {
				want, evidence = lp.ExecutionFailed, testDigest("refused "+line)
			}
			if err != nil || entry != *receipt || entry.State != want || entry.EvidenceDigest != evidence ||
				entry.OperationID != op.ID || entry.RequestDigest != digest {
				t.Fatal("receipt differs from authoritative decision")
			}
			sink.check(t, line, 1, queries)
			if sameInput {
				sameDecision := pairedEvidence == evidence
				if pairedRequest != "" && (pairedRequest != digest || sameDecision != (want == lp.ExecutionSucceeded)) {
					t.Fatal("paired request or authoritative decision disagrees")
				}
				if pairedRequest == "" {
					pairedRequest, pairedEvidence = digest, evidence
				}
			}
			for _, mode := range []string{"execute", "reconcile"} {
				if *request(mode, http.StatusOK, "") != entry {
					t.Fatal("terminal receipt changed")
				}
				if persisted, err := store.Lookup(ctx, op.ID, digest); err != nil || persisted != entry {
					t.Fatal("terminal readback changed the stored record")
				}
				sink.check(t, line, 1, queries)
			}
			// A fresh, correctly bound proof does not authorize a read
			// after current policy has revoked the original mandate.
			c := h.challenge(t, h.client, "reconcile")
			input := HTTPReconcileRequest{ChallengeID: c.ChallengeID, Operation: op, Proof: h.proof(t, c, nil)}
			if err := h.f.policies.Revoke(m.ID); err != nil {
				t.Fatal(err)
			}
			status, raw, _ := h.post(t, h.client, "/reconcile", input)
			if status != http.StatusForbidden || string(raw) != `{"error":"authorization_denied"}`+"\n" {
				t.Fatal("unexpected terminal read response after revocation")
			}
			if persisted, err := store.Lookup(ctx, op.ID, digest); err != nil || persisted != entry {
				t.Fatal("revoked read changed the terminal record")
			}
			sink.check(t, line, 1, queries)
		})
	}
}

type decisionProbe struct {
	writeErr, syncErr, closeErr error
	short                       bool
	calls                       string
}

func (p *decisionProbe) WriteString(s string) (int, error) {
	p.calls += "write"
	if p.short || p.writeErr != nil {
		return len(s) - 1, p.writeErr
	}
	return len(s), nil
}

func (p *decisionProbe) Sync() error {
	p.calls += "/sync"
	return p.syncErr
}

func (p *decisionProbe) Close() error {
	p.calls += "/close"
	return p.closeErr
}

func TestO09DecisionPersistence(t *testing.T) {
	fault := errors.New("synthetic persistence failure")
	for _, tc := range []struct {
		name string
		file decisionProbe
		want error
	}{
		{"write", decisionProbe{writeErr: fault}, fault},
		{"short", decisionProbe{short: true}, io.ErrShortWrite},
		{"sync", decisionProbe{syncErr: fault}, fault},
		{"close", decisionProbe{closeErr: fault}, fault},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := incrementSink{loseReply: true}
			got, err := s.replyAfterAppend(&tc.file, "synthetic decision\n")
			if !errors.Is(err, tc.want) || got != (lp.EffectResult{}) || tc.file.calls != "write/sync/close" ||
				s.synced.Load() != 0 || s.lost.Load() != 0 {
				t.Fatal("storage failure misclassified as a committed decision or lost reply")
			}
		})
	}
}

func emptyIncrementJournal(t *testing.T) []byte {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "empty")
	store, err := lp.CreateSQLiteStore(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	initial, err := os.ReadFile(filepath.Join(dir, "journal.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	return initial
}

// Trigger the real server logger with a local client that has no certificate.
// Derive the exact peer from the client socket, independently of the log.
func refusedPeer(t *testing.T, h *httpFixture) string {
	t.Helper()
	addr := h.server.Listener.Addr().(*net.TCPAddr)
	if !addr.IP.IsLoopback() {
		t.Fatal("expected loopback server")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", addr.String())
	if err != nil {
		t.Fatal("cannot connect diagnostic control")
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		t.Fatal("cannot bound diagnostic control")
	}
	config := h.clientTLS.Clone()
	config.Certificates = nil
	// TLS 1.3 may report the certificate refusal on the first read.
	var b [1]byte
	if n, err := tls.Client(conn, config).Read(b[:]); n != 0 || err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal("missing client certificate was not promptly rejected")
	}
	return conn.LocalAddr().String()
}

func matchesRecoveryLog(raw, before, after string) bool {
	line := func(peer string) string {
		return "http: TLS handshake error from " + peer + ": tls: client didn't provide a certificate\n"
	}
	return raw == line(before)+line(after)
}

func TestO09RecoveryLogControls(t *testing.T) {
	const (
		first  = "127.0.0.1:41001"
		last   = "127.0.0.1:41002"
		line   = "http: TLS handshake error from 127.0.0.1:41001: tls: client didn't provide a certificate\n"
		second = "http: TLS handshake error from 127.0.0.1:41002: tls: client didn't provide a certificate\n"
		good   = line + second
	)
	if !matchesRecoveryLog(good, first, last) {
		t.Fatal("valid diagnostic pair was rejected")
	}
	for name, raw := range map[string]string{
		"missing":       line,
		"duplicate":     line + good,
		"extra":         line + "synthetic outcome\n" + second,
		"altered":       strings.Replace(good, "TLS", "other", 1),
		"wrong_peer":    line + line,
		"truncated":     good[:len(good)-1],
		"unknown_field": strings.TrimSuffix(line, "\n") + " category=synthetic\n" + second,
		"derived_label": line + strings.TrimSuffix(second, "\n") + " outcome=confirmed\n",
	} {
		t.Run(name, func(t *testing.T) {
			if matchesRecoveryLog(raw, first, last) {
				t.Fatal("invalid HTTP diagnostics accepted")
			}
		})
	}
}
