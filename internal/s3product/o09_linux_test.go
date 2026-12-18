// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0

package s3product

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	lp "github.com/ToppyMicroServices/agents-secure-binding/v2/pkg/leastprivilege"
	"github.com/ToppyMicroServices/agents-secure-binding/v2/pkg/leastprivilege/asbbinding"
)

func TestO09S3Diagnostics(t *testing.T) {
	pairedDiagnostics(t, false)
}

func TestO09LoopbackDiagnostics(t *testing.T) { pairedDiagnostics(t, true) }

func pairedDiagnostics(t *testing.T, loopback bool) {
	t.Helper()
	ctx := t.Context()
	seed := filepath.Join(t.TempDir(), "seed")
	store, err := lp.CreateSQLiteStore(ctx, seed)
	if err != nil {
		t.Fatal(err)
	}
	namespace := store.Namespace()
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	// Two isolated copies of a closed, empty synthetic journal preserve the
	// namespace, operation, mandate and signed capability across the pair.
	initial, err := os.ReadFile(filepath.Join(seed, "journal.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	problem := lp.Problem{Schema: lp.ProblemSchemaV1, Permissions: []lp.Permission{{ID: "read", Cost: 1}}, Grants: []lp.Grant{{ID: "read", Permissions: []string{"read"}}}, Required: []string{"read"}, Allowed: []string{"read"}}
	solution, err := lp.Solve(t.Context(), problem, 2)
	if err != nil {
		t.Fatal(err)
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	request := lp.Request{ActorID: "actor", TaskID: "task", Action: lp.Action{Operation: "read", Resource: "private-fixture-resource"}}
	action, err := lp.DigestAction(request.Action)
	if err != nil {
		t.Fatal(err)
	}
	mandate := lp.Mandate{ID: namespace + "/mandate", PolicyRef: "test", ActorID: request.ActorID, TaskID: request.TaskID, ActionDigest: action, ProblemDigest: solution.ProblemDigest, NotBefore: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour), MaxTTLSeconds: 300, AllowAutomatic: true}
	authorizer, err := lp.NewAuthorizer(lp.AuthorizerConfig{Problem: problem, Mandate: mandate, SigningKey: private, Clock: func() time.Time { return now }, MaxEvaluations: 2})
	if err != nil {
		t.Fatal(err)
	}
	capability, err := authorizer.Authorize(t.Context(), request, solution)
	if err != nil {
		t.Fatal(err)
	}
	id := namespace + "/operation"
	var first []byte
	for _, state := range []lp.ExecutionState{lp.ExecutionSucceeded, lp.ExecutionFailed} {
		dir := t.TempDir()
		if err := os.Chmod(dir, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "journal.sqlite"), initial, 0600); err != nil {
			t.Fatal(err)
		}
		journal, err := lp.OpenSQLiteStore(ctx, dir)
		if err != nil {
			t.Fatal(err)
		}
		sink, err := os.CreateTemp(t.TempDir(), "stderr")
		if err != nil {
			t.Fatal(err)
		}
		previous := os.Stderr
		os.Stderr = sink
		d := newDiagnostics(os.Stderr)
		os.Stderr = previous
		t.Cleanup(func() { d.Close(); _ = sink.Close() })
		observed := &observedStore{SQLiteStore: journal, diagnostics: d}
		ledger := make(map[string]lp.EffectResult)
		sum := sha256.Sum256([]byte("synthetic ledger receipt " + string(state)))
		evidence := "sha256:" + hex.EncodeToString(sum[:])
		execute := d.executor(func(_ context.Context, key string, _ lp.Request, _ lp.Solution) (lp.EffectResult, error) {
			ledger[key] = lp.EffectResult{State: state, EvidenceDigest: evidence}
			return lp.EffectResult{}, errors.New("synthetic lost acknowledgement")
		})
		record, err := observed.Run(ctx, id, capability, public, mandate, request, now, func(ctx context.Context, key string, req lp.Request) (lp.EffectResult, error) {
			return execute(ctx, key, req, solution)
		})
		if !errors.Is(err, lp.ErrOutcomeUnknown) || record.State != lp.ExecutionUnknown {
			t.Fatal("journal did not preserve uncertainty", err)
		}
		result, ok := ledger[id]
		if !ok || result.State != state || result.EvidenceDigest != evidence {
			t.Fatal("missing authoritative synthetic result")
		}
		// S3 Serve registers no reconciler. Exercise the journal transition
		// directly, then read it via the operator's actual inspect command.
		if _, err := observed.Complete(ctx, id, record.RequestDigest, result.State, result.EvidenceDigest); err != nil {
			t.Fatal(err)
		}
		if err := journal.Close(); err != nil {
			t.Fatal(err)
		}
		if loopback {
			func() {
				old := os.Stderr
				os.Stderr = sink
				defer func() { os.Stderr = old }()
				exerciseLoopbackServer(t, dir, &asbbinding.Operation{ID: id, MandateID: mandate.ID, Action: request.Action})
			}()
		}
		var audit bytes.Buffer
		if err := Run(ctx, []string{"inspect", "--directory", dir, "--operation", id, "--request-digest", record.RequestDigest}, &audit); err != nil {
			t.Fatal(err)
		}
		var receipt lp.ExecutionRecord
		if err := json.Unmarshal(audit.Bytes(), &receipt); err != nil || receipt.OperationID != id || receipt.State != state || receipt.EvidenceDigest != evidence {
			t.Fatal("inspect did not confirm the ledger entry", err)
		}
		d.Close()
		<-d.done
		// A reader with inspect access can join the ordinary correlation
		// to this receipt. It is stable across outcomes and is not anonymous.
		hash := sha256.Sum256([]byte(receipt.OperationID))
		correlation := hex.EncodeToString(hash[:16])
		stderr, err := os.ReadFile(sink.Name())
		if err != nil {
			t.Fatal(err)
		}
		var events []map[string]string
		for _, line := range bytes.Split(bytes.TrimSpace(stderr), []byte{'\n'}) {
			var event map[string]string
			if err := json.Unmarshal(line, &event); err != nil {
				t.Fatal(err)
			}
			if _, err := time.Parse(time.RFC3339Nano, event["time"]); err != nil {
				t.Fatal(err)
			}
			delete(event, "time")
			events = append(events, event)
		}
		if loopback {
			if len(events) != 4 {
				t.Fatalf("unexpected loopback diagnostic count: %d", len(events))
			}
			// HTTP connection logging and server shutdown run independently.
			// Put only those two records in a fixed order for the paired comparison.
			if events[2]["stage"] == "shutdown" {
				events[2], events[3] = events[3], events[2]
			}
			for i, labels := range [][2]string{{"transport", "server_error"}, {"shutdown", "draining"}} {
				event := events[2+i]
				if len(event) != 2 || event["stage"] != labels[0] || event["code"] != labels[1] {
					t.Fatalf("unexpected loopback diagnostics: %v", events)
				}
			}
		} else if len(events) != 2 {
			t.Fatal("expected adapter and journal diagnostics")
		}
		for i, labels := range [][2]string{{"adapter", "rejected"}, {"execution", "outcome_unknown"}} {
			event := events[i]
			if len(event) != 3 || event["stage"] != labels[0] || event["code"] != labels[1] || event["correlation"] != correlation {
				t.Fatal("unexpected ordinary diagnostic payload")
			}
		}
		normalized, err := json.Marshal(events)
		if err != nil {
			t.Fatal(err)
		}
		if first != nil && !bytes.Equal(first, normalized) {
			t.Fatal("diagnostics distinguish the protected results")
		}
		first = normalized
	}
}
