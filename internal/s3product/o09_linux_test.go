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
	"slices"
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
	for _, state := range []lp.ExecutionState{lp.ExecutionSucceeded, lp.ExecutionFailed} {
		dir := t.TempDir()
		if err := os.Chmod(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "journal.sqlite"), initial, 0o600); err != nil {
			t.Fatal(err)
		}
		journal, err := lp.OpenSQLiteStore(ctx, dir)
		if err != nil {
			t.Fatal(err)
		}
		var sink bytes.Buffer
		d := newDiagnostics(&sink)
		t.Cleanup(d.Close)
		t.Cleanup(func() { _ = journal.Close() })
		observed := &observedStore{SQLiteStore: journal, diagnostics: d}
		var ledger []lp.EffectResult
		sum := sha256.Sum256([]byte("synthetic ledger receipt " + string(state)))
		evidence := "sha256:" + hex.EncodeToString(sum[:])
		execute := d.executor(func(_ context.Context, key string, _ lp.Request, _ lp.Solution) (lp.EffectResult, error) {
			if key != id {
				return lp.EffectResult{}, lp.ErrBinding
			}
			ledger = append(ledger, lp.EffectResult{State: state, EvidenceDigest: evidence})
			return lp.EffectResult{}, errors.New("synthetic lost acknowledgement")
		})
		record, err := observed.Run(ctx, id, capability, public, mandate, request, now, func(ctx context.Context, key string, req lp.Request) (lp.EffectResult, error) {
			return execute(ctx, key, req, solution)
		})
		if !errors.Is(err, lp.ErrOutcomeUnknown) || record.State != lp.ExecutionUnknown {
			t.Fatal("journal did not preserve uncertainty", err)
		}
		if len(ledger) != 1 || ledger[0].State != state || ledger[0].EvidenceDigest != evidence {
			t.Fatal("missing authoritative synthetic result")
		}
		// S3 Serve registers no reconciler. Exercise the journal transition
		// directly, then read it via the operator's actual inspect command.
		completed, err := observed.Complete(ctx, id, record.RequestDigest, ledger[0].State, ledger[0].EvidenceDigest)
		if err != nil {
			t.Fatal(err)
		}
		if err := journal.Close(); err != nil {
			t.Fatal(err)
		}
		if !loopback {
			// Prove that the actual ordinary writer is observable even when
			// receipt processing, including its failure path, is silent.
			_, _ = d.Write([]byte("private transport detail"))
		}
		d.Close()
		<-d.done
		if loopback {
			exerciseLoopbackServer(t, dir, &asbbinding.Operation{ID: id, MandateID: mandate.ID, Action: request.Action}, &sink)
		}
		var audit bytes.Buffer
		if err := Run(ctx, []string{"inspect", "--directory", dir, "--operation", id, "--request-digest", record.RequestDigest}, &audit); err != nil {
			t.Fatal(err)
		}
		var receipt lp.ExecutionRecord
		if err := json.Unmarshal(audit.Bytes(), &receipt); err != nil || receipt != completed || receipt.OperationID != id || receipt.State != state || receipt.EvidenceDigest != evidence {
			t.Fatal("inspect did not confirm the ledger entry", err)
		}
		if loopback {
			checkO09Events(t, sink.Bytes(), "transport/server_error", "shutdown/draining")
		} else {
			checkO09Events(t, sink.Bytes(), "transport/server_error")
		}
	}
}

// Compare the full emitted bytes to a test-owned allowlist. Decode only the
// timestamp. Re-marshalling into the production struct could hide unknown,
// duplicated or outcome-dependent fields. Concurrent events may arrive in
// either order but every expected event must occur exactly once.
func checkO09Events(t *testing.T, raw []byte, want ...string) {
	t.Helper()
	if !o09EventsMatch(raw, want...) {
		t.Fatalf("unexpected diagnostic stream (%d bytes), expected %v", len(raw), want)
	}
}

func o09EventsMatch(raw []byte, want ...string) bool {
	if len(raw) == 0 || raw[len(raw)-1] != '\n' {
		return false
	}
	lines := bytes.Split(raw[:len(raw)-1], []byte{'\n'})
	if len(lines) != len(want) {
		return false
	}
	expected := map[string]string{
		"transport/server_error": `"stage":"transport","code":"server_error"}`,
		"shutdown/draining":      `"stage":"shutdown","code":"draining"}`,
		"sts/AccessDenied":       `"stage":"sts","code":"AccessDenied","cli":{"exit_code":1,"failure":"exit","format":"json","parse":"classified","provider_code":"AccessDenied","stderr_bytes":62,"stderr_limit_exceeded":false,"stdout_limit_exceeded":false}}`,
	}
	left := slices.Clone(want)
	for _, line := range lines {
		var stamp struct {
			Time time.Time `json:"time"`
		}
		if json.Unmarshal(line, &stamp) != nil || stamp.Time.IsZero() {
			return false
		}
		prefix := `{"time":"` + stamp.Time.UTC().Format(time.RFC3339Nano) + `",`
		i := slices.IndexFunc(left, func(key string) bool {
			body, ok := expected[key]
			return ok && string(line) == prefix+body
		})
		if i < 0 {
			return false
		}
		left = slices.Delete(left, i, i+1)
	}
	return len(left) == 0
}

func TestO09CaptureControls(t *testing.T) {
	const start = `{"time":"2026-01-01T00:00:00Z","stage":"shutdown","code":"draining"`
	good := start + "}\n"
	if !o09EventsMatch([]byte(good), "shutdown/draining") {
		t.Fatal("missing capture control")
	}
	// A valid extra event only on one outcome must fail even with fixed text.
	extra := `{"time":"2026-01-01T00:00:00Z","stage":"transport","code":"server_error"}` + "\n"
	if !o09EventsMatch([]byte(extra), "transport/server_error") {
		t.Fatal("invalid extra-event fixture")
	}
	for name, raw := range map[string]string{
		"missing":          "",
		"duplicate-event":  good + good,
		"duplicate-field":  start + `,"code":"draining"}` + "\n",
		"unknown-field":    start + `,"extra":"private"}` + "\n",
		"correlator":       start + `,"correlation":"opaque"}` + "\n",
		"invalid-time":     `{"time":"invalid","stage":"shutdown","code":"draining"}` + "\n",
		"extra-on-refusal": good + extra,
	} {
		t.Run(name, func(t *testing.T) {
			if o09EventsMatch([]byte(raw), "shutdown/draining") {
				t.Fatal("invalid capture passed")
			}
		})
	}
}
