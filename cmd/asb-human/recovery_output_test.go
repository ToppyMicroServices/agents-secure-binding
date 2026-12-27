// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ToppyMicroServices/agents-secure-binding/v2/internal/humanapp"
)

func previewCheck(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func previewJSON(t *testing.T, v any) string {
	t.Helper()
	raw, err := json.Marshal(v)
	previewCheck(t, err)
	return string(raw) + "\n"
}

// Observe committed writes independently of the wire response. This shares
// SQLite's failure domain and cannot witness a rolled-back or external effect.
func observePreview(t *testing.T, path string) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	previewCheck(t, err)
	t.Cleanup(func() { previewCheck(t, db.Close()) })
	_, err = db.Exec(`
		CREATE TABLE effects(old_value, old_revision, new_value, new_revision);
		CREATE TRIGGER setting_write AFTER UPDATE ON setting BEGIN
			INSERT INTO effects VALUES (OLD.enabled, OLD.revision, NEW.enabled, NEW.revision);
		END;
		CREATE TABLE decisions(id, prior, result);
		CREATE TRIGGER decision_write AFTER UPDATE OF document ON operations BEGIN
			INSERT INTO decisions VALUES (NEW.operation_id, OLD.document, NEW.document);
		END;`)
	previewCheck(t, err)
	return db
}

func savedResponse(t *testing.T, db *sql.DB, actor, id string) string {
	t.Helper()
	var raw string
	previewCheck(t, db.QueryRow("SELECT response FROM commands WHERE actor=? AND command_id=?", actor, id).Scan(&raw))
	return raw
}

func previewLedger(t *testing.T, db *sql.DB, decision humanapp.Command, pending string) humanapp.Response {
	t.Helper()
	var effects, transitions, commands, valid, enabled, revision int
	previewCheck(t, db.QueryRow(`SELECT
		(SELECT count(*) FROM effects), (SELECT count(*) FROM decisions),
		(SELECT count(*) FROM commands),
		(SELECT count(*) FROM effects WHERE old_value=0 AND old_revision=0 AND new_value=1 AND new_revision=1),
		enabled, revision FROM setting WHERE id=1`).
		Scan(&effects, &transitions, &commands, &valid, &enabled, &revision))
	want, state := 0, humanapp.StateDenied
	if decision.Kind == humanapp.KindApprove {
		want, state = 1, humanapp.StateApplied
	}
	if effects != want || valid != want || revision != want || enabled != want || transitions != 1 || commands != 2 {
		t.Fatal("unexpected setting, decision or command writes")
	}
	var before, after string
	previewCheck(t, db.QueryRow(`SELECT prior, result FROM decisions JOIN operations
		ON operation_id=id AND document=result WHERE id=? AND proposal_digest=?`,
		decision.OperationID, decision.ProposalDigest).Scan(&before, &after))
	var original, op humanapp.Operation
	previewCheck(t, json.Unmarshal([]byte(before), &original))
	previewCheck(t, json.Unmarshal([]byte(after), &op))
	initial := humanapp.Setting{Tenant: humanapp.Tenant, Name: humanapp.SettingName}
	proposal := proposalForTest(decision.OperationID, 0)
	if original.OperationID != proposal.OperationID || original.ProposalDigest != decision.ProposalDigest ||
		original.State != humanapp.StatePending || original.Proposer != humanapp.ActorAgent ||
		original.Change != *proposal.Change || original.Before != initial || original.After != nil ||
		original.Reviewer != "" || original.HumanParticipant != "" || original.Assurance != "" ||
		original.DecidedAt != nil || original.CreatedAt.IsZero() || before+"\n" != previewJSON(t, original) ||
		pending != previewJSON(t, humanapp.Response{CommandID: proposal.CommandID, Operation: &original, Setting: &initial}) {
		t.Fatal("proposal or original pending response changed")
	}
	expected := original
	expected.State, expected.DecidedAt = state, op.DecidedAt
	expected.Reviewer, expected.HumanParticipant, expected.Assurance = humanapp.ActorGateway, humanapp.HumanParticipant, humanapp.Assurance
	current := initial
	if want == 1 {
		current.Enabled, current.Revision = true, 1
		expected.After = &current
	}
	result := humanapp.Response{CommandID: decision.CommandID, Operation: &expected, Setting: &current}
	if op.DecidedAt == nil || after+"\n" != previewJSON(t, expected) ||
		savedResponse(t, db, humanapp.ActorGateway, decision.CommandID) != previewJSON(t, result) {
		t.Fatal("decision record and immutable response disagree")
	}
	return result
}

// Exercise the real HTTP server logger with an ordinary client-certificate
// refusal. The client independently supplies the exact peer for comparison.
func previewPeer(t *testing.T, s *httptest.Server) string {
	t.Helper()
	return previewPeerAt(t, s.Listener.Addr().(*net.TCPAddr), s.TLS.ClientCAs)
}

func previewPeerAt(t *testing.T, addr *net.TCPAddr, roots *x509.CertPool) string {
	t.Helper()
	if !addr.IP.IsLoopback() {
		t.Fatal("expected loopback")
	}
	conn, err := net.DialTimeout("tcp", addr.String(), 5*time.Second)
	previewCheck(t, err)
	defer conn.Close()
	previewCheck(t, conn.SetDeadline(time.Now().Add(5*time.Second)))
	client := tls.Client(conn, &tls.Config{RootCAs: roots, ServerName: "localhost", MinVersion: tls.VersionTLS13})
	var b [1]byte
	if n, err := client.Read(b[:]); n != 0 || err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal("missing certificate was not promptly refused")
	}
	return conn.LocalAddr().String()
}

func previewLogMatches(raw, first, last string) bool {
	line := func(peer string) string {
		return "http: TLS handshake error from " + peer + ": tls: client didn't provide a certificate\n"
	}
	return raw == line(first)+line(last)
}

func TestPreviewOutputControls(t *testing.T) {
	const (
		first = "127.0.0.1:41001"
		last  = "127.0.0.1:41002"
		a     = "http: TLS handshake error from 127.0.0.1:41001: tls: client didn't provide a certificate\n"
		b     = "http: TLS handshake error from 127.0.0.1:41002: tls: client didn't provide a certificate\n"
	)
	if !previewLogMatches(a+b, first, last) {
		t.Fatal("valid pair rejected")
	}
	for name, raw := range map[string]string{
		"missing": a, "duplicate": a + b + b, "wrong_peer": a + a, "truncated": a + b[:len(b)-1],
		"extra": a + "synthetic outcome\n" + b, "field": strings.Replace(a+b, "TLS", "TLS id=test", 1),
	} {
		t.Run(name, func(t *testing.T) {
			if previewLogMatches(raw, first, last) {
				t.Fatal("unexpected diagnostic accepted")
			}
		})
	}
}

func TestPreviewRecoveryOutput(t *testing.T) {
	bin := buildCommand(t)
	dir := filepath.Join(t.TempDir(), "private")
	previewCheck(t, humanapp.Initialize(dir))
	proposal := proposalForTest("o09-local", 0)
	path := filepath.Join(dir, "receipts", "proposal-"+proposal.OperationID+".json")
	previewCheck(t, saveReceipt(path, proposal))
	receipt, err := os.ReadFile(path)
	previewCheck(t, err)
	digest, err := humanapp.CommandDigest(proposal)
	previewCheck(t, err)
	for _, kind := range []string{humanapp.KindApprove, humanapp.KindDecline} {
		for _, lose := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/lost=%t", kind, lose), func(t *testing.T) {
				decision := humanapp.Command{CommandID: "decision-o09", Kind: kind, OperationID: proposal.OperationID, ProposalDigest: digest}
				checkPreviewRecovery(t, bin, dir, path, decision, lose)
				after, err := os.ReadFile(path)
				previewCheck(t, err)
				if !bytes.Equal(receipt, after) {
					t.Fatal("recovery rewrote the receipt")
				}
			})
		}
	}
}

func checkPreviewRecovery(t *testing.T, bin, dir, path string, decision humanapp.Command, lose bool) {
	t.Helper()
	file := filepath.Join(t.TempDir(), "state.sqlite")
	store, err := humanapp.OpenStore(file)
	previewCheck(t, err)
	t.Cleanup(func() { previewCheck(t, store.Close()) })
	db := observePreview(t, file)
	core, err := humanapp.NewCoreServer(dir, store)
	previewCheck(t, err)
	handler := core.Handler()
	var calls atomic.Int32
	var logs lockedBuffer
	lost := make(chan string, 2)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == humanapp.CommandPath {
			// PROPOSE, decision, retry, PROPOSE, STATUS, inspect,
			// PROPOSE, STATUS, mismatched inspect. Challenges are separate.
			if n := calls.Add(1); (n == 2 && lose) || n == 5 {
				rec := httptest.NewRecorder()
				handler.ServeHTTP(rec, r)
				if rec.Code != http.StatusOK {
					t.Error("withheld response was not successful")
				}
				lost <- rec.Body.String()
				panic(http.ErrAbortHandler) // Close only after the core has returned.
			}
		}
		handler.ServeHTTP(w, r)
	}))
	server.TLS = core.TLSConfig()
	server.Config.ErrorLog = log.New(&logs, "", 0)
	server.StartTLS()
	defer server.Close()
	addr := server.Listener.Addr().String()
	gateway, err := humanapp.NewClient(dir, humanapp.ActorGateway, addr)
	previewCheck(t, err)
	first := previewPeer(t, server)
	run := func(code int, stderr string, args ...string) string {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, bin, append(args, "--data-dir", dir, "--core-address", addr)...)
		var out, diag bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &diag
		err := cmd.Run()
		if (err != nil) != (code != 0) || cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != code || diag.String() != stderr {
			t.Fatalf("%s: unexpected exit or stderr (got %d bytes, want %d)", args[0], diag.Len(), len(stderr))
		}
		return out.String()
	}
	proposal := proposalForTest(decision.OperationID, 0)
	stdout := run(0, "", commandAgent, "--operation-id", proposal.OperationID)
	pending := savedResponse(t, db, humanapp.ActorAgent, proposal.CommandID)
	saved := fmt.Sprintf(`{"event":"proposal_saved","receipt":%s,"operation_id":"%s","proposal_digest":"%s"}`,
		strings.TrimSuffix(previewJSON(t, path), "\n"), proposal.OperationID, decision.ProposalDigest) + "\n"
	if stdout != saved+pending {
		t.Fatal("unexpected initial proposal output")
	}
	original, err := gateway.Execute(t.Context(), decision)
	if lose {
		if !errors.Is(err, humanapp.ErrUnavailable) || len(original) != 0 || len(lost) != 1 {
			t.Fatal("expected only a lost decision response")
		}
		original = []byte(<-lost)
	} else {
		previewCheck(t, err)
	}
	result := previewLedger(t, db, decision, pending)
	retry, err := gateway.Execute(t.Context(), decision)
	previewCheck(t, err)
	if string(original) != previewJSON(t, result) || !bytes.Equal(original, retry) {
		t.Fatal("decision, retry and stored response differ")
	}

	seen := map[string]bool{proposal.CommandID: true, decision.CommandID: true}
	checkStatus := func(raw string) {
		t.Helper()
		var response humanapp.Response
		previewCheck(t, json.Unmarshal([]byte(raw), &response))
		want := result
		want.CommandID = response.CommandID
		id, ok := strings.CutPrefix(want.CommandID, "cmd-")
		nonce, err := hex.DecodeString(id)
		if !ok || err != nil || len(nonce) != 16 || seen[want.CommandID] || raw != previewJSON(t, want) {
			t.Fatal("live status was not fresh or differed from the committed decision")
		}
		seen[want.CommandID] = true
	}
	// Independently lose a terminal STATUS reply on the agent's first wait.
	resume := []string{commandResume, "--receipt", path, "--wait", "--poll-interval", "50ms"}
	arg := quoteReceiptPath(path, runtime.GOOS)
	guidance := fmt.Sprintf("outcome unknown; run inspect --receipt %s, or resume --receipt %s --wait with the same --data-dir and --core-address: %s: response connection closed", arg, arg, humanapp.ErrUnavailable)
	if run(1, previewJSON(t, map[string]string{"error": guidance}), resume...) != stdout || len(lost) != 1 {
		t.Fatal("unexpected caller output after losing STATUS")
	}
	checkStatus(<-lost)
	checkStatus(run(0, "", commandInspect, "--receipt", path))
	status, ok := strings.CutPrefix(run(0, "", resume...), stdout)
	if !ok {
		t.Fatal("resume changed the original proposal")
	}
	checkStatus(status)
	badDigest := "sha256:" + strings.Repeat("0", 64)
	conflict := "the operation ID belongs to a different proposal. Keep any saved receipt. Review the existing operation and current setting in the browser before intentionally creating a new proposal with a new --operation-id and a new receipt; repeating inspect with the same ID and digest will not resolve this conflict: " + humanapp.ErrConflict.Error()
	if run(1, previewJSON(t, map[string]string{"error": conflict}), commandInspect, "--operation-id", proposal.OperationID, "--digest", badDigest) != "" {
		t.Fatal("mismatched digest returned a result")
	}
	last := previewPeer(t, server)
	server.Close()
	if calls.Load() != 9 || !previewLogMatches(logs.String(), first, last) {
		t.Fatal("command count or complete HTTP diagnostic capture differed")
	}
	if previewJSON(t, previewLedger(t, db, decision, pending)) != string(original) {
		t.Fatal("recovery changed the committed decision")
	}
	t.Logf("commands=9 decisions=1 setting_writes=%d repeated_writes=0 diagnostics=2 status_loss=1 readbacks=2 conflict=1", result.Setting.Revision)
}
