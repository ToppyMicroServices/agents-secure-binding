//go:build linux && awsiam_live

// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0

package s3product

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	lp "github.com/ToppyMicroServices/agents-secure-binding/v2/pkg/leastprivilege"
	"github.com/ToppyMicroServices/agents-secure-binding/v2/pkg/leastprivilege/asbbinding"
)

// Only the initial delivery uses the test adapter. Both exact retries go to
// fresh product binaries with the same SQLite file and a denying local CLI.
func TestOfflineProductPolicyReload(t *testing.T) {
	h, solution := offlineProduct(t)
	config := liveJSON(t, h.config)
	path := h.write(t, "config.json", config)
	loaded, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	binary, err := os.Stat(h.binary)
	if err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(h.config.StoreDirectory, "journal.sqlite")
	original, err := os.Stat(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	authority := &readAuthority{dir: t.TempDir(), mandate: h.mandate}
	if err := os.WriteFile(filepath.Join(authority.dir, "policy"), []byte("allow\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Construct the complete expected receipt independently of HTTP and SQLite.
	op, m := h.operation, h.mandate
	req := lp.Request{ActorID: m.ActorID, TaskID: m.TaskID, Action: op.Action}
	md, err := lp.DigestMandate(m)
	if err != nil {
		t.Fatal(err)
	}
	rd, err := lp.DigestExecution(op.ID, m, req)
	if err != nil {
		t.Fatal(err)
	}
	decision := op.ID + " " + rd + " served data\n"
	want := lp.ExecutionRecord{
		OperationID: op.ID, RequestDigest: rd, MandateID: m.ID, MandateDigest: md,
		ExpiresAt: m.ExpiresAt.UTC(), State: lp.ExecutionSucceeded,
		EvidenceDigest: fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(decision))),
	}
	success := append(liveJSON(t, asbbinding.HTTPResponse{Execution: &want}), '\n')
	var capability lp.Capability
	challenges, channels := map[string]bool{}, map[string]bool{}
	execute := func(status int, body []byte) {
		t.Helper()
		// Check against the original issuance independently of the server's current policy.
		if err := lp.CheckCapability(capability, loaded.signer.Public().(ed25519.PublicKey), m, req, time.Now()); err != nil {
			t.Fatal("original capability no longer valid", err)
		}
		c := h.challenge(t, "execute", op)
		if c.ChallengeID == "" || challenges[c.ChallengeID] || channels[c.Binding.TLSExporterSHA256] {
			t.Fatal("expected fresh challenge and channel")
		}
		challenges[c.ChallengeID], channels[c.Binding.TLSExporterSHA256] = true, true
		got, raw, channel := h.post(t, "/execute", asbbinding.HTTPExecuteRequest{
			Operation: op, ChallengeID: c.ChallengeID, Proof: h.proof(t, c, op), Capability: capability,
		})
		// A channel mismatch could otherwise produce the same 403 as withdrawal.
		if channel == nil || channel.Version != tls.VersionTLS13 || len(channel.VerifiedChains) == 0 {
			t.Fatal("missing verified execution channel")
		}
		exporter, err := channel.ExportKeyingMaterial(asbbinding.HTTPExporterLabel, []byte(c.Binding.BindingContextSHA256), 32)
		if err != nil || fmt.Sprintf("sha256:%x", sha256.Sum256(exporter)) != c.Binding.TLSExporterSHA256 {
			t.Fatal("execution channel differs from challenge")
		}
		if got != status || !bytes.Equal(raw, body) {
			t.Fatalf("unexpected execution response (HTTP %d)", got)
		}
		t.Logf("execute=%d status=%d", len(challenges), got)
	}
	check := func(revoked int) {
		t.Helper()
		if info, err := os.Stat(dbPath); err != nil || !os.SameFile(original, info) {
			t.Fatal("journal replaced")
		}
		checkReloadJournal(t, dbPath, h.config.Namespace, want, revoked)
		authority.check(t, want, lp.ExecutionSucceeded)
		if _, err := os.Lstat(h.config.AWSCLI + ".calls"); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("unexpected CLI marker or inaccessible observation")
		}
	}
	inspect := func() {
		t.Helper()
		var stored lp.ExecutionRecord
		h.admin(t, &stored, "inspect", "--directory", h.config.StoreDirectory, "--operation", op.ID, "--request-digest", rd)
		if stored != want {
			t.Fatal("protected receipt changed")
		}
	}
	withInitialRead(t, h, loaded, authority, func() {
		capability = h.authorize(t, solution)
		execute(http.StatusOK, success)
	})
	check(0)
	inspect()

	seen := map[int]bool{os.Getpid(): true}
	// The fixture's trust material and adapter must stay fixed across both starts.
	inputs := map[string][]byte{path: config}
	for _, name := range []string{
		h.config.ProfileFile, h.config.SigningKeyFile, h.config.CertificateFile,
		h.config.TLSKeyFile, h.config.ClientCAFile, h.config.WebIdentityTokenFile, h.config.AWSCLI,
	} {
		raw, err := privateFile(name, 4<<20)
		if err != nil {
			t.Fatal(err)
		}
		inputs[name] = raw
	}
	for _, revoked := range []int{0, 1} {
		bundle := liveJSON(t, []lp.Mandate{m})
		if revoked == 1 {
			bundle = []byte("[]")
			if err := os.Rename(h.write(t, "next.json", bundle), h.config.MandatesFile); err != nil {
				t.Fatal(err)
			}
		}
		// Installing a file while stopped cannot by itself update SQLite.
		check(0)
		stop := h.start(t)
		exe, err := os.Stat(fmt.Sprintf("/proc/%d/exe", h.pid))
		if err != nil || !os.SameFile(binary, exe) || seen[h.pid] {
			t.Fatal("expected a fresh process of the selected product binary")
		}
		seen[h.pid] = true
		inputs[h.config.MandatesFile] = bundle
		for name, expected := range inputs {
			got, err := privateFile(name, 4<<20)
			if err != nil || !bytes.Equal(got, expected) {
				t.Fatal("unexpected operator input")
			}
		}
		check(revoked)
		if revoked == 0 {
			execute(http.StatusOK, success)
		} else {
			execute(http.StatusForbidden, []byte("{\"error\":\"authorization_denied\"}\n"))
		}
		check(revoked)
		stop()
		inspect()
		check(revoked)
		t.Logf("fresh_process=true revoked=%d retained=true dispatches=%d", revoked, authority.calls.Load())
	}
	if len(seen) != 3 || len(challenges) != 3 || h.nonce != 4 {
		t.Fatal("incomplete process, execute or proof observations")
	}

	// Probe the exact offline marker after both measurements. Never return
	// credentials and never perform a provider request.
	probe := exec.CommandContext(t.Context(), h.config.AWSCLI)
	probe.Dir, probe.Env = h.directory, []string{"PATH=/usr/bin:/bin", "LANG=C"}
	var exit *exec.ExitError
	if err := probe.Run(); !errors.As(err, &exit) || exit.ExitCode() != 1 {
		t.Fatal("local denial probe failed")
	}
	if raw, err := os.ReadFile(h.config.AWSCLI + ".calls"); err != nil || string(raw) != "call\n" {
		t.Fatal("local CLI observation unavailable")
	}
	t.Logf("fresh_processes=%d executions=%d proofs=%d retry_cli_calls=0 probe_calls=1", len(seen)-1, len(challenges), h.nonce)
}

func withInitialRead(t *testing.T, h *liveProduct, loaded loadedConfig, a *readAuthority, read func()) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	done := make(chan error, 1)
	go func() { done <- serveConfigured(ctx, loaded, a.execute, io.Discard) }()
	transport := &http.Transport{TLSClientConfig: h.clientTLS.Clone(), MaxConnsPerHost: 1}
	h.client = &http.Client{Transport: transport, Timeout: 5 * time.Second}
	defer func() {
		transport.CloseIdleConnections()
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	dialer := tls.Dialer{Config: h.clientTLS}
	for {
		conn, err := dialer.DialContext(ctx, "tcp", h.config.Listen)
		if err == nil {
			_ = conn.Close()
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("initial fixture did not start")
		case <-time.After(20 * time.Millisecond):
		}
	}
	read()
}

// Inspect persisted policy independently of the HTTP decision and the CLI.
// Only application uses are fixed. New identity proofs have separate entries.
func checkReloadJournal(t *testing.T, path, namespace string, want lp.ExecutionRecord, revoked int) {
	t.Helper()
	u := url.URL{Scheme: "file", Path: path, RawQuery: "mode=ro"}
	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	const query = `SELECT count(*) FROM operations o
		JOIN uses u ON u.operation=o.id AND u.expiry=o.expiry
		JOIN mandates m ON m.id=o.mandate AND m.digest=o.mandate_digest
		WHERE (SELECT namespace FROM metadata)=? AND o.id=? AND o.digest=?
		AND o.mandate=? AND o.mandate_digest=? AND o.expiry=? AND o.state=? AND o.evidence=?
		AND u.id=? AND m.revoked=? AND (SELECT count(*) FROM mandates)=1
		AND (SELECT count(*) FROM operations)=1
		AND (SELECT count(*) FROM uses WHERE operation IS NOT NULL OR id LIKE 'asb.least-privilege/%')=1`
	var n int
	err = db.QueryRowContext(t.Context(), query, namespace, want.OperationID, want.RequestDigest,
		want.MandateID, want.MandateDigest, want.ExpiresAt.UnixNano(), want.State, want.EvidenceDigest,
		"asb.least-privilege/"+want.MandateID, revoked).Scan(&n)
	if err != nil || n != 1 {
		t.Fatal("unexpected policy, receipt or application use", err)
	}
}
