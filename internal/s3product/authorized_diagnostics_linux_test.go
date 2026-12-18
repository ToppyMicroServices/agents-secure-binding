//go:build linux && awsiam_live

// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0

package s3product

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	lp "github.com/ToppyMicroServices/agents-secure-binding/v2/pkg/leastprivilege"
	"github.com/ToppyMicroServices/agents-secure-binding/v2/pkg/leastprivilege/asbbinding"
	"github.com/ToppyMicroServices/agents-secure-binding/v2/pkg/leastprivilege/awsiam"
)

// The tag makes the existing ephemeral mTLS/proof client available.
// Only the downstream effect implementation is replaced.
func TestO09AuthorizedServeDiagnostics(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	h := newLiveProduct(t, ctx, "")
	profile, err := awsiam.Compile([]byte(loopbackProfile))
	if err != nil {
		t.Fatal(err)
	}
	solution, err := lp.Solve(ctx, profile.Problem(), 4)
	if err != nil {
		t.Fatal(err)
	}
	seed := filepath.Join(h.directory, "seed")
	store, err := lp.CreateSQLiteStore(ctx, seed)
	if err != nil {
		t.Fatal(err)
	}
	h.configure(t, store.Namespace(), lp.Action{Operation: awsiam.Operation, Resource: "arn:aws:s3:::asb-test-bucket/read.txt"}, solution.ProblemDigest)
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	initial, err := os.ReadFile(filepath.Join(seed, "journal.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	h.config.ProfileFile = h.write(t, "profile", []byte(loopbackProfile))
	h.config.AWSCLI = h.write(t, "unused-cli", []byte("#!/bin/sh\nexit 91\n"))
	if err := os.Chmod(h.config.AWSCLI, 0o700); err != nil {
		t.Fatal(err)
	}
	h.config.WebIdentityTokenFile = h.write(t, "token", []byte("header.payload.signature"))
	// Only the downstream adapter is synthetic. The packaged S3 application
	// registers no reconciler, so an uncertain operation stays unresolved.
	for _, state := range []lp.ExecutionState{lp.ExecutionSucceeded, lp.ExecutionFailed, lp.ExecutionUnknown} {
		t.Run(string(state), func(t *testing.T) {
			dir := t.TempDir()
			if err := os.Chmod(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "journal.sqlite"), initial, 0o600); err != nil {
				t.Fatal(err)
			}
			h.config.StoreDirectory = dir
			loaded, err := loadConfig(h.write(t, "config", liveJSON(t, h.config)))
			if err != nil {
				t.Fatal(err)
			}
			var sink bytes.Buffer
			run, stop := context.WithCancel(ctx)
			done := make(chan struct{})
			var serverErr error
			type entry struct {
				id     string
				result lp.EffectResult
			}
			var ledger []entry
			mock := func(_ context.Context, id string, _ lp.Request, _ lp.Solution) (lp.EffectResult, error) {
				result := lp.EffectResult{State: state, EvidenceDigest: fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(state)))}
				if state == lp.ExecutionUnknown {
					result.State = lp.ExecutionSucceeded
				}
				ledger = append(ledger, entry{id, result})
				if state == lp.ExecutionUnknown {
					return lp.EffectResult{}, errors.New("synthetic lost reply " + result.EvidenceDigest)
				}
				return result, nil
			}
			go func() {
				defer close(done)
				serverErr = serveConfigured(run, loaded, mock, &sink)
			}()
			defer func() { stop(); <-done }()
			for {
				conn, err := tls.DialWithDialer(&net.Dialer{Timeout: time.Second}, "tcp", h.config.Listen, h.clientTLS)
				if err == nil {
					_ = conn.Close()
					break
				}
				select {
				case <-done:
					t.Fatal(serverErr)
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				case <-time.After(10 * time.Millisecond):
				}
			}
			transport := &http.Transport{TLSClientConfig: h.clientTLS, MaxConnsPerHost: 1}
			defer transport.CloseIdleConnections()
			h.client = &http.Client{Transport: transport, Timeout: 3 * time.Second}
			capability := h.authorize(t, solution)
			for _, mode := range []string{"execute", "execute", "reconcile"} {
				status, response := h.requestO09(t, mode, capability)
				if state == lp.ExecutionUnknown {
					if status != http.StatusConflict || response.Error != "outcome_unknown" || response.State != state || response.Execution != nil {
						t.Fatal("uncertain read was retried or resolved without trusted evidence")
					}
				} else if status != http.StatusOK || response.Execution == nil || response.Execution.State != state {
					t.Fatalf("%s returned HTTP %d with an unexpected result", mode, status)
				}
				if response.Execution != nil {
					audit := inspectOperation(ctx, t, h)
					if audit != *response.Execution {
						t.Fatal("audit and HTTP receipt differ")
					}
				}
			}
			// A collector normally uses GET. Check both that request and
			// POST, the only method routed by the application.
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+h.config.Listen+"/metrics", http.NoBody)
			if err != nil {
				t.Fatal(err)
			}
			res, err := h.client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			body, err := io.ReadAll(io.LimitReader(res.Body, 1024))
			_ = res.Body.Close()
			if err != nil || res.StatusCode != http.StatusMethodNotAllowed || string(body) != `{"error":"method_not_allowed"}`+"\n" {
				t.Fatal("unexpected GET metrics response")
			}
			if status, raw, _ := h.post(t, "/metrics", struct{}{}); status != http.StatusNotFound || string(raw) != `{"error":"not_found"}`+"\n" {
				t.Fatal("unexpected POST metrics response")
			}
			stop()
			<-done
			if serverErr != nil {
				t.Fatal(serverErr)
			}
			if len(ledger) != 1 || ledger[0].id != h.operation.ID {
				t.Fatal("expected exactly one independent ledger entry")
			}
			receipt := inspectOperation(ctx, t, h)
			if receipt.State != state {
				t.Fatal("wrong operator-visible status")
			}
			if state == lp.ExecutionUnknown {
				if receipt.EvidenceDigest != "" || ledger[0].result.State != lp.ExecutionSucceeded {
					t.Fatal("unknown must not carry an outcome")
				}
			} else if receipt.EvidenceDigest != ledger[0].result.EvidenceDigest {
				t.Fatal("executed result unavailable to the operator")
			}
			checkO09Events(t, sink.Bytes(), "shutdown/draining")
		})
	}
}

func (h *liveProduct) requestO09(t *testing.T, mode string, capability lp.Capability) (int, asbbinding.HTTPResponse) {
	t.Helper()
	c := h.challenge(t, mode, h.operation)
	proof := h.proof(t, c, h.operation)
	var input any
	if mode == "execute" {
		input = asbbinding.HTTPExecuteRequest{Operation: h.operation, ChallengeID: c.ChallengeID, Proof: proof, Capability: capability}
	} else {
		input = asbbinding.HTTPReconcileRequest{Operation: h.operation, ChallengeID: c.ChallengeID, Proof: proof}
	}
	status, raw, _ := h.post(t, "/"+mode, input)
	var response asbbinding.HTTPResponse
	if json.Unmarshal(raw, &response) != nil || response.Capability != nil {
		t.Fatal("invalid operation response")
	}
	return status, response
}

func inspectOperation(ctx context.Context, t *testing.T, h *liveProduct) lp.ExecutionRecord {
	t.Helper()
	digest, err := lp.DigestExecution(h.operation.ID, h.mandate, lp.Request{ActorID: h.mandate.ActorID, TaskID: h.mandate.TaskID, Action: h.operation.Action})
	if err != nil {
		t.Fatal(err)
	}
	var audit bytes.Buffer
	if err := Run(ctx, []string{"inspect", "--directory", h.config.StoreDirectory, "--operation", h.operation.ID, "--request-digest", digest}, &audit); err != nil {
		t.Fatal(err)
	}
	var receipt lp.ExecutionRecord
	if json.Unmarshal(audit.Bytes(), &receipt) != nil || receipt.OperationID != h.operation.ID || receipt.RequestDigest != digest {
		t.Fatal("protected operator readback mismatch")
	}
	return receipt
}
