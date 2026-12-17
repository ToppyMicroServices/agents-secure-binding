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
	"fmt"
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
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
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
	if err := os.Chmod(h.config.AWSCLI, 0700); err != nil {
		t.Fatal(err)
	}
	h.config.WebIdentityTokenFile = h.write(t, "token", []byte("header.payload.signature"))
	for _, state := range []lp.ExecutionState{lp.ExecutionSucceeded, lp.ExecutionFailed} {
		t.Run(string(state), func(t *testing.T) {
			dir := t.TempDir()
			if err := os.Chmod(dir, 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "journal.sqlite"), initial, 0600); err != nil {
				t.Fatal(err)
			}
			h.config.StoreDirectory = dir
			loaded, err := loadConfig(h.write(t, "config", liveJSON(t, h.config)))
			if err != nil {
				t.Fatal(err)
			}
			sink, err := os.CreateTemp(dir, "stderr")
			if err != nil {
				t.Fatal(err)
			}
			defer sink.Close()
			prev := os.Stderr
			os.Stderr = sink
			defer func() { os.Stderr = prev }()
			run, stop := context.WithCancel(ctx)
			done := make(chan struct{})
			var serverErr error
			type entry struct {
				id     string
				result lp.EffectResult
			}
			ledger := make(chan entry, 2)
			go func() {
				defer close(done)
				serverErr = serveConfigured(run, loaded, func(_ context.Context, id string, _ lp.Request, _ lp.Solution) (lp.EffectResult, error) {
					result := lp.EffectResult{State: state, EvidenceDigest: fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(state)))}
					ledger <- entry{id, result}
					return result, nil
				})
			}()
			defer func() { stop(); <-done }()
			for {
				conn, err := tls.Dial("tcp", h.config.Listen, h.clientTLS)
				if err == nil {
					conn.Close()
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
			h.client = &http.Client{Transport: transport, Timeout: 2 * time.Second}
			cap := h.authorize(t, solution)
			c := h.challenge(t, "execute", h.operation)
			status, raw, _ := h.post(t, "/execute", asbbinding.HTTPExecuteRequest{Operation: h.operation, ChallengeID: c.ChallengeID, Proof: h.proof(t, c, h.operation), Capability: cap})
			var response asbbinding.HTTPResponse
			if status != 200 || json.Unmarshal(raw, &response) != nil || response.Execution == nil {
				t.Fatalf("execute status %d: %s", status, raw)
			}
			stop()
			<-done
			if serverErr != nil {
				t.Fatal(serverErr)
			}
			if len(ledger) != 1 {
				t.Fatalf("effect count %d", len(ledger))
			}
			observed := <-ledger
			if observed.id != h.operation.ID || response.Execution.State != observed.result.State || response.Execution.EvidenceDigest != observed.result.EvidenceDigest {
				t.Fatal("effect and HTTP receipt differ")
			}
			var audit bytes.Buffer
			if err := Run(ctx, []string{"inspect", "--directory", dir, "--operation", observed.id, "--request-digest", response.Execution.RequestDigest}, &audit); err != nil {
				t.Fatal(err)
			}
			var receipt lp.ExecutionRecord
			if json.Unmarshal(audit.Bytes(), &receipt) != nil || receipt != *response.Execution {
				t.Fatal("audit and HTTP receipt differ")
			}
			raw, err = os.ReadFile(sink.Name())
			if err != nil {
				t.Fatal(err)
			}
			var event map[string]string
			if json.Unmarshal(raw, &event) != nil || len(event) != 3 || event["stage"] != "shutdown" || event["code"] != "draining" {
				t.Fatalf("unexpected stderr %s", raw)
			}
			if _, err := time.Parse(time.RFC3339Nano, event["time"]); err != nil {
				t.Fatal(err)
			}
		})
	}
}
