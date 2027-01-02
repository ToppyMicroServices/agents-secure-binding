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
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"sync/atomic"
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
	action := lp.Action{
		Operation: awsiam.Operation,
		Resource:  "arn:aws:s3:::asb-test-bucket/read.txt",
		Arguments: liveJSON(t, awsiam.Arguments{
			ProfileDigest: profile.Digest(), ExpectedBucketOwner: "111122223333",
			IfMatch: `"0123456789abcdef0123456789abcdef"`, RangeStart: 0, RangeEnd: 3,
		}),
	}
	h.configure(t, store.Namespace(), action, solution.ProblemDigest)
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
	type observation struct{ request, decision, diagnostic string }
	observed := make(map[lp.ExecutionState]observation)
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
			authority := &readAuthority{dir: t.TempDir(), mandate: h.mandate, loseReply: state == lp.ExecutionUnknown}
			policy := "allow"
			if state == lp.ExecutionFailed {
				policy = "refuse"
			}
			if err := os.WriteFile(filepath.Join(authority.dir, "policy"), []byte(policy+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			start := time.Now()
			go func() {
				defer close(done)
				serverErr = serveConfigured(run, loaded, authority.execute, &sink)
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
			var first lp.ExecutionRecord
			for i, mode := range []string{"execute", "execute", "reconcile"} {
				status, response := h.requestO09(t, mode, capability)
				if state == lp.ExecutionUnknown {
					if status != http.StatusConflict || response.Error != "outcome_unknown" || response.State != state || response.Execution != nil {
						t.Fatal("uncertain read was retried or resolved without trusted evidence")
					}
				} else if status != http.StatusOK || response.Error != "" || response.Execution == nil || response.Execution.State != state {
					t.Fatalf("%s returned HTTP %d with an unexpected result", mode, status)
				}
				audit := inspectOperation(ctx, t, h)
				if i == 0 {
					first = audit
					authority.check(t, first, state)
					h.checkCollectorDenied(t)
				}
				if audit != first || (response.Execution != nil && audit != *response.Execution) {
					t.Fatal("protected record changed or disagreed with the HTTP receipt")
				}
			}
			stop()
			<-done
			end := time.Now()
			if serverErr != nil {
				t.Fatal(serverErr)
			}
			receipt := inspectOperation(ctx, t, h)
			if receipt != first {
				t.Fatal("protected record changed at shutdown")
			}
			decision := authority.check(t, receipt, state)
			checkO09Events(t, sink.Bytes(), "shutdown/draining")
			var event diagnosticEvent
			if json.Unmarshal(sink.Bytes(), &event) != nil || event.Time.Before(start) || event.Time.After(end) {
				t.Fatal("shutdown outside capture window")
			}
			normalized := bytes.Replace(sink.Bytes(), []byte(event.Time.Format(time.RFC3339Nano)), []byte("<time>"), 1)
			observed[state] = observation{receipt.RequestDigest, decision, string(normalized)}
		})
	}
	success, refused, lost := observed[lp.ExecutionSucceeded], observed[lp.ExecutionFailed], observed[lp.ExecutionUnknown]
	if len(observed) != 3 || success != lost || success.request != refused.request ||
		success.decision == refused.decision || success.diagnostic != refused.diagnostic {
		t.Fatal("incomplete pair, inconsistent effect controls or different ordinary diagnostics")
	}
}

// Transport trust and knowledge of the operation are insufficient to
// collect a receipt. No ASB proof is supplied. An authorized query follows
// on the same fixture, and the dispatch and protected record are rechecked.
func (h *liveProduct) checkCollectorDenied(t *testing.T) {
	t.Helper()
	c := h.challenge(t, "reconcile", h.operation)
	query := asbbinding.HTTPReconcileRequest{ChallengeID: c.ChallengeID, Operation: h.operation}
	for _, tc := range []struct {
		method, path string
		body         io.Reader
		status       int
		code         string
	}{
		{http.MethodPost, "/reconcile", bytes.NewReader(liveJSON(t, query)), http.StatusForbidden, "authorization_denied"},
		{http.MethodGet, "/metrics", http.NoBody, http.StatusMethodNotAllowed, "method_not_allowed"},
		{http.MethodPost, "/metrics", bytes.NewReader([]byte("{}")), http.StatusNotFound, "not_found"},
		{http.MethodPost, "/v1/traces", bytes.NewReader([]byte("{}")), http.StatusNotFound, "not_found"},
	} {
		req, err := http.NewRequestWithContext(h.ctx, tc.method, "https://"+h.config.Listen+tc.path, tc.body)
		if err != nil {
			t.Fatal("cannot prepare local collector request")
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept-Encoding", "identity")
		start := time.Now().Truncate(time.Second)
		res, err := h.client.Do(req)
		if err != nil {
			t.Fatal("collector request did not reach the service")
		}
		body, err := io.ReadAll(io.LimitReader(res.Body, 1024))
		closeErr := res.Body.Close()
		want := `{"error":"` + tc.code + `"}` + "\n"
		date := res.Header.Get("Date")
		when, dateErr := http.ParseTime(date)
		headers := http.Header{
			"Date": {date}, "Cache-Control": {"no-store"}, "Content-Type": {"application/json"},
			"Content-Length": {strconv.Itoa(len(want))}, "X-Content-Type-Options": {"nosniff"},
		}
		if tc.method == http.MethodGet {
			headers.Set("Allow", http.MethodPost)
		}
		if err != nil || closeErr != nil || res.StatusCode != tc.status || string(body) != want ||
			dateErr != nil || date != when.UTC().Format(http.TimeFormat) || when.Before(start) || when.After(time.Now()) ||
			!reflect.DeepEqual(res.Header, headers) || len(res.Trailer) != 0 || len(res.TransferEncoding) != 0 {
			t.Fatalf("unexpected collector response on %s %s (HTTP %d)", tc.method, tc.path, res.StatusCode)
		}
	}
}

// The local read authority counts every dispatch, even duplicates. It records
// the delivery separately from the decision and syncs both before replying.
// Only the private policy file changes between success and explicit refusal.
type readAuthority struct {
	dir       string
	mandate   lp.Mandate
	loseReply bool
	calls     atomic.Int32
	cleanExit atomic.Int32
}

func (a *readAuthority) execute(ctx context.Context, id string, request lp.Request, _ lp.Solution) (lp.EffectResult, error) {
	a.calls.Add(1)
	digest, err := lp.DigestExecution(id, a.mandate, request)
	if err != nil {
		return lp.EffectResult{}, err
	}
	raw, err := a.read(ctx, id, digest)
	if err != nil {
		return lp.EffectResult{}, err
	}
	evidence := fmt.Sprintf("sha256:%x", sha256.Sum256(raw))
	switch string(raw) {
	case id + " " + digest + " served data\n":
		return lp.EffectResult{State: lp.ExecutionSucceeded, EvidenceDigest: evidence}, nil
	case id + " " + digest + " refused\n":
		return lp.EffectResult{State: lp.ExecutionFailed, EvidenceDigest: evidence}, nil
	default:
		return lp.EffectResult{}, errors.New("invalid synthetic read response")
	}
}

func (a *readAuthority) read(ctx context.Context, id, digest string) ([]byte, error) {
	const worker = `
umask 077
printf '%s %s\n' "$1" "$2" >> dispatch
: >> delivery
read -r policy < policy
case "$policy" in
  allow)  printf 'data' >> delivery; reply='served data' ;;
  refuse) reply='refused' ;;
  *) exit 2 ;;
esac
printf '%s %s %s\n' "$1" "$2" "$reply" >> decision
sync dispatch delivery decision
printf '%s %s %s\n' "$1" "$2" "$reply"
`
	cmd := exec.CommandContext(ctx, "/bin/sh", "-eu", "-c", worker, "read", id, digest)
	cmd.Dir, cmd.Env = a.dir, []string{"PATH=/usr/bin:/bin", "LANG=C"}
	var reply, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &reply, &stderr
	if a.loseReply {
		// Lose confirmation at the effect boundary, before the executor
		// receives any receipt. The independent files are still observable.
		cmd.Stdout = io.Discard
	}
	if err := cmd.Run(); err != nil || stderr.Len() != 0 {
		return nil, errors.New("synthetic read worker failed")
	}
	a.cleanExit.Add(1)
	if a.loseReply {
		// Keep the earlier synthetic UNKNOWN marker on the opaque error.
		// Neither this nor the request digest confirms the worker's decision.
		return nil, fmt.Errorf("synthetic lost reply sha256:%x %s", sha256.Sum256([]byte(lp.ExecutionUnknown)), digest)
	}
	return reply.Bytes(), nil
}

func (a *readAuthority) check(t *testing.T, record lp.ExecutionRecord, state lp.ExecutionState) string {
	t.Helper()
	if a.calls.Load() != 1 || a.cleanExit.Load() != 1 || record.State != state {
		t.Fatal("expected one clean dispatch and the specified protected state")
	}
	binding := record.OperationID + " " + record.RequestDigest
	response, delivery := "served data", "data"
	if state == lp.ExecutionFailed {
		response, delivery = "refused", ""
	}
	decision := binding + " " + response + "\n"
	for name, want := range map[string]string{"dispatch": binding + "\n", "decision": decision, "delivery": delivery} {
		raw, err := os.ReadFile(filepath.Join(a.dir, name))
		if err != nil || string(raw) != want {
			t.Fatalf("wrong synthetic %s ledger", name)
		}
	}
	evidence := fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(decision)))
	if (state == lp.ExecutionUnknown && record.EvidenceDigest != "") ||
		(state != lp.ExecutionUnknown && record.EvidenceDigest != evidence) {
		t.Fatal("protected evidence inconsistent with delivery or acknowledgement")
	}
	return evidence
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
