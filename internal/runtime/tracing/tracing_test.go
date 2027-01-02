// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0

package tracing

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"sync/atomic"
	"testing"
	"time"
)

func TestNewProviderRejectsRemoteHTTPTraceURL(t *testing.T) {
	traceURL, err := url.Parse("http://collector.example.com:4318")
	if err != nil {
		t.Fatal(err)
	}

	provider, err := NewProvider(context.Background(), "manager", *traceURL, "instance-a", 1)

	if provider != nil {
		t.Fatal("expected nil provider")
	}
	if !errors.Is(err, ErrInsecureTraceURL) {
		t.Fatalf("NewProvider() error = %v, want %v", err, ErrInsecureTraceURL)
	}
}

func TestTraceExportRetryBudget(t *testing.T) {
	// Isolate the global provider and the exporter's environment, including headers.
	if os.Getenv("ASB_TRACE_BUDGET_CHILD") != "1" {
		self, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, self, "-test.run=^"+t.Name()+"$")
		cmd.Env = []string{
			"ASB_TRACE_BUDGET_CHILD=1",
			"OTEL_EXPORTER_OTLP_TIMEOUT=15000",
			"OTEL_EXPORTER_OTLP_TRACES_TIMEOUT=650",
		}
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("isolated exporter test failed (%v)\n%s", err, output)
		}
		return
	}

	var posts atomic.Int32
	sink := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/traces" || r.ContentLength <= 0 {
			t.Error("expected a nonempty trace POST")
		}
		if posts.Add(1) == 1 {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.Header().Set("Retry-After", "30")
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer func() {
		sink.Close()
		if n := posts.Load(); n != 2 {
			t.Errorf("got %d posts, want one success and one refusal", n)
		}
	}()
	endpoint, err := url.Parse(sink.URL + "/v1/traces")
	if err != nil {
		t.Fatal(err)
	}
	p, err := NewProvider(t.Context(), "manager", *endpoint, "local-test", 1)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := p.Shutdown(t.Context()); err != nil {
			t.Errorf("shutdown failed (%v)", err)
		}
	}()

	tracer := p.Tracer("test")
	_, span := tracer.Start(t.Context(), "accepted")
	span.End()
	if err := p.ForceFlush(t.Context()); err != nil || posts.Load() != 1 {
		t.Fatalf("positive control failed (%v), posts=%d", err, posts.Load())
	}

	// The trace timeout must interrupt the retry wait before the caller expires.
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	_, span = tracer.Start(ctx, "retryable")
	span.End()
	started := time.Now()
	err = p.ForceFlush(ctx)
	elapsed := time.Since(started)
	if err == nil || ctx.Err() != nil || elapsed < 500*time.Millisecond || elapsed >= 4*time.Second {
		t.Fatalf("expected a bounded retry failure, got %v after %s, caller=%v", err, elapsed, ctx.Err())
	}
}
