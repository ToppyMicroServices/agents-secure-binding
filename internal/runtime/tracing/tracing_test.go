// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0

package tracing

import (
	"bytes"
	"context"
	"errors"
	"io"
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

// Isolate the global provider and the exporter's environment, including headers.
func runIsolated(t *testing.T, settings ...string) bool {
	t.Helper()
	if os.Getenv("ASB_TRACE_BUDGET_CHILD") == "1" {
		return false
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, self, "-test.run=^"+t.Name()+"$", "-test.v")
	cmd.Env = append([]string{"ASB_TRACE_BUDGET_CHILD=1", "GORACE=atexit_sleep_ms=0"}, settings...)
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("isolated exporter test failed (%v)\n%s", err, output)
	}
	t.Logf("%s", output)
	return true
}

func TestTraceExportRetryBudget(t *testing.T) {
	if runIsolated(t, "OTEL_EXPORTER_OTLP_TIMEOUT=15000", "OTEL_EXPORTER_OTLP_TRACES_TIMEOUT=650") {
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
	if err == nil || ctx.Err() != nil || elapsed < 500*time.Millisecond || elapsed >= 2*time.Second {
		t.Fatalf("expected a bounded retry failure, got %v after %s, caller=%v", err, elapsed, ctx.Err())
	}
}

func TestLocalTraceRetry(t *testing.T) {
	if runIsolated(t) {
		return
	}
	posts := make(chan []byte, 2)
	sink := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil || r.Method != http.MethodPost || r.URL.Path != "/v1/traces" {
			t.Error("invalid OTLP post")
		}
		select {
		case posts <- body:
			if len(posts) == 1 {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			w.WriteHeader(http.StatusOK)
		default:
			t.Error("unexpected additional export")
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer sink.Close()
	endpoint, err := url.Parse(sink.URL + "/v1/traces")
	if err != nil {
		t.Fatal(err)
	}
	p, err := NewProvider(t.Context(), "manager", *endpoint, "local-retry", 1)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := p.Shutdown(t.Context()); err != nil {
			t.Error(err)
		}
	}()
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	_, span := p.Tracer("test").Start(ctx, "retry-once")
	id := span.SpanContext().SpanID()
	span.End()
	if err := p.ForceFlush(ctx); err != nil || len(posts) != 2 {
		t.Fatalf("attempts=%d, flush=%v", len(posts), err)
	}
	first, second := <-posts, <-posts
	if !id.IsValid() || !bytes.Contains(first, id[:]) || !bytes.Equal(first, second) {
		t.Error("expected the same trace batch on retry")
	}
}

func TestLocalTraceRefusal(t *testing.T) {
	if runIsolated(t) {
		return
	}
	checkRefusal(t, 4*time.Second, 2500*time.Millisecond, false)
	checkRefusal(t, 250*time.Millisecond, 0, true)
}

func TestLocalTraceGenericTimeout(t *testing.T) {
	if runIsolated(t, "OTEL_EXPORTER_OTLP_TIMEOUT=500") {
		return
	}
	checkRefusal(t, 2*time.Second, 400*time.Millisecond, false)
}

func checkRefusal(t *testing.T, deadline, minimum time.Duration, callerFirst bool) {
	t.Helper()
	sink := httptest.NewServer(http.NotFoundHandler())
	sink.Close()
	endpoint, err := url.Parse(sink.URL + "/v1/traces")
	if err != nil {
		t.Fatal(err)
	}
	p, err := NewProvider(t.Context(), "manager", *endpoint, "local-refusal", 1)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := p.Shutdown(t.Context()); err != nil {
			t.Error(err)
		}
	}()
	ctx, cancel := context.WithTimeout(t.Context(), deadline)
	defer cancel()
	_, span := p.Tracer("test").Start(ctx, "refused")
	span.End()
	start := time.Now()
	err = p.ForceFlush(ctx)
	elapsed := time.Since(start)
	t.Logf("refusal after %s, caller expired=%t", elapsed, ctx.Err() != nil)
	if err == nil || elapsed < minimum || (ctx.Err() != nil) != callerFirst || (callerFirst && !errors.Is(err, context.DeadlineExceeded)) {
		t.Fatalf("unexpected error=%v, caller=%v", err, ctx.Err())
	}
}
