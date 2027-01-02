// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestManagerLifecycle(t *testing.T) {
	if os.Getenv("ASB_MANAGER_TEST_CHILD") == "1" {
		main()
		return
	}

	cfg := testManagerMTLS(t)
	self, err := os.Executable()
	require.NoError(t, err)
	for _, tc := range []struct {
		name       string
		signal     os.Signal
		config     string
		diagnostic string
	}{
		{"unsupported", nil, "ASB_JAEGER_URL=unsupported://marker.invalid", "tracing"},
		{"missing host", nil, "ASB_JAEGER_URL=https:/marker", "tracing"},
		{"malformed", nil, "ASB_JAEGER_URL=http://localhost:marker", "configuration"},
		{"trace port range", nil, "ASB_JAEGER_URL=http://127.0.0.1:65536/marker", "tracing"},
		{"zero destination", nil, "ASB_JAEGER_URL=https://localhost:0/marker", "tracing"},
		{"grpc port range", nil, "MANAGER_GRPC_PORT=65536", "gRPC server port"},
		{"http port range", nil, "MANAGER_HTTP_PORT=65536", "HTTP server port"},
		{"grpc config", nil, "MANAGER_GRPC_SERVER_READ_TIMEOUT=marker", "gRPC server configuration"},
		{"http config", nil, "MANAGER_HTTP_SERVER_READ_TIMEOUT=marker", "HTTP server configuration"},
		{"busy", nil, "", "service terminated"},
		{"interrupt", os.Interrupt, "", "service shutdown by signal"},
		{"abort", syscall.SIGABRT, "", "service shutdown by signal"},
		{"terminate", syscall.SIGTERM, "", "service shutdown by signal"},
		{"stalled", syscall.SIGTERM, "OTEL_EXPORTER_OTLP_TRACES_TIMEOUT=60000", "shutting down tracer provider"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var posts atomic.Int32
			release := make(chan struct{})
			sink := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, err := io.ReadAll(r.Body)
				// A single OTLP Span.name (field 5) must carry the shutdown operation.
				if err != nil || r.Method != http.MethodPost || r.URL.Path != "/v1/traces" ||
					r.Header.Get("Content-Type") != "application/x-protobuf" ||
					bytes.Count(body, []byte("\x2a\x08shutdown")) != 1 || !bytes.Contains(body, []byte("manager-lifecycle-test")) {
					t.Error("expected one shutdown span for this manager instance")
				}
				posts.Add(1)
				if tc.name == "stalled" {
					<-release
				}
				w.WriteHeader(http.StatusOK)
			}))
			defer sink.Close()
			defer close(release)

			listener, err := net.Listen("tcp", "127.0.0.1:0")
			require.NoError(t, err)
			address := listener.Addr().String()
			_, port, err := net.SplitHostPort(address)
			require.NoError(t, err)
			if tc.name == "busy" {
				defer listener.Close()
			} else {
				require.NoError(t, listener.Close())
			}

			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			// TempDir permissions depend on umask. Exercise the Manager's
			// creation of a private state root instead of inheriting them.
			state := filepath.Join(t.TempDir(), "state")
			cmd := exec.CommandContext(ctx, self, "-test.run=^TestManagerLifecycle$")
			cmd.Env = []string{
				"ASB_MANAGER_TEST_CHILD=1", "GORACE=atexit_sleep_ms=0",
				"MANAGER_STATE_DIR=" + state, "MANAGER_INSTANCE_ID=manager-lifecycle-test",
				"MANAGER_HTTP_HOST=" + cfg.Host, "MANAGER_HTTP_PORT=" + port,
				"MANAGER_GRPC_HOST=" + cfg.Host, "MANAGER_GRPC_PORT=0",
				"MANAGER_GRPC_SERVER_CERT=" + cfg.CertFile, "MANAGER_GRPC_SERVER_KEY=" + cfg.KeyFile,
				"MANAGER_GRPC_CLIENT_CA_CERTS=" + cfg.ClientCAFile, "ASB_JAEGER_URL=" + sink.URL + "/v1/traces",
			}
			if tc.config != "" {
				cmd.Env = append(cmd.Env, tc.config)
			}

			var output bytes.Buffer
			cmd.Stdout, cmd.Stderr = &output, &output
			require.NoError(t, cmd.Start())
			done := make(chan error, 1)
			go func() { done <- cmd.Wait() }()
			var sent time.Time
			if tc.signal != nil {
				waitForHealth(t, ctx, address, done)
				sent = time.Now()
				require.NoError(t, cmd.Process.Signal(tc.signal))
			}
			waitErr := <-done
			require.NoError(t, ctx.Err())
			logs := output.String()
			require.Contains(t, logs, tc.diagnostic)
			require.NotContains(t, logs, "marker")
			require.NotContains(t, logs, "WARNING: DATA RACE")
			if tc.name == "stalled" {
				elapsed := time.Since(sent)
				require.GreaterOrEqual(t, elapsed, 4*time.Second)
				require.Less(t, elapsed, 9*time.Second)
			}
			if tc.signal != nil {
				require.NoError(t, waitErr, logs)
				for _, msg := range []string{
					"gRPC server shutdown at", "http server shutdown at",
					"Method Shutdown completed successfully", "service shutdown by signal",
				} {
					require.Equal(t, 1, strings.Count(logs, msg), msg)
				}
			} else {
				require.Error(t, waitErr)
				require.Equal(t, 1, cmd.ProcessState.ExitCode(), logs)
				if tc.name != "busy" {
					require.NotContains(t, logs, "server listening")
					require.NotContains(t, logs, "Shutting down manager service")
					require.NotContains(t, logs, ":65536")
					require.NotContains(t, logs, " 65536:")
					_, err := os.Stat(state)
					require.ErrorIs(t, err, os.ErrNotExist)
					require.Zero(t, posts.Load())
					return
				}
				require.Equal(t, 1, strings.Count(logs, "gRPC server shutdown at"))
			}
			info, err := os.Stat(state)
			require.NoError(t, err)
			require.True(t, info.IsDir())
			require.Equal(t, os.FileMode(0o700), info.Mode().Perm())
			require.Equal(t, int32(1), posts.Load())
		})
	}
}

func waitForHealth(t *testing.T, ctx context.Context, address string, done <-chan error) {
	t.Helper()
	client := &http.Client{Timeout: time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+address+"/health", nil)
	require.NoError(t, err)
	for {
		resp, err := client.Do(req)
		if err == nil {
			body, err := io.ReadAll(resp.Body)
			require.NoError(t, resp.Body.Close())
			require.NoError(t, err)
			require.Equal(t, http.StatusOK, resp.StatusCode)
			require.JSONEq(t, `{"service":"manager","instance":"manager-lifecycle-test","status":"pass"}`, string(body))
			return
		}
		select {
		case err := <-done:
			t.Fatalf("manager exited before health check: %v", err)
		case <-time.After(20 * time.Millisecond):
		}
	}
}
