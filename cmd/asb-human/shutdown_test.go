// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/ToppyMicroServices/agents-secure-binding/v2/internal/humanapp"
)

func TestCanceledCleanupStillDrainsActiveRequest(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	store, err := humanapp.OpenStore(filepath.Join(t.TempDir(), "state.sqlite"))
	if err != nil {
		_ = listener.Close()
		t.Fatal(err)
	}
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	defer once.Do(func() { close(release) })
	server := &http.Server{ReadHeaderTimeout: time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		close(entered)
		<-release
		_, _ = io.WriteString(w, "drained")
	})}
	core := &selfTestCore{server: server, store: store, done: make(chan error, 1)}
	go func() { core.done <- server.Serve(listener) }()
	t.Cleanup(func() { _ = server.Close(); _ = store.Close() })
	requestDone := make(chan error, 1)
	client := &http.Client{Timeout: 5 * time.Second}
	go func() {
		response, err := client.Get("http://" + listener.Addr().String())
		if err == nil {
			_, err = io.Copy(io.Discard, response.Body)
			_ = response.Body.Close()
		}
		requestDone <- err
	}()
	<-entered
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	closed := make(chan error, 1)
	go func() { closed <- core.close(ctx) }()
	select {
	case err := <-closed:
		t.Fatalf("cleanup did not wait for active response: %v", err)
	case <-time.After(25 * time.Millisecond):
	}
	once.Do(func() { close(release) })
	if err := <-requestDone; err != nil {
		t.Fatal(err)
	}
	if err := <-closed; err != nil {
		t.Fatal(err)
	}
}

type readyWriter func([]byte) (int, error)

func (write readyWriter) Write(p []byte) (int, error) { return write(p) }

func TestServeShutdownResult(t *testing.T) {
	const incomplete = "local approval service shutdown incomplete"
	for _, tc := range []struct {
		name                                string
		blockLogin, failCleanup, failOutput bool
	}{
		{name: "normal"},
		{name: "drain deadline", blockLogin: true},
		{name: "browser cleanup", failCleanup: true},
		{name: "primary and cleanup", failOutput: true, failCleanup: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			cfg := serveOptions{dir: filepath.Join(t.TempDir(), "private"), coreAddress: "127.0.0.1:0", webAddress: "127.0.0.1:0"}
			primary := errors.New("output failed")
			var login string
			ready := readyWriter(func(p []byte) (int, error) {
				var event struct {
					WebOrigin string `json:"web_origin"`
					LoginFile string `json:"login_file"`
				}
				if err := json.Unmarshal(p, &event); err != nil {
					t.Fatal(err)
				}
				login = event.LoginFile
				if tc.blockLogin {
					holdLoginDuringShutdown(t, event.WebOrigin)
				}
				if tc.failCleanup {
					// Keep the temporary login directory non-empty. Its
					// actual filesystem error contains the private path.
					if err := os.WriteFile(filepath.Join(filepath.Dir(login), "keep"), nil, 0o600); err != nil {
						t.Fatal(err)
					}
				}
				cancel()
				if tc.failOutput {
					return 0, primary
				}
				return len(p), nil
			})
			err := serve(ctx, cfg, ready, io.Discard)
			if _, statErr := os.Stat(login); login == "" || !errors.Is(statErr, os.ErrNotExist) {
				t.Fatal("shutdown did not remove the active login file")
			}
			if !tc.blockLogin && !tc.failCleanup {
				if err != nil {
					t.Fatal("normal cancellation reported an error")
				}
				return
			}
			want := incomplete
			if tc.failOutput {
				if !errors.Is(err, primary) {
					t.Fatal("primary error lost")
				}
				want = primary.Error() + "\n" + want
			}
			if err == nil || err.Error() != want {
				t.Fatal("expected a single content-free shutdown error alongside any primary error")
			}
		})
	}
}

// Hold one synthetic login after the application starts reading its body.
// A real HTTP 100 response establishes that shutdown must drain this request.
func holdLoginDuringShutdown(t *testing.T, origin string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	t.Cleanup(cancel)
	reader, writer := io.Pipe()
	t.Cleanup(func() { _ = writer.Close() })
	entered := make(chan struct{}, 1)
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{Got100Continue: func() { entered <- struct{}{} }})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, origin+"/api/session", reader)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Origin", origin)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Expect", "100-continue")
	client := &http.Client{Transport: &http.Transport{ExpectContinueTimeout: 12 * time.Second}}
	done := make(chan error, 1)
	go func() {
		response, err := client.Do(req)
		if err == nil {
			_ = response.Body.Close()
		}
		done <- err
	}()
	select {
	case <-entered:
		t.Cleanup(func() {
			_ = writer.Close()
			cancel()
			select {
			case err := <-done:
				if err == nil {
					t.Error("unfinished login unexpectedly returned a response")
				}
			case <-time.After(5 * time.Second):
				t.Error("login client did not exit")
			}
		})
	case <-done:
		t.Fatal("login ended before the drain control")
	case <-ctx.Done():
		t.Fatal("login did not reach the server")
	}
}
