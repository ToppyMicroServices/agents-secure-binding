// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0

package llmruntime

import (
	"context"
	"net"
	"net/http"
	"os"
	"runtime"
	"sync/atomic"
)

// LlamaCUDA is a private, single-use process for the composite controller.
// A launch or a successful slot probe alone grants no inference authority.
type LlamaCUDA struct {
	control *cudaControl
	server  *ManagedGGUF
}

type cudaControl struct {
	events, permits *os.File
	pid             int
	used            atomic.Bool
	guard           func(func() error) error
}

// StartLlamaCUDA launches the measured server with inherited event and
// permission pipes. The caller owns the pipe ends. Only composite.BeginLlama
// combines this transport with v1 verification and live driver enforcement.
func StartLlamaCUDA(ctx context.Context, cfg ManagedModelConfig, events, permits *os.File) (*LlamaCUDA, error) {
	if runtime.GOOS != "linux" || ctx == nil || ctx.Err() != nil || events == nil || permits == nil ||
		cfg.Device != cudaDevice || cfg.Bundle.ManifestCID != "" || cfg.PythonPath != "" ||
		cfg.PythonSHA256 != "" || cfg.PythonSitePackages != "" {
		return nil, ErrInvalidConfig
	}
	control := &cudaControl{events: events, permits: permits}
	server, err := newManagedModel(ctx, cfg, control)
	if err != nil {
		return nil, err
	}
	return &LlamaCUDA{control: control, server: server}, nil
}

func (w *LlamaCUDA) PID() int { return w.control.pid }

func (w *LlamaCUDA) Close() error { return w.server.Close() }

// Run hands off the prompt only under the controller's current lease.
// Cleanup must be allowed to run even when that lease has been revoked.
func (w *LlamaCUDA) Run(ctx context.Context, req Request, guard func(func() error) error) (Response, error) {
	if guard == nil || !w.control.used.CompareAndSwap(false, true) {
		return Response{}, ErrProvider
	}
	w.control.guard = guard
	return w.server.Generate(ctx, req)
}

// Use separate transports so a pooled health/cleanup connection can never
// carry an unguarded generation. Check kernel peer credentials at each dial.
func (c *cudaControl) transport(socket string) http.RoundTripper {
	dial := func(protected bool) *http.Transport {
		return &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			conn, err := (&net.Dialer{}).DialContext(ctx, "unix", socket)
			if err != nil {
				return nil, err
			}
			if !sameServer(conn, c.pid) {
				_ = conn.Close()
				return nil, ErrProvider
			}
			if protected {
				return &guardedConn{Conn: conn, control: c}, nil
			}
			return conn, nil
		}}
	}
	return &cudaTransport{inference: dial(true), maintenance: dial(false)}
}

type cudaTransport struct {
	inference, maintenance *http.Transport
}

func (t *cudaTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	switch {
	case req.Method == http.MethodPost && req.URL.RequestURI() == "/v1/chat/completions":
		return t.inference.RoundTrip(req)
	case req.Method == http.MethodGet && (req.URL.RequestURI() == "/health" || req.URL.RequestURI() == "/slots"),
		req.Method == http.MethodPost && req.URL.RequestURI() == "/slots/0?action=erase":
		return t.maintenance.RoundTrip(req)
	default:
		return nil, ErrProvider
	}
}

type guardedConn struct {
	net.Conn
	control *cudaControl
}

func (c *guardedConn) Write(data []byte) (int, error) {
	if c.control.guard == nil {
		return 0, ErrProvider
	}
	var n int
	err := c.control.guard(func() error {
		var err error
		n, err = c.Conn.Write(data)
		return err
	})
	return n, err
}
