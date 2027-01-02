// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0

package llmruntime

import (
	"context"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLlamaPeer(t *testing.T) {
	socket := filepath.Join(t.TempDir(), "peer.sock")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: socket, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	if err := listener.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}

	// A server on the expected path but in the wrong process must see
	// neither request headers nor the synthetic prompt.
	used := false
	c := &cudaControl{pid: os.Getpid() + 1, guard: func(write func() error) error {
		used = true
		return write()
	}}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		"http://asb-managed.invalid/v1/chat/completions", strings.NewReader("synthetic"))
	if err != nil {
		t.Fatal(err)
	}
	if res, err := c.transport(socket).RoundTrip(req); err == nil {
		res.Body.Close()
		t.Fatal("unexpected peer admitted")
	}
	peer, err := listener.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	if err := peer.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	var b [1]byte
	if n, err := peer.Read(b[:]); n != 0 || err != io.EOF || used || !sameServer(peer, os.Getpid()) {
		t.Fatal("expected a verified peer observation and zero writes")
	}
}
