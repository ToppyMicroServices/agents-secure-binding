// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0

package diagnostics

import (
	"bytes"
	"log/slog"
	"testing"
	"time"
)

type stalledServer struct {
	resume chan struct{}
}

func (s stalledServer) GracefulStop() {
	if s.resume != nil {
		<-s.resume
	}
}

func (s stalledServer) Stop() {
	if s.resume != nil {
		close(s.resume)
	}
}

func TestShutdown(t *testing.T) {
	for _, tc := range []struct {
		name                                 string
		blockHandler, blockSend, sendFailure bool
	}{
		{name: "ordered success"},
		{name: "blocked handler", blockHandler: true},
		{name: "blocked send", blockSend: true},
		{name: "failed send", sendFailure: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := stalledServer{make(chan struct{})}
			stopped := make(chan error, 1)
			stopped <- nil
			unblock := make(chan struct{})
			if !tc.blockSend {
				close(unblock)
			}
			if !tc.blockHandler {
				server.resume = nil
			}
			var log bytes.Buffer
			logger := slog.New(slog.NewJSONHandler(&log, nil))
			finished := make(chan struct{})
			grace := time.Second
			if tc.blockHandler || tc.blockSend {
				grace = 20 * time.Millisecond
			}
			ok := shutdown(server, logger, stopped, func() bool {
				defer close(finished)
				<-unblock
				return !tc.sendFailure
			}, grace)
			if tc.blockSend {
				close(unblock)
			}
			select {
			case <-finished:
			case <-time.After(time.Second):
				t.Fatal("did not release shutdown")
			}
			if ok != (!tc.blockHandler && !tc.blockSend && !tc.sendFailure) || bytes.Count(log.Bytes(), []byte("Received signal, shutting down...")) != 1 {
				t.Fatal("incorrect shutdown outcome or notice")
			}
		})
	}
}
