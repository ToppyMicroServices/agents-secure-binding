// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0

// Package diagnostics coordinates shutdown of the local runner and forwarder.
package diagnostics

import (
	"log/slog"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"

	"google.golang.org/grpc"
)

// Serve keeps delivery alive until all admitted RPCs return, then drains the
// queue. The caller cancels delivery and exits on failure. Never put a blocking
// enqueue or GracefulStop outside the single shutdown budget.
func Serve(server *grpc.Server, lis net.Listener, logger *slog.Logger, drain func() bool) bool {
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(signals)

	stopped := make(chan error, 1)
	go func() { stopped <- server.Serve(lis) }()
	select {
	case <-signals:
		return shutdown(server, logger, stopped, drain, 3*time.Second)
	case <-stopped:
		slog.Error("diagnostic service stopped unexpectedly")
		return false
	}
}

type localServer interface {
	GracefulStop()
	Stop()
}

func shutdown(server localServer, logger *slog.Logger, stopped <-chan error, drain func() bool, grace time.Duration) bool {
	timer := time.NewTimer(grace)
	defer timer.Stop()
	done := make(chan bool, 1)
	go func() {
		server.GracefulStop()
		err := <-stopped
		logger.Info("Received signal, shutting down...")
		done <- drain() && err == nil
	}()
	select {
	case ok := <-done:
		return ok
	case <-timer.C:
		// Stop can itself contend with GracefulStop. Never wait for it
		// behind a handler that is blocked on delivery.
		go server.Stop()
		return false
	}
}
