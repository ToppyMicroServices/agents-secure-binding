// Copyright (c) Ultraviolet
// SPDX-License-Identifier: Apache-2.0
package main

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"sync/atomic"

	"github.com/ToppyMicroServices/agents-secure-binding/v2/agent/cvms"
	logpb "github.com/ToppyMicroServices/agents-secure-binding/v2/agent/log"
	pb "github.com/ToppyMicroServices/agents-secure-binding/v2/agent/runner"
	runnerevents "github.com/ToppyMicroServices/agents-secure-binding/v2/agent/runner/events"
	"github.com/ToppyMicroServices/agents-secure-binding/v2/agent/runner/service"
	"github.com/ToppyMicroServices/agents-secure-binding/v2/internal/diagnostics"
	agentlogger "github.com/ToppyMicroServices/agents-secure-binding/v2/internal/logger"
	mglog "github.com/ToppyMicroServices/agents-secure-binding/v2/internal/runtime/logging"
	logclient "github.com/ToppyMicroServices/agents-secure-binding/v2/pkg/clients/grpc/log"
	"github.com/caarlos0/env/v11"
	"google.golang.org/grpc"
)

const (
	svcName    = "computation-runner"
	socketPath = "/run/agents-secure-binding/runner.sock"
)

type config struct {
	LogLevel     string `env:"RUNNER_LOG_LEVEL" envAlternate:"AGENT_LOG_LEVEL" envDefault:"debug"`
	LogForwarder string `env:"LOG_FORWARDER_SOCKET" envDefault:"/run/agents-secure-binding/log.sock"`
}

func main() {
	var cfg config
	if err := env.Parse(&cfg); err != nil {
		fmt.Printf("failed to load %s configuration : %s\n", svcName, err)
		os.Exit(1)
	}

	var exitCode int
	defer mglog.ExitWithError(&exitCode)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var level slog.Level
	if err := level.UnmarshalText([]byte(cfg.LogLevel)); err != nil {
		fmt.Println(err)
		exitCode = 1
		return
	}

	logQueue := make(chan *cvms.ClientStreamMessage, 1000)
	handler := agentlogger.NewProtoHandler(os.Stdout, &slog.HandlerOptions{Level: level}, logQueue)
	logger := slog.New(handler)

	// Connect to Log Forwarder
	logClient, err := logclient.NewClient(cfg.LogForwarder)
	if err != nil {
		logger.Warn("failed to connect to log-forwarder. Logs and events will not be forwarded.")
	} else {
		defer logClient.Close()
	}

	sent := make(chan bool, 1)
	go func() { sent <- sendLogs(ctx, logClient, logQueue) }()

	var eventFailed atomic.Bool
	eventSvc := runnerevents.NewAdapterWithContext(ctx, logClient, svcName, func() { eventFailed.Store(true) })

	lis, err := listenRunnerSocket(socketPath)
	if err != nil {
		logger.Error(fmt.Sprintf("failed to listen on socket: %s", err))
		exitCode = 1
		return
	}
	defer lis.Close()

	grpcServer := grpc.NewServer()
	svc := service.New(logger, eventSvc)
	pb.RegisterComputationRunnerServer(grpcServer, svc)

	logger.Info(fmt.Sprintf("%s started on %s", svcName, socketPath))
	if !diagnostics.Serve(grpcServer, lis, logger, func() bool {
		// GracefulStop joined the worker RPCs, including direct event sends.
		close(logQueue)
		return <-sent && !eventFailed.Load()
	}) {
		cancel()
		slog.Error("diagnostic delivery incomplete", "service", svcName)
		exitCode = 1
	}
}

func sendLogs(ctx context.Context, client logclient.Client, queue <-chan *cvms.ClientStreamMessage) bool {
	ok := client != nil
	for msg := range queue {
		if ctx.Err() != nil {
			return false
		}
		l := msg.GetAgentLog()
		if client == nil || l == nil {
			ok = false
			continue
		}
		if err := client.SendLog(ctx, &logpb.LogEntry{
			Message: l.Message, ComputationId: l.ComputationId, Level: l.Level, Timestamp: l.Timestamp,
		}); err != nil {
			ok = false
			slog.Error("failed to send log", "service", svcName)
		}
	}
	return ok
}

func listenRunnerSocket(path string) (net.Listener, error) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("create socket directory: %w", err)
	}
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("refuse to replace non-socket path %q", path)
		}
		if err := os.Remove(path); err != nil {
			return nil, fmt.Errorf("remove existing socket: %w", err)
		}
	} else if !os.IsNotExist(err) {
		return nil, fmt.Errorf("inspect existing socket: %w", err)
	}
	lis, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		_ = lis.Close()
		_ = os.Remove(path)
		return nil, fmt.Errorf("restrict socket: %w", err)
	}
	return lis, nil
}
