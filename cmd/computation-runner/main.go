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

	"github.com/ToppyMicroServices/agents-secure-binding/v2/agent/cvms"
	"github.com/ToppyMicroServices/agents-secure-binding/v2/agent/events"
	logpb "github.com/ToppyMicroServices/agents-secure-binding/v2/agent/log"
	pb "github.com/ToppyMicroServices/agents-secure-binding/v2/agent/runner"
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

	// A warning is produced inside os/exec's stderr copy. Waiting there
	// for a collector RPC can turn a successful exit into ErrWaitDelay.
	// Admit both record types to the same bounded FIFO before returning.
	eventSvc, err := events.New(svcName, logQueue)
	if err != nil {
		logger.Error("failed to create events service")
		exitCode = 1
		return
	}
	sent := make(chan bool, 1)
	go func() { sent <- sendDiagnostics(ctx, logClient, logQueue) }()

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
		// GracefulStop joined the worker RPCs. Drain both record types.
		close(logQueue)
		return <-sent
	}) {
		cancel()
		slog.Error("diagnostic delivery incomplete", "service", svcName)
		exitCode = 1
	}
}

func sendDiagnostics(ctx context.Context, client logclient.Client, queue <-chan *cvms.ClientStreamMessage) bool {
	ok := client != nil
	for msg := range queue {
		if ctx.Err() != nil {
			return false
		}
		if client == nil {
			continue
		}
		var err error
		failure := "failed to send log"
		switch {
		case msg.GetAgentLog() != nil:
			l := msg.GetAgentLog()
			err = client.SendLog(ctx, &logpb.LogEntry{
				Message: l.Message, ComputationId: l.ComputationId, Level: l.Level, Timestamp: l.Timestamp,
			})
		case msg.GetAgentEvent() != nil:
			e := msg.GetAgentEvent()
			failure = "failed to send event to log-forwarder"
			err = client.SendEvent(ctx, &logpb.EventEntry{
				EventType: e.EventType, ComputationId: e.ComputationId, Timestamp: e.Timestamp,
				Originator: e.Originator, Status: e.Status, Details: e.Details,
			})
		default:
			ok = false
			continue
		}
		if err != nil {
			ok = false
			slog.Error(failure, "service", svcName)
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
