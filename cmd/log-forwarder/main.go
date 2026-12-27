// Copyright (c) Ultraviolet
// SPDX-License-Identifier: Apache-2.0
package main

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"

	"github.com/ToppyMicroServices/agents-secure-binding/v2/agent/cvms"
	pb "github.com/ToppyMicroServices/agents-secure-binding/v2/agent/log"
	"github.com/ToppyMicroServices/agents-secure-binding/v2/agent/log/service"
	"github.com/ToppyMicroServices/agents-secure-binding/v2/internal/diagnostics"
	mglog "github.com/ToppyMicroServices/agents-secure-binding/v2/internal/runtime/logging"
	"github.com/ToppyMicroServices/agents-secure-binding/v2/pkg/clients"
	cvmsgrpc "github.com/ToppyMicroServices/agents-secure-binding/v2/pkg/clients/grpc/cvm"
	"github.com/caarlos0/env/v11"
	"google.golang.org/grpc"
)

const (
	svcName          = "log-forwarder"
	socketPath       = "/run/agents-secure-binding/log.sock"
	envPrefixCVMGRPC = "AGENT_CVM_GRPC_"
)

type config struct {
	LogLevel string `env:"LOG_FORWARDER_LOG_LEVEL" envAlternate:"AGENT_LOG_LEVEL" envDefault:"debug"`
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

	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: level}))

	// Remove existing socket if it exists
	if _, err := os.Stat(socketPath); err == nil {
		if err := os.Remove(socketPath); err != nil {
			logger.Error(fmt.Sprintf("failed to remove existing socket: %s", err))
			exitCode = 1
			return
		}
	}

	dir := socketPath[:len(socketPath)-len("/log.sock")]
	if err := os.MkdirAll(dir, 0o755); err != nil {
		logger.Error(fmt.Sprintf("failed to create socket directory: %s", err))
		exitCode = 1
		return
	}

	lis, err := net.Listen("unix", socketPath)
	if err != nil {
		logger.Error(fmt.Sprintf("failed to listen on socket: %s", err))
		exitCode = 1
		return
	}

	if err := os.Chmod(socketPath, 0o777); err != nil {
		logger.Error(fmt.Sprintf("failed to chmod socket: %s", err))
		exitCode = 1
		return
	}

	// Connect to Manager
	cvmGrpcConfig := clients.StandardClientConfig{}
	if err := env.ParseWithOptions(&cvmGrpcConfig, env.Options{Prefix: envPrefixCVMGRPC}); err != nil {
		logger.Error(fmt.Sprintf("failed to load %s gRPC client configuration : %s", svcName, err))
		exitCode = 1
		return
	}

	cvmClient, cvmsClient, err := cvmsgrpc.NewCVMClient(cvmGrpcConfig)
	if err != nil {
		logger.Error(fmt.Sprintf("failed to connect to CVM manager: %s", err))
		exitCode = 1
		return
	}
	defer cvmClient.Close()

	// Create stream to Manager
	stream, err := cvmsClient.Process(ctx)
	if err != nil {
		logger.Error(fmt.Sprintf("failed to create stream to manager: %s", err))
		exitCode = 1
		return
	}

	logQueue := make(chan *cvms.ClientStreamMessage, 1000)

	grpcServer := grpc.NewServer()
	svc := service.New(logger, cvmsClient, logQueue)
	pb.RegisterLogCollectorServer(grpcServer, svc)

	sent := make(chan bool, 1)
	go func() { sent <- forward(ctx, stream, logQueue) }()

	logger.Info(fmt.Sprintf("%s started on %s", svcName, socketPath))
	if !diagnostics.Serve(grpcServer, lis, logger, func() bool {
		// All SendLog and SendEvent handlers have returned.
		close(logQueue)
		return <-sent
	}) {
		cancel()
		slog.Error("diagnostic delivery incomplete", "service", svcName)
		exitCode = 1
	}
}

// Send only hands a message to the local gRPC transport. Finish the stream
// and check the peer's terminal status before closing the connection.
func forward(ctx context.Context, stream cvms.Service_ProcessClient, queue <-chan *cvms.ClientStreamMessage) bool {
	ok := true
	for msg := range queue {
		if ctx.Err() != nil {
			return false
		}
		if err := stream.Send(msg); err != nil {
			ok = false
			slog.Error("failed to send log to manager", "service", svcName)
		}
	}
	if err := stream.CloseSend(); err != nil {
		return false
	}
	// The sample CVMS peer can send control envelopes on every stream.
	// Ignore them without dispatching or logging them. Only the terminal
	// status can confirm completion, within the original shutdown budget.
	for ctx.Err() == nil {
		reply, err := stream.Recv()
		if err != nil {
			return ok && err == io.EOF
		}
		if reply == nil {
			return false
		}
	}
	return false
}
