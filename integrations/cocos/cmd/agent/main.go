// Copyright (c) Ultraviolet
// SPDX-License-Identifier: Apache-2.0
package main

import (
	"context"
	"fmt"
	"log"
	"log/slog"
	"net/url"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/ToppyMicroServices/agents-secure-binding/integrations/cocos/evidencesource"
	agentlogger "github.com/ToppyMicroServices/agents-secure-binding/integrations/cocos/internal/logger"
	"github.com/ToppyMicroServices/agents-secure-binding/integrations/cocos/internal/platformselect"
	mglog "github.com/ToppyMicroServices/agents-secure-binding/integrations/cocos/internal/runtime/logging"
	"github.com/ToppyMicroServices/agents-secure-binding/integrations/cocos/internal/runtime/metrics"
	"github.com/ToppyMicroServices/agents-secure-binding/v2/agent"
	"github.com/ToppyMicroServices/agents-secure-binding/v2/agent/api"
	"github.com/ToppyMicroServices/agents-secure-binding/v2/agent/cvms"
	cvmsapi "github.com/ToppyMicroServices/agents-secure-binding/v2/agent/cvms/api/grpc"
	"github.com/ToppyMicroServices/agents-secure-binding/v2/agent/cvms/server"
	"github.com/ToppyMicroServices/agents-secure-binding/v2/agent/events"
	"github.com/ToppyMicroServices/agents-secure-binding/v2/pkg/atls"
	"github.com/ToppyMicroServices/agents-secure-binding/v2/pkg/attestation"
	"github.com/ToppyMicroServices/agents-secure-binding/v2/pkg/clients"
	pkggrpc "github.com/ToppyMicroServices/agents-secure-binding/v2/pkg/clients/grpc"
	attestation_client "github.com/ToppyMicroServices/agents-secure-binding/v2/pkg/clients/grpc/attestation"
	cvmsgrpc "github.com/ToppyMicroServices/agents-secure-binding/v2/pkg/clients/grpc/cvm"
	logclient "github.com/ToppyMicroServices/agents-secure-binding/v2/pkg/clients/grpc/log"
	runnerclient "github.com/ToppyMicroServices/agents-secure-binding/v2/pkg/clients/grpc/runner"
	"github.com/ToppyMicroServices/agents-secure-binding/v2/pkg/ingress"
	"github.com/caarlos0/env/v11"
)

const (
	svcName          = "agent"
	envPrefixCVMGRPC = "AGENT_CVM_GRPC_"
	storageDir       = "/var/lib/agents-secure-binding/agent"
)

type config struct {
	LogLevel                 string `env:"AGENT_LOG_LEVEL"              envDefault:"debug"`
	CVMID                    string `env:"AGENT_CVM_ID"`
	Vmpl                     int    `env:"AGENT_VMPL"                   envDefault:"2"`
	AgentGrpcHost            string `env:"AGENT_GRPC_HOST"              envDefault:"0.0.0.0"`
	AttestationPlatform      string `env:"ASB_ATTESTATION_PLATFORM"     envDefault:"auto"`
	AttestationServiceSocket string `env:"ATTESTATION_SERVICE_SOCKET" envDefault:"/run/agents-secure-binding/attestation.sock"`
}

func main() {
	var cfg config
	if err := env.Parse(&cfg); err != nil {
		log.Fatalf("failed to load %s configuration : %s", svcName, err)
	}

	var exitCode int
	defer mglog.ExitWithError(&exitCode)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var level slog.Level
	if err := level.UnmarshalText([]byte(cfg.LogLevel)); err != nil {
		log.Println(err)
		exitCode = 1
		return
	}

	logQueue := make(chan *cvms.ClientStreamMessage, 1000)
	cvmsQueue := make(chan *cvms.ClientStreamMessage, 1000)

	handler := agentlogger.NewProtoHandler(os.Stdout, &slog.HandlerOptions{Level: level}, logQueue)
	eventSvc, err := events.New(svcName, logQueue)
	if err != nil {
		slog.Error("failed to create events service")
		exitCode = 1
		return
	}

	output := &diagnostics{Handler: handler, events: eventSvc, queue: logQueue}
	logger := slog.New(output)
	logClient, err := logclient.NewClient("/run/agents-secure-binding/log.sock")
	if err != nil {
		logger.Warn("failed to create log client. Logging will be local only.")
	} else {
		defer logClient.Close()
	}

	// Keep delivery alive while Process stops. A separate deadline bounds
	// both quiescing the producers and draining the admitted records.
	delivery, stopDelivery := context.WithCancel(context.Background())
	defer stopDelivery()
	sent := make(chan bool, 1)
	go func() { sent <- sendDiagnostics(delivery, logClient, logQueue) }()

	ccPlatform, err := platformselect.Resolve(cfg.AttestationPlatform)
	if err != nil {
		logger.Error(fmt.Sprintf("failed to select direct attestation platform: %s", err))
		exitCode = 1
		return
	}
	logger.Info(fmt.Sprintf("Detected confidential computing platform: %v", ccPlatform))

	cvmGrpcConfig := clients.StandardClientConfig{}
	if err := env.ParseWithOptions(&cvmGrpcConfig, env.Options{Prefix: envPrefixCVMGRPC}); err != nil {
		logger.Error(fmt.Sprintf("failed to load %s gRPC client configuration : %s", svcName, err))
		exitCode = 1
		return
	}

	cvmGRPCClient, cvmsClient, err := cvmsgrpc.NewCVMClient(cvmGrpcConfig)
	if err != nil {
		logger.Error(err.Error())
		exitCode = 1
		return
	}
	defer cvmGRPCClient.Close()

	reconnectFn := func(ctx context.Context) (pkggrpc.Client, cvms.Service_ProcessClient, error) {
		grpcClient, newClient, err := cvmsgrpc.NewCVMClient(cvmGrpcConfig)
		if err != nil {
			return nil, nil, err
		}
		// Don't defer close here as we want to keep the connection open

		pc, err := newClient.Process(ctx)
		if err != nil {
			grpcClient.Close()
			return nil, nil, err
		}
		return grpcClient, pc, nil
	}

	if cfg.Vmpl < 0 || cfg.Vmpl > 3 {
		logger.Error("vmpl level must be in a range [0, 3]")
		exitCode = 1
		return
	}

	attClient, err := attestation_client.NewClient(cfg.AttestationServiceSocket)
	if err != nil {
		logger.Error(fmt.Sprintf("failed to create attestation client: %s", err))
		exitCode = 1
		return
	}
	defer attClient.Close()

	runnerClient, err := runnerclient.NewClient("/run/agents-secure-binding/runner.sock")
	if err != nil {
		logger.Error(fmt.Sprintf("failed to create runner client: %s", err))
		exitCode = 1
		return
	}
	defer runnerClient.Close()

	svc := newService(ctx, logger, output, attClient, runnerClient, cfg.Vmpl)

	if err := os.MkdirAll(storageDir, 0o755); err != nil {
		logger.Error(fmt.Sprintf("failed to create storage directory: %s", err))
		exitCode = 1
		return
	}

	var certProvider atls.CertificateProvider
	if ccPlatform != attestation.NoCC {
		logger.Info(fmt.Sprintf("Initializing aTLS for platform %v with attestation service at %s", ccPlatform, cfg.AttestationServiceSocket))
		evidenceSource, sourceErr := evidencesource.NewEvidenceSource(attClient, ccPlatform)
		if sourceErr != nil {
			logger.Error(fmt.Sprintf("failed to configure platform evidence source: %s", sourceErr))
			exitCode = 1
			return
		}
		certProvider, err = atls.NewProvider(evidenceSource)
		if err != nil {
			logger.Error(fmt.Sprintf("failed to create certificate provider for aTLS: %s", err))
			exitCode = 1
			return
		}
		logger.Info("Successfully created aTLS certificate provider")
	} else {
		logger.Warn("No Confidential Computing platform detected (NoCC). Certificate provider remains nil; aTLS will not be available for computations.")
	}

	// Create ingress proxy server
	backendURL, err := url.Parse("unix:///run/agents-secure-binding/agent.sock")
	if err != nil {
		logger.Error(fmt.Sprintf("failed to parse backend URL: %s", err))
		exitCode = 1
		return
	}
	ingressProxy := &computationIngress{newProxy: func() ingress.ProxyServer {
		return ingress.NewProxyServer(logger, backendURL, certProvider)
	}}

	pc, err := cvmsClient.Process(ctx)
	if err != nil {
		logger.Error(fmt.Sprintf("failed to connect to cvm server: %s", err))
		exitCode = 1
		return
	}

	mc, err := cvmsapi.NewClient(pc, svc, cvmsQueue, logger, server.NewServer(logger, svc, cfg.AgentGrpcHost, cfg.CVMID, storageDir), ingressProxy, storageDir, reconnectFn, cvmGRPCClient)
	if err != nil {
		logger.Error(err.Error())
		exitCode = 1
		return
	}

	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(signals)
	stopped := make(chan error, 1)
	go func() { stopped <- mc.Process(ctx, cancel) }()

	select {
	case <-signals:
	case <-stopped:
		slog.Error("agent service terminated unexpectedly")
		exitCode = 1
		return
	}
	if !output.shutdown(cancel, stopped, sent, 3*time.Second) {
		stopDelivery()
		slog.Error("diagnostic delivery incomplete", "service", svcName)
		exitCode = 1
	}
}

func newService(ctx context.Context, logger *slog.Logger, eventSvc events.Service, attClient attestation_client.Client, runnerClient runnerclient.Client, vmpl int) agent.Service {
	svc := agent.New(ctx, logger, eventSvc, attClient, runnerClient, vmpl)

	return observeService(svc, logger)
}

func observeService(svc agent.Service, logger *slog.Logger) agent.Service {
	svc = &serviceDiagnostics{Service: api.LoggingMiddleware(svc, logger), source: svc, logger: logger}
	counter, latency := metrics.MakeMetrics(svcName, "api")
	svc = api.MetricsMiddleware(svc, counter, latency)

	return svc
}

// serviceDiagnostics scopes the shared Cocos log ID to an accepted computation.
// State and Result replies belong to their callers. Preserve the outer
// request metrics and role checks and the other pinned method diagnostics.
type serviceDiagnostics struct {
	agent.Service
	source agent.Service
	logger *slog.Logger
}

func (d *serviceDiagnostics) InitComputation(ctx context.Context, cmp agent.Computation) error {
	// The pinned middleware also sets the shared ID on error. Preserve the
	// warning about the attempted computation without binding later records.
	begin := time.Now()
	err := d.source.InitComputation(ctx, cmp)
	message := fmt.Sprintf("Method InitComputation for computation id %s took %s to complete", cmp.ID, time.Since(begin))
	if err != nil {
		d.logger.Warn(fmt.Sprintf("%s with error: %s", message, err))
		return err
	}
	d.logger.WithGroup(cmp.ID).Info(message + " without errors")
	return nil
}

func (d *serviceDiagnostics) StopComputation(ctx context.Context) error {
	if err := d.Service.StopComputation(ctx); err != nil {
		return err
	}
	// Keep the stop diagnostic under the old ID, then clear the shared
	// proto handler before returning to CVMS. Logger.WithGroup("") is a no-op.
	d.logger.Handler().WithGroup("")
	return nil
}

func (d *serviceDiagnostics) State() string {
	state := d.source.State()
	d.logger.Debug("Method State completed")
	return state
}

func (d *serviceDiagnostics) Result(ctx context.Context) ([]byte, error) {
	data, err := d.source.Result(ctx)
	d.logger.Info("Method Result completed")
	return data, err
}
