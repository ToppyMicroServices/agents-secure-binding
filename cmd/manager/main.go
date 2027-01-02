// Copyright (c) Ultraviolet
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"net"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"

	mglog "github.com/ToppyMicroServices/agents-secure-binding/v2/internal/runtime/logging"
	"github.com/ToppyMicroServices/agents-secure-binding/v2/internal/runtime/metrics"
	smqserver "github.com/ToppyMicroServices/agents-secure-binding/v2/internal/runtime/server"
	grpcserver "github.com/ToppyMicroServices/agents-secure-binding/v2/internal/runtime/server/grpc"
	httpserver "github.com/ToppyMicroServices/agents-secure-binding/v2/internal/runtime/server/http"
	runtimetracing "github.com/ToppyMicroServices/agents-secure-binding/v2/internal/runtime/tracing"
	"github.com/ToppyMicroServices/agents-secure-binding/v2/manager"
	"github.com/ToppyMicroServices/agents-secure-binding/v2/manager/api"
	managergrpc "github.com/ToppyMicroServices/agents-secure-binding/v2/manager/api/grpc"
	"github.com/ToppyMicroServices/agents-secure-binding/v2/manager/api/http"
	"github.com/ToppyMicroServices/agents-secure-binding/v2/manager/qemu"
	managertracing "github.com/ToppyMicroServices/agents-secure-binding/v2/manager/tracing"
	"github.com/caarlos0/env/v11"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"go.opentelemetry.io/otel/trace"
	"golang.org/x/sync/errgroup"
	"google.golang.org/grpc"
	"google.golang.org/grpc/reflection"
)

const (
	svcName        = "manager"
	envPrefixGRPC  = "MANAGER_GRPC_"
	envPrefixHTTP  = "MANAGER_HTTP_"
	envPrefixQemu  = "MANAGER_QEMU_"
	defSvcHTTPPort = "7003"
)

type config struct {
	LogLevel                    string  `env:"MANAGER_LOG_LEVEL"                  envDefault:"info"`
	JaegerURL                   url.URL `env:"ASB_JAEGER_URL"                     envDefault:"http://localhost:4318"`
	TraceRatio                  float64 `env:"ASB_JAEGER_TRACE_RATIO"             envDefault:"1.0"`
	InstanceID                  string  `env:"MANAGER_INSTANCE_ID"                envDefault:""`
	AttestationPolicyBinaryPath string  `env:"MANAGER_ATTESTATION_POLICY_BINARY_PATH" envDefault:"../../build"`
	PcrValues                   string  `env:"MANAGER_PCR_VALUES"                 envDefault:""`
	EosVersion                  string  `env:"MANAGER_EOS_VERSION"                envDefault:""`
	MaxVMs                      int     `env:"MANAGER_MAX_VMS"                    envDefault:"10"`
	SigningKeyPath              string  `env:"MANAGER_CORIM_SIGNING_KEY"          envDefault:""`
}

func main() {
	os.Exit(run())
}

func run() (exitCode int) {
	var cfg config
	if err := env.Parse(&cfg); err != nil {
		// Parser errors may echo the configured URL. Report the field only.
		var field env.ParseError
		if errors.As(err, &field) {
			log.Printf("invalid manager configuration field %s", field.Name)
		} else {
			log.Print("failed to load manager configuration")
		}
		return 1
	}

	logger, err := mglog.New(os.Stdout, cfg.LogLevel)
	if err != nil {
		log.Print("invalid MANAGER_LOG_LEVEL")
		return 1
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	g, ctx := errgroup.WithContext(ctx)

	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM, syscall.SIGABRT)
	defer signal.Stop(signals)

	if cfg.InstanceID == "" {
		cfg.InstanceID = uuid.NewString()
	}

	tp, err := runtimetracing.NewProvider(ctx, svcName, cfg.JaegerURL, cfg.InstanceID, cfg.TraceRatio)
	if err != nil {
		logger.Error("failed to initialize manager tracing, check ASB_JAEGER_URL and OTLP configuration")
		return 1
	}
	defer func() {
		// Wait cancels the group context. Flush after the service ends its
		// shutdown span, even if a listener or the collector failed.
		drain, stop := context.WithTimeout(context.Background(), smqserver.StopWaitTime)
		defer stop()
		if err := tp.Shutdown(drain); err != nil {
			logger.Error("error shutting down tracer provider")
		}
	}()
	tracer := tp.Tracer(svcName)

	qemuCfg, err := qemu.NewConfig()
	if err != nil {
		logger.Error(fmt.Sprintf("failed to create config: %v", err))
		return 1
	}

	if qemuCfg.EnableTDX {
		logger.Info("Manager started with TDX enabled")
	} else if qemuCfg.EnableSEVSNP {
		logger.Info("Manager started with SEV-SNP enabled")
	} else {
		logger.Info("Manager started without confidential computing support")
	}

	if err := env.ParseWithOptions(qemuCfg, env.Options{Prefix: envPrefixQemu}); err != nil {
		logger.Error(fmt.Sprintf("failed to load QEMU configuration: %s", err))
		return 1
	}
	args, err := qemuCfg.ConstructQemuArgsChecked()
	if err != nil {
		logger.Error(fmt.Sprintf("invalid QEMU security configuration: %s", err))
		return 1
	}
	logger.Info(strings.Join(args, " "))

	managerGRPCConfig := smqserver.Config{}
	if err := env.ParseWithOptions(&managerGRPCConfig, env.Options{Prefix: envPrefixGRPC}); err != nil {
		logger.Error("failed to load manager gRPC server configuration")
		return 1
	}
	if _, err := net.DefaultResolver.LookupPort(ctx, "tcp", managerGRPCConfig.Port); err != nil {
		logger.Error("invalid manager gRPC server port")
		return 1
	}
	if err := validateManagerGRPCConfig(managerGRPCConfig); err != nil {
		logger.Error(err.Error())
		return 1
	}

	httpServerConfig := smqserver.Config{Port: defSvcHTTPPort}
	if err := env.ParseWithOptions(&httpServerConfig, env.Options{Prefix: envPrefixHTTP}); err != nil {
		logger.Error("failed to load manager HTTP server configuration")
		return 1
	}
	if _, err := net.DefaultResolver.LookupPort(ctx, "tcp", httpServerConfig.Port); err != nil {
		logger.Error("invalid manager HTTP server port")
		return 1
	}
	warnIfPublicWithoutTLS(logger, "Manager HTTP", httpServerConfig)

	svc, err := newService(logger, tracer, *qemuCfg, cfg.AttestationPolicyBinaryPath, cfg.PcrValues, cfg.SigningKeyPath, cfg.EosVersion, cfg.MaxVMs)
	if err != nil {
		logger.Error(err.Error())
		return 1
	}

	defer func() {
		if err := svc.Shutdown(); err != nil {
			logger.Error(err.Error())
			exitCode = 1
		}
	}()

	registerManagerServiceServer := func(srv *grpc.Server) {
		reflection.Register(srv)
		manager.RegisterManagerServiceServer(srv, managergrpc.NewServer(svc))
	}

	gs := grpcserver.NewMTLSServer(ctx, cancel, svcName, managerGRPCConfig, registerManagerServiceServer, logger)

	hs := httpserver.NewServer(ctx, cancel, svcName, httpServerConfig, http.MakeHandler(chi.NewMux(), svcName, cfg.InstanceID), logger)

	g.Go(gs.Start)
	g.Go(hs.Start)
	g.Go(func() error {
		// Each Start owns its Stop on cancellation. Do not stop either
		// server a second time from the signal handler.
		select {
		case sig := <-signals:
			logger.Info(fmt.Sprintf("%s service shutdown by signal: %s", svcName, sig))
			cancel()
		case <-ctx.Done():
		}
		return nil
	})

	if err := g.Wait(); err != nil {
		logger.Error(fmt.Sprintf("%s service terminated: %s", svcName, err))
		return 1
	}
	return 0
}

func newService(logger *slog.Logger, tracer trace.Tracer, qemuCfg qemu.Config, attestationPolicyBinaryPath string, pcrValuesFilePath string, signingKeyPath string, eosVersion string, maxVMs int) (manager.Service, error) {
	svc, err := manager.New(qemuCfg, attestationPolicyBinaryPath, pcrValuesFilePath, signingKeyPath, logger, qemu.NewVM, eosVersion, maxVMs)
	if err != nil {
		return nil, err
	}
	svc = api.LoggingMiddleware(svc, logger)
	counter, latency := metrics.MakeMetrics(svcName, "api")
	svc = api.MetricsMiddleware(svc, counter, latency)
	svc = managertracing.New(svc, tracer)

	return svc, nil
}

func warnIfPublicWithoutTLS(logger *slog.Logger, name string, cfg smqserver.Config) {
	if isLocalBindHost(cfg.Host) || cfg.CertFile != "" || cfg.KeyFile != "" {
		return
	}

	logger.Warn(fmt.Sprintf("%s is configured to listen on %q without TLS; bind to localhost or configure mTLS before exposing it", name, cfg.Host))
}

// VM lifecycle RPCs require an authenticated operator, including on loopback.
// The runtime gRPC server requires and verifies client certificates whenever
// ClientCAFile contains a valid CA pool.
func validateManagerGRPCConfig(cfg smqserver.Config) error {
	if cfg.CertFile == "" || cfg.KeyFile == "" || cfg.ClientCAFile == "" {
		return fmt.Errorf("Manager gRPC requires SERVER_CERT, SERVER_KEY, and CLIENT_CA_CERTS for mTLS, including on loopback")
	}
	if _, err := smqserver.LoadX509KeyPair(cfg.CertFile, cfg.KeyFile); err != nil {
		return fmt.Errorf("invalid Manager gRPC server certificate: %w", err)
	}
	clientCA, err := smqserver.LoadRootCACerts(cfg.ClientCAFile)
	if err != nil {
		return fmt.Errorf("invalid Manager gRPC client CA: %w", err)
	}
	if clientCA == nil {
		return fmt.Errorf("Manager gRPC requires a nonempty client CA pool for mTLS")
	}
	return nil
}

func isLocalBindHost(host string) bool {
	host = strings.TrimSpace(strings.Trim(host, "[]"))
	if strings.EqualFold(host, "localhost") {
		return true
	}

	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
