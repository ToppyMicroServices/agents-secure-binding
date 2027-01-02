// Copyright (c) Ultraviolet
// SPDX-License-Identifier: Apache-2.0

package grpc

import (
	"context"
	stdtls "crypto/tls"
	"net"
	"strings"

	"github.com/ToppyMicroServices/agents-secure-binding/v2/internal/errors"
	"github.com/ToppyMicroServices/agents-secure-binding/v2/internal/runtime/grpcstats"
	"github.com/ToppyMicroServices/agents-secure-binding/v2/internal/runtime/netguard"
	"github.com/ToppyMicroServices/agents-secure-binding/v2/pkg/atls"
	"github.com/ToppyMicroServices/agents-secure-binding/v2/pkg/clients"
	"github.com/ToppyMicroServices/agents-secure-binding/v2/pkg/tls"
	"go.opentelemetry.io/contrib/instrumentation/google.golang.org/grpc/otelgrpc"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
)

var (
	errGrpcConnect         = errors.New("failed to connect to grpc server")
	errGrpcClose           = errors.New("failed to close grpc connection")
	ErrPlaintextRemoteGRPC = errors.New("plaintext grpc requires unix socket, localhost, loopback, or TLS")
)

type Client interface {
	Close() error
	Secure() string
	Connection() *grpc.ClientConn
}

type client struct {
	*grpc.ClientConn
	cfg      clients.ClientConfiguration
	security tls.Security
}

var _ Client = (*client)(nil)

func NewClient(cfg clients.ClientConfiguration) (Client, error) {
	conn, security, err := connect(cfg)
	if err != nil {
		return nil, err
	}

	return &client{
		ClientConn: conn,
		cfg:        cfg,
		security:   security,
	}, nil
}

func (c *client) Close() error {
	if err := c.ClientConn.Close(); err != nil {
		return errors.Wrap(errGrpcClose, err)
	}
	return nil
}

func (c *client) Secure() string {
	return c.security.String()
}

func (c *client) Connection() *grpc.ClientConn {
	return c.ClientConn
}

func connect(cfg clients.ClientConfiguration) (*grpc.ClientConn, tls.Security, error) {
	opts := []grpc.DialOption{
		grpc.WithStatsHandler(grpcstats.ProtectResult(otelgrpc.NewClientHandler())),
	}
	security := tls.WithoutTLS

	if agcfg, ok := clients.AsAttestedClientConfig(cfg); ok && agcfg == nil {
		return nil, security, clients.ErrNilAttestedClientConfig
	} else if ok && agcfg.AttestedTLS {
		if !agcfg.AttestationVerificationPolicy.RequiresAttestation() {
			return nil, security, clients.ErrMissingAttestationVerifier
		}
		result, err := tls.LoadASBConfig(
			agcfg.ServerCAFile,
			agcfg.ClientCert,
			agcfg.ClientKey,
		)
		if err != nil {
			return nil, security, err
		}
		result.Config.ServerName = agcfg.ServerName

		atlsConfig, err := buildATLSClientConfig(*agcfg, result.Config)
		if err != nil {
			return nil, security, err
		}

		opts = append(opts,
			grpc.WithTransportCredentials(insecure.NewCredentials()),
			grpc.WithContextDialer(func(ctx context.Context, addr string) (net.Conn, error) {
				network, target := dialTarget(addr)
				conn, err := atls.DialContext(ctx, network, target, atlsConfig)
				if err != nil {
					return nil, err
				}

				return conn, nil
			}),
		)
		security = result.Security
	} else {
		conf := cfg.Config()
		transportCreds, sec, err := loadTLSConfig(conf.ServerCAFile, conf.ClientCert, conf.ClientKey, conf.ServerName)
		if err != nil {
			return nil, security, err
		}
		if sec == tls.WithoutTLS && !netguard.PlaintextTargetAllowed(conf.URL) {
			return nil, security, ErrPlaintextRemoteGRPC
		}
		opts = append(opts, grpc.WithTransportCredentials(transportCreds))
		security = sec
	}

	conn, err := grpc.NewClient(cfg.Config().URL, opts...)
	if err != nil {
		return nil, security, errors.Wrap(errGrpcConnect, err)
	}
	return conn, security, nil
}

func buildATLSClientConfig(agcfg clients.AttestedClientConfig, baseTLSConfig *stdtls.Config) (*atls.ClientConfig, error) {
	if !agcfg.AttestationVerificationPolicy.RequiresAttestation() {
		return nil, clients.ErrMissingAttestationVerifier
	}
	tlsConfig := baseTLSConfig.Clone()
	tlsConfig.MinVersion = stdtls.VersionTLS13
	tlsConfig.NextProtos = []string{"h2"}

	atlsConfig := &atls.ClientConfig{
		TLSConfig:         tlsConfig,
		VerifyOptions:     atls.VerifyOptionsFromTLSConfig(tlsConfig),
		AttestationPolicy: agcfg.AttestationVerificationPolicy,
		IdentityPolicy:    agcfg.IdentityPolicy,
		IdentityGrant:     agcfg.IdentityGrant,
		IdentityBinding:   agcfg.IdentityBinding,
		IdentityReplay:    agcfg.IdentityReplay,
		IdentityLogger:    agcfg.IdentityLogger,
	}
	observedIdentity, err := agcfg.AGTPObservedIdentity()
	if err != nil {
		return nil, err
	}
	if observedIdentity != nil {
		atlsConfig.ObservedIdentity = observedIdentity
	}
	requestContext, err := agcfg.RequestContext()
	if err != nil {
		return nil, err
	}
	if len(requestContext) > 0 {
		req, err := atls.NewRequest(requestContext)
		if err != nil {
			return nil, err
		}
		atlsConfig.Request = req
	} else {
		atlsConfig.RequestBuilder = func() (*atls.AuthenticatorRequest, error) {
			return atls.NewRandomRequest(32)
		}
	}
	return atlsConfig, nil
}

func dialTarget(addr string) (string, string) {
	if strings.HasPrefix(addr, "unix://") {
		return "unix", strings.TrimPrefix(addr, "unix://")
	}
	if strings.HasPrefix(addr, "/") {
		return "unix", addr
	}
	return "tcp", addr
}

func loadTLSConfig(serverCAFile, clientCert, clientKey, serverName string) (credentials.TransportCredentials, tls.Security, error) {
	result, err := tls.LoadBasicConfig(serverCAFile, clientCert, clientKey)
	if err != nil {
		return nil, tls.WithoutTLS, err
	}

	if result.Security == tls.WithoutTLS || result.Config == nil {
		return insecure.NewCredentials(), result.Security, nil
	}
	result.Config.ServerName = serverName

	return credentials.NewTLS(result.Config), result.Security, nil
}
