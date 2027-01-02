// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0

//go:build linux && cocos_vm

package cocos_test

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"

	logpb "github.com/ToppyMicroServices/agents-secure-binding/v2/agent/log"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/protobuf/types/known/emptypb"
)

// Delay only the response to an already admitted warning on the runner's
// guest-local socket. Forward the original request once, without retries.
type ackRelay struct {
	logpb.UnimplementedLogCollectorServer
	client         logpb.LogCollectorClient
	delay          time.Duration
	calls, replies atomic.Int32
}

func (a *ackRelay) SendLog(ctx context.Context, l *logpb.LogEntry) (*emptypb.Empty, error) {
	return a.client.SendLog(ctx, l)
}

func (a *ackRelay) SendEvent(ctx context.Context, e *logpb.EventEntry) (*emptypb.Empty, error) {
	a.calls.Add(1)
	reply, err := a.client.SendEvent(ctx, e)
	if err != nil {
		return nil, err
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-time.After(a.delay):
		a.replies.Add(1)
		return reply, nil
	}
}

const relaySocket = "/fixture/ack.sock"

func relay(t *testing.T, slow bool) *ackRelay {
	t.Helper()
	client, err := grpc.NewClient("unix:///run/agents-secure-binding/log.sock", grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })
	listener, err := net.Listen("unix", relaySocket)
	require.NoError(t, err)
	a := &ackRelay{client: logpb.NewLogCollectorClient(client)}
	if slow {
		a.delay = 1500 * time.Millisecond
	}
	server := grpc.NewServer()
	logpb.RegisterLogCollectorServer(server, a)
	t.Cleanup(server.Stop)
	go func() { _ = server.Serve(listener) }()
	return a
}
