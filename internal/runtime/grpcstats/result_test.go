// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0

package grpcstats_test

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/ToppyMicroServices/agents-secure-binding/v2/agent"
	"github.com/ToppyMicroServices/agents-secure-binding/v2/internal/runtime/grpcstats"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/stats"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

type recorder struct {
	stats.Handler
	calls  []string
	events []stats.RPCStats
}

func (r *recorder) TagRPC(ctx context.Context, info *stats.RPCTagInfo) context.Context {
	r.calls = append(r.calls, info.FullMethodName)
	return ctx
}

func (r *recorder) HandleRPC(_ context.Context, s stats.RPCStats) {
	r.events = append(r.events, s)
}

func TestResultObserverBoundary(t *testing.T) {
	r := &recorder{}
	h := grpcstats.ProtectResult(r)
	ctx := h.TagRPC(t.Context(), &stats.RPCTagInfo{FullMethodName: agent.AgentService_Result_FullMethodName})
	addr := &net.UnixAddr{Name: "agent.sock", Net: "unix"}
	private := metadata.Pairs("sample", "synthetic")
	failure, err := status.New(codes.Internal, "synthetic").WithDetails(wrapperspb.String("detail"))
	require.NoError(t, err)
	start := time.Now()
	end := &stats.End{Client: true, BeginTime: start, EndTime: start.Add(time.Second), Error: failure.Err()}
	h.HandleRPC(ctx, &stats.InHeader{LocalAddr: addr, Header: private, WireLength: 77})
	h.HandleRPC(ctx, &stats.OutHeader{Client: true, RemoteAddr: addr, Header: private})
	h.HandleRPC(ctx, &stats.InPayload{Payload: private, Length: 12})
	h.HandleRPC(ctx, &stats.OutPayload{Payload: private, Length: 12})
	h.HandleRPC(ctx, &stats.InTrailer{Trailer: private})
	h.HandleRPC(ctx, &stats.OutTrailer{Trailer: private})
	h.HandleRPC(ctx, end)
	require.Equal(t, []stats.RPCStats{
		&stats.InHeader{LocalAddr: addr},
		&stats.OutHeader{Client: true, RemoteAddr: addr},
		&stats.End{Client: true, BeginTime: start, EndTime: end.EndTime, Error: status.Error(codes.Internal, "")},
	}, r.events)
	require.Equal(t, failure.Proto(), status.Convert(end.Error).Proto())

	// An unrelated nested RPC must not lose its diagnostics or change the outer policy.
	child := h.TagRPC(ctx, &stats.RPCTagInfo{FullMethodName: agent.AgentService_Data_FullMethodName})
	h.HandleRPC(child, end)
	h.HandleRPC(ctx, &stats.End{})
	require.Equal(t, []string{agent.AgentService_Result_FullMethodName, agent.AgentService_Data_FullMethodName}, r.calls)
	require.Len(t, r.events, 5)
	require.Same(t, end, r.events[3])
	require.Equal(t, &stats.End{}, r.events[4])
}
