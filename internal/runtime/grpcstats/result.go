// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0

// Package grpcstats limits what the agent Result RPC hands to instrumentation.
package grpcstats

import (
	"context"
	"strings"

	"google.golang.org/grpc/stats"
	"google.golang.org/grpc/status"
)

// Keep the shared client independent of the agent implementation. The
// integration test exercises the generated method on both sides.
const resultMethod = "agent.AgentService/Result"

type resultKey struct{}

type resultHandler struct{ stats.Handler }

// ProtectResult preserves the RPC and its caller-visible errors. Only the
// observer gets a reduced view of Result. Other RPCs use the original handler.
func ProtectResult(h stats.Handler) stats.Handler {
	return resultHandler{h}
}

func (h resultHandler) TagRPC(ctx context.Context, info *stats.RPCTagInfo) context.Context {
	ctx = h.Handler.TagRPC(ctx, info)
	// A nested RPC can inherit the outer context. Set the flag for each call.
	return context.WithValue(ctx, resultKey{}, strings.TrimPrefix(info.FullMethodName, "/") == resultMethod)
}

func (h resultHandler) HandleRPC(ctx context.Context, event stats.RPCStats) {
	if ctx.Value(resultKey{}) == true {
		// otelgrpc records status messages verbatim. Keep the transport code,
		// timing and endpoint. Do not forward payloads, sizes, metadata or
		// error details, and never modify the event shared with the RPC.
		switch e := event.(type) {
		case *stats.InHeader:
			event = &stats.InHeader{Client: e.Client, LocalAddr: e.LocalAddr, RemoteAddr: e.RemoteAddr}
		case *stats.OutHeader:
			event = &stats.OutHeader{Client: e.Client, LocalAddr: e.LocalAddr, RemoteAddr: e.RemoteAddr}
		case *stats.End:
			event = &stats.End{
				Client: e.Client, BeginTime: e.BeginTime, EndTime: e.EndTime,
				Error: status.Error(status.Code(e.Error), ""),
			}
		default:
			return
		}
	}
	h.Handler.HandleRPC(ctx, event)
}
