// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0

//go:build !cocos_vm

package cocos_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"math"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ToppyMicroServices/agents-secure-binding/v2/agent"
	"github.com/ToppyMicroServices/agents-secure-binding/v2/agent/cvms/server"
	"github.com/ToppyMicroServices/agents-secure-binding/v2/pkg/clients"
	clientgrpc "github.com/ToppyMicroServices/agents-secure-binding/v2/pkg/clients/grpc"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/contrib/instrumentation/google.golang.org/grpc/otelgrpc"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	otelcodes "go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/sdk/instrumentation"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	semconv "go.opentelemetry.io/otel/semconv/v1.40.0"
	"go.opentelemetry.io/otel/trace"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type resultSource struct {
	agent.Service
	data  []byte
	err   error
	calls atomic.Int32
}

func (s *resultSource) Result(ctx context.Context) ([]byte, error) {
	s.calls.Add(1)
	if index, ok := agent.IndexFromContext(ctx); !ok || index != 0 {
		return nil, agent.ErrUndeclaredConsumer
	}
	return s.data, s.err
}

// The shipped gRPC hooks use global providers. Only this host test
// attaches recording providers, with no network exporter. Use the same
// method-bound proof and result reader as the isolated VM fixture.
func TestO09ResultObservers(t *testing.T) {
	t.Setenv("OTEL_SEMCONV_STABILITY_OPT_IN", "")
	t.Setenv("OTEL_METRICS_EXEMPLAR_FILTER", "trace_based")
	dir := t.TempDir()
	socket := filepath.Join(dir, "agent.sock")
	consumer, key := identity(t)
	provider, other := identity(t)
	manifest := agent.Computation{
		ID: runID, Algorithm: agent.Algorithm{UserKey: provider},
		ResultConsumers: []agent.ResultConsumer{{UserKey: consumer}},
	}
	for _, tc := range []struct {
		name, value, code string
		rpc               codes.Code
	}{
		{"short", "one", "OK", codes.OK},
		{"long", "different private result", "OK", codes.OK},
		{"refusal", "synthetic private worker decision", "UNKNOWN", codes.Unknown},
		{"other_failure", "different private worker detail", "UNKNOWN", codes.Unknown},
		{"denied", "unavailable to this reader", "UNAUTHENTICATED", codes.Unauthenticated},
	} {
		t.Run(tc.name, func(t *testing.T) {
			start := time.Now()
			spans := tracetest.NewSpanRecorder()
			tp := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(spans), sdktrace.WithResource(resource.Empty()), sdktrace.WithSampler(sdktrace.AlwaysSample()))
			reader := sdkmetric.NewManualReader()
			mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader), sdkmetric.WithResource(resource.Empty()))
			defer func() {
				require.NoError(t, errors.Join(tp.Shutdown(t.Context()), mp.Shutdown(t.Context())))
			}()
			defer otel.SetTracerProvider(otel.GetTracerProvider())
			defer otel.SetMeterProvider(otel.GetMeterProvider())
			otel.SetTracerProvider(tp)
			otel.SetMeterProvider(mp)
			s := &resultSource{data: []byte(tc.value)}
			if tc.rpc == codes.Unknown {
				s.err = errors.New(tc.value)
				s.data = nil
			}
			srv := server.NewServer(slog.New(slog.NewTextHandler(io.Discard, nil)), s, socket, instance, t.TempDir())
			require.NoError(t, srv.Start(agent.AgentConfig{}, manifest))
			conn, err := clientgrpc.NewClient(clients.StandardClientConfig{URL: "unix://" + socket})
			if err != nil {
				require.NoError(t, srv.Stop())
			}
			require.NoError(t, err)
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			signer, calls := key, int32(1)
			if tc.rpc == codes.Unauthenticated {
				signer, calls = other, 0
			}
			data, err := readResult(ctx, agent.NewAgentServiceClient(conn.Connection()), runID, signer)
			require.NoError(t, conn.Close())
			require.NoError(t, srv.Stop())
			require.Equal(t, calls, s.calls.Load())
			require.Equal(t, tc.rpc, status.Code(err))
			if tc.rpc == codes.OK {
				require.True(t, bytes.Equal(data, s.data), "wrong private response")
			} else {
				require.Zero(t, len(data))
				if tc.rpc == codes.Unknown {
					require.True(t, status.Convert(err).Message() == tc.value, "private caller error changed")
				}
			}
			var measurements metricdata.ResourceMetrics
			require.NoError(t, reader.Collect(t.Context(), &measurements))
			checkResultObservers(t, spans.Ended(), measurements, socket, tc.code, tc.value, start, time.Now())
		})
	}
}

func checkResultObservers(t *testing.T, spans []sdktrace.ReadOnlySpan, snapshot metricdata.ResourceMetrics, socket, code, private string, start, end time.Time) {
	t.Helper()
	const method = "agent.AgentService/Result"
	fields := []attribute.KeyValue{attribute.String("rpc.method", method), attribute.String("rpc.system.name", "grpc"), attribute.String("rpc.response.status_code", code)}
	base := attribute.NewSet(fields...)
	endpoint := attribute.NewSet(append(fields, attribute.String("server.address", socket))...)
	scope := instrumentation.Scope{Name: otelgrpc.ScopeName, Version: otelgrpc.Version}
	require.Len(t, spans, 2)
	bySide := map[trace.SpanKind]trace.SpanContext{}
	for _, span := range spans {
		kind := span.SpanKind()
		require.Contains(t, []trace.SpanKind{trace.SpanKindClient, trace.SpanKindServer}, kind)
		require.NotContains(t, bySide, kind)
		bySide[kind] = span.SpanContext()
		attrs := attribute.NewSet(span.Attributes()...)
		if span.Name() != method || span.InstrumentationScope() != scope || !span.Resource().Equal(resource.Empty()) ||
			!attrs.Equals(&endpoint) || len(span.Attributes()) != endpoint.Len() || span.ChildSpanCount() != 0 ||
			span.SpanContext().TraceState().Len() != 0 || span.SpanContext().IsRemote() || !span.SpanContext().IsSampled() ||
			!span.SpanContext().IsValid() || span.Parent().IsValid() || span.StartTime().Before(start) || span.EndTime().After(end) ||
			span.EndTime().Before(span.StartTime()) || len(span.Events())+len(span.Links())+span.DroppedAttributes()+span.DroppedEvents()+span.DroppedLinks() != 0 {
			t.Error("unexpected Result span envelope", kind)
		}
		want := otelcodes.Unset
		if code == "UNKNOWN" || (code != "OK" && kind == trace.SpanKindClient) {
			want = otelcodes.Error
		}
		require.Equal(t, want, span.Status().Code)
		if text := span.Status().Description; text != "" {
			t.Errorf("%s span contained free text (private match=%t)", kind, strings.Contains(text, private))
		}
	}
	require.True(t, snapshot.Resource.Equal(resource.Empty()))
	require.Len(t, snapshot.ScopeMetrics, 1)
	scope.SchemaURL = semconv.SchemaURL
	require.True(t, snapshot.ScopeMetrics[0].Scope == scope, "unexpected RPC metric scope")
	metrics := snapshot.ScopeMetrics[0].Metrics
	require.Len(t, metrics, 2)
	for _, m := range metrics {
		kind, want, direction := trace.SpanKindServer, &base, "incoming"
		if m.Name == "rpc.client.call.duration" {
			kind, want, direction = trace.SpanKindClient, &endpoint, "outgoing"
		} else if m.Name != "rpc.server.call.duration" {
			t.Fatal("unexpected RPC metric family")
		}
		sc, ok := bySide[kind]
		require.True(t, ok)
		delete(bySide, kind)
		hist, ok := m.Data.(metricdata.Histogram[float64])
		require.True(t, ok)
		require.Len(t, hist.DataPoints, 1)
		p := hist.DataPoints[0]
		description := "Measures the duration of an " + direction + " Remote Procedure Call (RPC)."
		if m.Unit != "s" || m.Description != description || hist.Temporality != metricdata.CumulativeTemporality ||
			!p.Attributes.Equals(want) || p.Count != 1 || math.IsNaN(p.Sum) || p.Sum < 0 ||
			p.Sum > end.Sub(start).Seconds() || p.StartTime.Before(start) || p.Time.After(end) || p.Time.Before(p.StartTime) {
			t.Error("unexpected RPC observation", kind)
		}
		bounds := []float64{0.005, 0.01, 0.025, 0.05, 0.075, 0.1, 0.25, 0.5, 0.75, 1, 2.5, 5, 7.5, 10}
		counts := make([]uint64, len(bounds)+1)
		for i := range counts {
			if i == len(bounds) || p.Sum <= bounds[i] {
				counts[i] = 1
				break
			}
		}
		require.Equal(t, bounds, p.Bounds)
		require.Equal(t, counts, p.BucketCounts)
		require.Equal(t, metricdata.NewExtrema(p.Sum), p.Min)
		require.Equal(t, metricdata.NewExtrema(p.Sum), p.Max)
		require.Len(t, p.Exemplars, 1)
		for _, ex := range p.Exemplars {
			id, spanID := sc.TraceID(), sc.SpanID()
			if len(ex.FilteredAttributes) != 0 || ex.Time.Before(start) || ex.Time.After(end) ||
				ex.Value != p.Sum || !bytes.Equal(id[:], ex.TraceID) || !bytes.Equal(spanID[:], ex.SpanID) {
				t.Error("unexpected RPC exemplar")
			}
		}
	}
}
