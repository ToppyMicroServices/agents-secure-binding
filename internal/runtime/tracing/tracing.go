// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0

package tracing

import (
	"context"
	"errors"
	"net/url"
	"os"
	"strconv"
	"time"

	"github.com/ToppyMicroServices/agents-secure-binding/v2/internal/runtime/netguard"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/sdk/resource"
	"go.opentelemetry.io/otel/sdk/trace"
	semconv "go.opentelemetry.io/otel/semconv/v1.21.0"
)

var (
	ErrMissingTraceURL     = errors.New("runtime tracing: missing trace URL")
	ErrInvalidTracePort    = errors.New("runtime tracing: invalid trace destination port")
	ErrMissingServiceName  = errors.New("runtime tracing: missing service name")
	ErrUnsupportedTraceURL = errors.New("runtime tracing: unsupported trace URL scheme")
	ErrInsecureTraceURL    = errors.New("runtime tracing: http trace URL requires localhost, loopback, or https")
)

// NewProvider initializes an OTLP/HTTP trace provider.
func NewProvider(ctx context.Context, svcName string, traceURL url.URL, instanceID string, fraction float64) (*trace.TracerProvider, error) {
	if traceURL == (url.URL{}) {
		return nil, ErrMissingTraceURL
	}
	if svcName == "" {
		return nil, ErrMissingServiceName
	}

	opts := []otlptracehttp.Option{
		otlptracehttp.WithEndpoint(traceURL.Host),
		otlptracehttp.WithURLPath(traceURL.Path),
	}
	switch traceURL.Scheme {
	case "http":
		if !netguard.InsecureHTTPAllowed(traceURL) {
			return nil, ErrInsecureTraceURL
		}
		opts = append(opts, otlptracehttp.WithInsecure())
	case "https":
		if traceURL.Hostname() == "" {
			return nil, ErrMissingTraceURL
		}
	default:
		return nil, ErrUnsupportedTraceURL
	}

	// A collector is a destination. Unlike a listener, it cannot request
	// an ephemeral port by specifying zero.
	if port := traceURL.Port(); port != "" {
		if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
			return nil, ErrInvalidTracePort
		}
	}

	// The SDK's first backoff can exceed a local batch's entire budget.
	// Leave the SDK's timeout precedence and remote retry policy intact.
	if netguard.IsLoopbackHost(traceURL.Hostname()) &&
		os.Getenv("OTEL_EXPORTER_OTLP_TRACES_TIMEOUT") == "" && os.Getenv("OTEL_EXPORTER_OTLP_TIMEOUT") == "" {
		opts = append(opts, otlptracehttp.WithTimeout(3*time.Second),
			otlptracehttp.WithRetry(otlptracehttp.RetryConfig{
				Enabled:         true,
				InitialInterval: time.Second,
				MaxInterval:     30 * time.Second,
				MaxElapsedTime:  time.Minute,
			}))
	}

	attrs := []attribute.KeyValue{
		semconv.ServiceNameKey.String(svcName),
		attribute.String("host.id", instanceID),
	}
	hostAttrs, err := resource.New(ctx, resource.WithHost(), resource.WithOSDescription(), resource.WithContainer())
	if err != nil {
		return nil, err
	}
	attrs = append(attrs, hostAttrs.Attributes()...)

	exporter, err := otlptrace.New(ctx, otlptracehttp.NewClient(opts...))
	if err != nil {
		return nil, err
	}
	provider := trace.NewTracerProvider(
		trace.WithSampler(trace.TraceIDRatioBased(fraction)),
		trace.WithBatcher(exporter),
		trace.WithResource(resource.NewWithAttributes(semconv.SchemaURL, attrs...)),
	)
	otel.SetTracerProvider(provider)
	otel.SetTextMapPropagator(propagation.TraceContext{})
	return provider, nil
}
