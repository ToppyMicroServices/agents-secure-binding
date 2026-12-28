// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	agentlogger "github.com/ToppyMicroServices/agents-secure-binding/integrations/cocos/internal/logger"
	"github.com/ToppyMicroServices/agents-secure-binding/v2/agent"
	"github.com/ToppyMicroServices/agents-secure-binding/v2/agent/cvms"
	"github.com/ToppyMicroServices/agents-secure-binding/v2/agent/events"
	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

type readFixture struct {
	agent.Service
	state string
	data  []byte
	err   error
}

// The synthetic clock makes all measured samples independently predictable.
func (f readFixture) State() string {
	time.Sleep(time.Millisecond)
	return f.state
}

func (f readFixture) Result(context.Context) ([]byte, error) {
	time.Sleep(2 * time.Millisecond)
	return f.data, f.err
}

func TestReadDiagnostics(t *testing.T) {
	for _, f := range []readFixture{
		{state: "Complete", data: []byte("synthetic application result")},
		{state: "Complete", data: []byte("different")},
		{state: "Failed", err: errors.New("synthetic worker error")},
	} {
		t.Run(f.state, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				checkReadDiagnostics(t, f)
			})
		})
	}
}

func checkReadDiagnostics(t *testing.T, f readFixture) {
	t.Helper()
	const id = "synthetic-job"
	registry := prometheus.NewRegistry()
	old := prometheus.DefaultRegisterer
	prometheus.DefaultRegisterer = registry
	t.Cleanup(func() { prometheus.DefaultRegisterer = old })
	var out bytes.Buffer
	queue := make(chan *cvms.ClientStreamMessage, 8)
	logger := slog.New(agentlogger.NewProtoHandler(&out, &slog.HandlerOptions{Level: slog.LevelDebug}, queue)).WithGroup(id)
	svc := observeService(f, logger)
	start := time.Now()
	if svc.State() != f.state {
		t.Fatal("state reply changed")
	}
	data, err := svc.Result(t.Context())
	if err != f.err || !bytes.Equal(data, f.data) {
		t.Fatal("result reply changed")
	}
	end := time.Now()
	if len(queue) != 2 {
		t.Fatal("missing or duplicate log")
	}
	for _, want := range []struct{ level, message string }{
		{"DEBUG", "Method State completed"},
		{"INFO", "Method Result completed"},
	} {
		msg := <-queue
		ts := msg.GetAgentLog().GetTimestamp()
		if ts.CheckValid() != nil || ts.AsTime().Before(start) || ts.AsTime().After(end) {
			t.Fatal("invalid log timestamp")
		}
		expected := &cvms.ClientStreamMessage{Message: &cvms.ClientStreamMessage_AgentLog{AgentLog: &cvms.AgentLog{
			Timestamp: ts, ComputationId: id, Level: want.level, Message: want.message,
		}}}
		if !proto.Equal(msg, expected) {
			t.Error("unexpected forwarded read diagnostic")
		}
		line, err := out.ReadBytes('\n')
		var local events.EventsLogs
		localWant := &events.EventsLogs{Message: &events.EventsLogs_AgentLog{AgentLog: &events.AgentLog{
			Timestamp: ts, ComputationId: id, Level: want.level, Message: want.message,
		}}}
		if err != nil || protojson.Unmarshal(line, &local) != nil || !proto.Equal(&local, localWant) {
			t.Error("unexpected local read diagnostic")
		}
	}
	if out.Len() != 0 {
		t.Error("unexpected additional diagnostic")
	}
	checkReadMetrics(t, registry, start)
}

// Compare whole metric families, including help, method labels, all
// quantiles and timestamps. The existing middleware observes seconds
// despite the historical metric name ending in microseconds.
func checkReadMetrics(t *testing.T, registry *prometheus.Registry, start time.Time) {
	t.Helper()
	families, err := registry.Gather()
	if err != nil || len(families) != 2 {
		t.Fatal("expected both method metric families")
	}
	count := &dto.MetricFamily{Name: proto.String("agent_api_request_count"), Help: proto.String("Number of requests received."), Type: dto.MetricType_COUNTER.Enum()}
	latency := &dto.MetricFamily{Name: proto.String("agent_api_request_latency_microseconds"), Help: proto.String("Total duration of requests in microseconds."), Type: dto.MetricType_SUMMARY.Enum()}
	// Gather orders series by label value. State was called before Result.
	for _, sample := range []struct {
		method      string
		at, elapsed time.Duration
	}{
		{"result", 3 * time.Millisecond, 2 * time.Millisecond},
		{"state", time.Millisecond, time.Millisecond},
	} {
		labels := []*dto.LabelPair{{Name: proto.String("method"), Value: proto.String(sample.method)}}
		stamp := timestamppb.New(start.Add(sample.at))
		count.Metric = append(count.Metric, &dto.Metric{Label: labels, Counter: &dto.Counter{Value: proto.Float64(1), CreatedTimestamp: stamp}})
		summary := &dto.Summary{SampleCount: proto.Uint64(1), SampleSum: proto.Float64(sample.elapsed.Seconds()), CreatedTimestamp: stamp}
		for _, q := range []float64{0.5, 0.9, 0.99} {
			summary.Quantile = append(summary.Quantile, &dto.Quantile{Quantile: proto.Float64(q), Value: proto.Float64(sample.elapsed.Seconds())})
		}
		latency.Metric = append(latency.Metric, &dto.Metric{Label: labels, Summary: summary})
	}
	if !proto.Equal(families[0], count) || !proto.Equal(families[1], latency) {
		t.Fatal("unexpected read metric schema or value")
	}
}

// Drive the production logging and metrics wrappers through consecutive
// requests. Only the underlying service responses are synthetic.
type lifecycleFixture struct {
	agent.Service
	initErr, stopErr error
}

func (f *lifecycleFixture) InitComputation(context.Context, agent.Computation) error {
	return f.initErr
}

func (f *lifecycleFixture) StopComputation(context.Context) error {
	return f.stopErr
}

func TestDiagnosticLifetime(t *testing.T) {
	old := prometheus.DefaultRegisterer
	prometheus.DefaultRegisterer = prometheus.NewRegistry()
	t.Cleanup(func() { prometheus.DefaultRegisterer = old })
	var out bytes.Buffer
	queue := make(chan *cvms.ClientStreamMessage, 32)
	d := &diagnostics{Handler: agentlogger.NewProtoHandler(&out, nil, queue), queue: queue}
	logger := slog.New(d)
	source := new(lifecycleFixture)
	svc := observeService(source, logger)

	check := func(prefix, level, id string) {
		t.Helper()
		if len(queue) != 1 {
			t.Fatal("expected one diagnostic")
		}
		log := (<-queue).GetAgentLog()
		line, err := out.ReadBytes('\n')
		var local events.EventsLogs
		if err != nil || out.Len() != 0 || protojson.Unmarshal(line, &local) != nil {
			t.Fatal("missing or extra local diagnostic")
		}
		copy := local.GetAgentLog()
		if log.GetComputationId() != id || copy.GetComputationId() != id ||
			log.GetLevel() != level || copy.GetLevel() != level ||
			!strings.HasPrefix(log.GetMessage(), prefix) || copy.GetMessage() != log.GetMessage() {
			t.Errorf("%s: local ID %q, forwarded ID %q, want %q", prefix, copy.GetComputationId(), log.GetComputationId(), id)
		}
	}
	probe := func(id string) {
		t.Helper()
		logger.Info("ordinary")
		check("ordinary", "INFO", id)
	}
	initRun := func(id, wantID, level string) {
		t.Helper()
		if err := svc.InitComputation(t.Context(), agent.Computation{ID: id}); err != source.initErr {
			t.Fatal("init outcome changed")
		}
		check("Method InitComputation for computation id "+id+" took ", level, wantID)
	}
	stop := func(level string) {
		t.Helper()
		if err := svc.StopComputation(t.Context()); err != source.stopErr {
			t.Fatal("stop outcome changed")
		}
		check("Method StopComputation took ", level, "first")
	}
	probe("")
	initRun("first", "first", "INFO")
	probe("first")
	source.stopErr = errors.New("synthetic stop failure")
	stop("WARN")
	probe("first")
	source.stopErr = nil
	stop("INFO")
	probe("")
	source.initErr = agent.ErrStateNotReady
	initRun("declined", "", "WARN")
	probe("")
	source.initErr = nil
	initRun("next", "next", "INFO")
	probe("next")
}
