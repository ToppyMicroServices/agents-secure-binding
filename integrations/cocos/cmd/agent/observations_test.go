// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"testing"
	"time"

	agentlogger "github.com/ToppyMicroServices/agents-secure-binding/integrations/cocos/internal/logger"
	"github.com/ToppyMicroServices/agents-secure-binding/v2/agent"
	"github.com/ToppyMicroServices/agents-secure-binding/v2/agent/cvms"
	"github.com/ToppyMicroServices/agents-secure-binding/v2/agent/events"
	"github.com/prometheus/client_golang/prometheus"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

type readFixture struct {
	agent.Service
	state string
	data  []byte
	err   error
}

func (f readFixture) State() string                          { return f.state }
func (f readFixture) Result(context.Context) ([]byte, error) { return f.data, f.err }

func TestReadDiagnostics(t *testing.T) {
	const id = "synthetic-job"
	for _, f := range []readFixture{
		{state: "Complete", data: []byte("synthetic application result")},
		{state: "Failed", err: errors.New("synthetic worker error")},
	} {
		t.Run(f.state, func(t *testing.T) {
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
			checkReadMetrics(t, registry)
		})
	}
}

func checkReadMetrics(t *testing.T, registry *prometheus.Registry) {
	t.Helper()
	families, err := registry.Gather()
	if err != nil || len(families) != 2 {
		t.Fatal("expected both method metric families")
	}
	for _, family := range families {
		want := map[string]bool{"state": true, "result": true}
		for _, metric := range family.GetMetric() {
			labels := metric.GetLabel()
			if len(labels) != 1 || labels[0].GetName() != "method" || !want[labels[0].GetValue()] {
				t.Fatal("unexpected metric label")
			}
			delete(want, labels[0].GetValue())
			switch family.GetName() {
			case "agent_api_request_count":
				if metric.GetCounter().GetValue() != 1 {
					t.Fatal("unexpected read count")
				}
			case "agent_api_request_latency_microseconds":
				if metric.GetSummary().GetSampleCount() != 1 {
					t.Fatal("unexpected latency count")
				}
			default:
				t.Fatal("unexpected metric family")
			}
		}
		if len(want) != 0 {
			t.Fatal("missing read metric")
		}
	}
}
