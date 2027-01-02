// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"slices"
	"sync"
	"testing"
	"time"

	agentlogger "github.com/ToppyMicroServices/agents-secure-binding/integrations/cocos/internal/logger"
	"github.com/ToppyMicroServices/agents-secure-binding/v2/agent"
	"github.com/ToppyMicroServices/agents-secure-binding/v2/agent/cvms"
	"github.com/ToppyMicroServices/agents-secure-binding/v2/agent/events"
	logpb "github.com/ToppyMicroServices/agents-secure-binding/v2/agent/log"
)

type testSender struct {
	seen      []string
	failEvent bool
}

func (s *testSender) SendLog(_ context.Context, l *logpb.LogEntry) error {
	s.seen = append(s.seen, l.Message)
	return nil
}

func (s *testSender) SendEvent(_ context.Context, e *logpb.EventEntry) error {
	s.seen = append(s.seen, e.EventType)
	if s.failEvent {
		return errors.New("synthetic event failure")
	}
	return nil
}

func (s *testSender) Close() error { return nil }

func newTestOutput(t *testing.T) *diagnostics {
	t.Helper()
	queue := make(chan *cvms.ClientStreamMessage, 1)
	svc, err := events.New(svcName, queue)
	if err != nil {
		t.Fatal(err)
	}
	return &diagnostics{Handler: agentlogger.NewProtoHandler(io.Discard, nil, queue), events: svc, queue: queue}
}

func TestAgentDrain(t *testing.T) {
	for _, fail := range []bool{false, true} {
		d := newTestOutput(t)
		logger := slog.New(d).WithGroup("fixture")
		sender := &testSender{failEvent: fail}
		sent := make(chan bool, 1)
		go func() { sent <- sendDiagnostics(t.Context(), sender, d.queue) }()
		logger.Info("normal")
		d.SendEvent("fixture", "status", "ok", nil)
		stopped := make(chan error, 1)
		// An ordinary error before shutdown is retained, even if its text
		// matches the cancellation reported by the lifecycle callback.
		logger.Error(context.Canceled.Error())
		cancel := func() {
			logger.Error(context.Canceled.Error())
			d.SendEvent("fixture", "late", "ok", nil)
			stopped <- context.Canceled
		}
		if d.shutdown(cancel, stopped, sent, time.Second) == fail ||
			!slices.Equal(sender.seen, []string{"normal", "status", context.Canceled.Error(), "Received signal, shutting down..."}) {
			t.Fatal("incorrect delivery order or outcome")
		}
		// Both late producer types must be safe after the cutoff.
		logger.Info("late")
		d.SendEvent("fixture", "late", "ok", nil)
	}
}

func TestAgentFullQueueDeadline(t *testing.T) {
	d := newTestOutput(t)
	logger := slog.New(d)
	logger.Info("fill queue")
	sent := make(chan bool, 1)
	stopped := make(chan error, 1)
	stopped <- context.Canceled
	if d.shutdown(func() {}, stopped, sent, 20*time.Millisecond) {
		t.Fatal("reported success with blocked shutdown log")
	}
	// Release the blocked producer after the deadline.
	sender := new(testSender)
	sent <- sendDiagnostics(t.Context(), sender, d.queue)
	if len(sender.seen) != 2 {
		t.Fatal("missing queued records")
	}
}

func TestAgentCutoffConcurrentProducers(t *testing.T) {
	d := newTestOutput(t)
	logger := slog.New(d)
	sender := new(testSender)
	sent := make(chan bool, 1)
	go func() { sent <- sendDiagnostics(t.Context(), sender, d.queue) }()
	var group sync.WaitGroup
	for range 10 {
		group.Go(func() {
			logger.WithGroup("fixture").Info("log")
			d.SendEvent("fixture", "status", "ok", nil)
		})
	}
	stopped := make(chan error, 1)
	stopped <- context.Canceled
	ok := d.shutdown(func() {}, stopped, sent, time.Second)
	group.Wait()
	if !ok || !slices.Contains(sender.seen, "Received signal, shutting down...") {
		t.Fatal("lost shutdown control")
	}
}

// Force both orders of the ReceivingAlgorithm action and the logging
// middleware's successful WithGroup, without relying on goroutine scheduling.
func TestSetupDiagnosticID(t *testing.T) {
	const current = "current"
	for _, tc := range []struct{ name, initial string }{
		{"action first", ""},
		{"middleware first", current},
		{"action first with previous binding", "previous"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := newTestOutput(t)
			logger := slog.New(d)
			if tc.initial != "" {
				logger = logger.WithGroup(tc.initial)
			}
			next := func() *cvms.ClientStreamMessage {
				t.Helper()
				if len(d.queue) != 1 {
					t.Fatal("expected one diagnostic")
				}
				return <-d.queue
			}
			log := func(message, id string) {
				t.Helper()
				logger.Info(message)
				got := next().GetAgentLog()
				if got.GetMessage() != message || got.GetComputationId() != id {
					t.Errorf("%s has ID %q, want %q", message, got.GetComputationId(), id)
				}
			}
			event := func(id, name, status string) {
				t.Helper()
				d.SendEvent(id, name, status, nil)
				got := next().GetAgentEvent()
				if got.GetComputationId() != id || got.GetEventType() != name || got.GetStatus() != status {
					t.Fatal("lifecycle event changed")
				}
			}
			log("before action", tc.initial)
			event(current, agent.ReceivingAlgorithm.String(), agent.InProgress.String())
			log("checking if algorithm should be downloaded automatically", current)
			log("algorithm automatic download not triggered, waiting for direct upload", current)
			if tc.initial != current {
				logger = logger.WithGroup(current)
			}
			event("other", agent.Running.String(), agent.InProgress.String())
			event("other", agent.ReceivingAlgorithm.String(), agent.Completed.String())
			event("", agent.ReceivingAlgorithm.String(), agent.InProgress.String())
			log("after action", current)
		})
	}
}
