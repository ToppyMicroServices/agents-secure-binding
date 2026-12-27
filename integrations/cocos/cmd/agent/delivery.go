// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/ToppyMicroServices/agents-secure-binding/v2/agent/cvms"
	"github.com/ToppyMicroServices/agents-secure-binding/v2/agent/events"
	logpb "github.com/ToppyMicroServices/agents-secure-binding/v2/agent/log"
	logclient "github.com/ToppyMicroServices/agents-secure-binding/v2/pkg/clients/grpc/log"
)

// The agent has background callbacks that can outlive Process. Serialize both
// admission paths with the cutoff. The sender never needs this lock.
type diagnostics struct {
	slog.Handler
	events events.Service
	queue  chan *cvms.ClientStreamMessage
	mu     sync.Mutex
	closed bool
}

func (d *diagnostics) Handle(ctx context.Context, r slog.Record) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return context.Canceled
	}
	return d.Handler.Handle(ctx, r)
}

func (d *diagnostics) WithGroup(name string) slog.Handler {
	d.mu.Lock()
	defer d.mu.Unlock()
	// The proto handler sets the computation ID on the shared handler.
	d.Handler.WithGroup(name)
	return d
}

func (d *diagnostics) SendEvent(id, event, status string, details json.RawMessage) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.closed {
		d.events.SendEvent(id, event, status, details)
	}
}

func (d *diagnostics) shutdown(logger *slog.Logger, stopped <-chan error, sent <-chan bool, grace time.Duration) bool {
	timer := time.NewTimer(grace)
	defer timer.Stop()
	done := make(chan bool, 1)
	go func() {
		err := <-stopped
		logger.Info("Received signal, shutting down...")
		d.mu.Lock()
		d.closed = true
		close(d.queue)
		d.mu.Unlock()
		delivered := <-sent
		done <- delivered && (err == nil || errors.Is(err, context.Canceled))
	}()
	select {
	case ok := <-done:
		return ok
	case <-timer.C:
		return false
	}
}

func sendDiagnostics(ctx context.Context, client logclient.Client, queue <-chan *cvms.ClientStreamMessage) bool {
	ok := client != nil
	for msg := range queue {
		if ctx.Err() != nil {
			return false
		}
		if client == nil {
			continue
		}
		var err error
		failure := "failed to send log"
		switch m := msg.Message.(type) {
		case *cvms.ClientStreamMessage_AgentLog:
			l := m.AgentLog
			err = client.SendLog(ctx, &logpb.LogEntry{
				Message: l.Message, ComputationId: l.ComputationId, Level: l.Level, Timestamp: l.Timestamp,
			})
		case *cvms.ClientStreamMessage_AgentEvent:
			failure = "failed to send event"
			e := m.AgentEvent
			err = client.SendEvent(ctx, &logpb.EventEntry{
				EventType: e.EventType, Timestamp: e.Timestamp, ComputationId: e.ComputationId,
				Details: e.Details, Originator: e.Originator, Status: e.Status,
			})
		default:
			ok = false
			continue
		}
		if err != nil {
			ok = false
			// Never log a transport error through the same queue.
			slog.Error(failure, "service", svcName)
		}
	}
	return ok
}
