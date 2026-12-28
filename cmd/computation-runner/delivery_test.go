// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"testing"
	"testing/synctest"

	"github.com/ToppyMicroServices/agents-secure-binding/v2/agent/algorithm/logging"
	"github.com/ToppyMicroServices/agents-secure-binding/v2/agent/cvms"
	"github.com/ToppyMicroServices/agents-secure-binding/v2/agent/events"
	logpb "github.com/ToppyMicroServices/agents-secure-binding/v2/agent/log"
	agentlogger "github.com/ToppyMicroServices/agents-secure-binding/v2/internal/logger"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

type collector struct {
	records []proto.Message
	reply   chan error
}

func (c *collector) Close() error { return nil }

func (c *collector) SendLog(_ context.Context, entry *logpb.LogEntry) error {
	c.records = append(c.records, entry)
	return nil
}

func (c *collector) SendEvent(ctx context.Context, entry *logpb.EventEntry) error {
	c.records = append(c.records, entry)
	select {
	case err := <-c.reply:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

func TestRunnerDiagnosticDelivery(t *testing.T) {
	for _, outcome := range []string{"accepted", "failed", "canceled"} {
		t.Run(outcome, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				queue := make(chan *cvms.ClientStreamMessage, 2)
				svc, err := events.New(svcName, queue)
				require.NoError(t, err)
				logger := slog.New(agentlogger.NewProtoHandler(io.Discard, nil, queue))
				w := logging.Stderr{Logger: logger, EventSvc: svc, CmpID: "fixture"}
				client := &collector{reply: make(chan error, 1)}
				done := make(chan bool, 1)
				go func() { done <- sendDiagnostics(ctx, client, queue) }()
				stamp := timestamppb.Now()
				n, err := w.Write([]byte("notice"))
				require.NoError(t, err)
				require.Equal(t, 6, n)
				logger.Info("shutdown")
				close(queue)
				synctest.Wait()
				// The copy finished, but the drain still owes the warning
				// response and the shutdown log queued behind it.
				require.Len(t, done, 0)
				require.Len(t, client.records, 2)
				require.True(t, proto.Equal(client.records[0], &logpb.LogEntry{Message: "notice", Level: "ERROR", Timestamp: stamp}))
				require.True(t, proto.Equal(client.records[1], &logpb.EventEntry{
					EventType: "AlgorithmRun", ComputationId: "fixture", Originator: svcName, Status: "Warning", Timestamp: stamp,
				}))
				switch outcome {
				case "failed":
					client.reply <- errors.New("synthetic transport error")
				case "canceled":
					cancel()
				default:
					client.reply <- nil
				}
				require.Equal(t, outcome == "accepted", <-done)
				if outcome != "canceled" {
					require.Len(t, client.records, 3)
					require.True(t, proto.Equal(client.records[2], &logpb.LogEntry{Message: "shutdown", Level: "INFO", Timestamp: stamp}))
				}
			})
		})
	}
}

func TestRunnerDiagnosticRejectsMissingClientOrUnknownRecord(t *testing.T) {
	queue := make(chan *cvms.ClientStreamMessage, 1)
	queue <- &cvms.ClientStreamMessage{}
	close(queue)
	require.False(t, sendDiagnostics(t.Context(), &collector{}, queue))
	require.False(t, sendDiagnostics(t.Context(), nil, queue))
}
