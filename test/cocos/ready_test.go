// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0

package cocos_test

import (
	"fmt"
	"os/exec"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ToppyMicroServices/agents-secure-binding/v2/agent"
	"github.com/ToppyMicroServices/agents-secure-binding/v2/agent/cvms"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type capture struct {
	input   chan *cvms.ClientStreamMessage
	records []*cvms.ClientStreamMessage
	limit   int
	ready   int
	longest time.Duration
}

const deadlineReason = "deadline"

const handoff = 20 * time.Second

func (c *capture) collect(until func(*cvms.ClientStreamMessage) bool) string {
	deadline := time.Now().Add(handoff)
	timeout := time.NewTimer(handoff)
	defer timeout.Stop()
	for {
		select {
		case msg, ok := <-c.input:
			if !ok {
				return "closed"
			}
			c.records = append(c.records, msg)
			if len(c.records) > c.limit {
				return "overflow"
			}
			if !time.Now().Before(deadline) {
				return deadlineReason
			}
			if until(msg) {
				return ""
			}
		case <-timeout.C:
			return deadlineReason
		}
	}
}

func (c *capture) wait(t *testing.T, until func(*cvms.ClientStreamMessage) bool) {
	t.Helper()
	if reason := c.collect(until); reason != "" {
		t.Fatal("CVMS handoff " + reason)
	}
}

// Observe delivery on the actual stream. Never substitute a state query
// for a missed notification. Full proto and peer checks follow shutdown.
func (c *capture) waitReady(id string) string {
	start := time.Now()
	var current bool
	reason := c.collect(func(m *cvms.ClientStreamMessage) bool {
		a := m.GetAgentEvent()
		if a.GetStatus() != "Ready" {
			return false
		}
		current = a.ComputationId == id && a.Originator == agentKind && a.EventType == "ConsumingResults"
		return true
	})
	if reason != "" {
		return reason
	}
	if !current {
		return "mismatch"
	}
	c.ready++
	c.longest = max(c.longest, time.Since(start))
	return ""
}

// Emit only fixed counters from the failed job, never an ID, raw message,
// error, ledger contents or result. Count actual notifications, not intent.
func progress(records []*cvms.ClientStreamMessage, id string) string {
	var start, running, completed, failed, warning int
	for _, msg := range records {
		a := msg.GetAgentEvent()
		if a.GetComputationId() != id {
			continue
		}
		switch {
		case a.Originator == "computation-runner" && a.EventType == "AlgorithmRun" && a.Status == "Warning":
			warning++
		case a.Originator == agentKind && a.EventType == "Running":
			switch a.Status {
			case "Starting":
				start++
			case "InProgress":
				running++
			case "Completed":
				completed++
			case "Failed":
				failed++
			}
		}
	}
	return fmt.Sprintf("starting=%d running=%d completed=%d failed=%d warnings=%d", start, running, completed, failed, warning)
}

// Used only by the test receiver after the handoff has already failed.
// Do not forward the consumer's private bytes or status message to the host.
func failedReadClass(data []byte, err error) string {
	if err == nil {
		return "readable"
	}
	if len(data) != 0 {
		return "partial"
	}
	st := status.Convert(err)
	if st.Code() != codes.Unknown {
		return "rpc"
	}
	const execution = "algorithm execution error: "
	switch msg := st.Message(); {
	case msg == execution+exec.ErrWaitDelay.Error():
		return "pipe-wait"
	case msg == agent.ErrResultsNotReady.Error():
		return "not-ready"
	case strings.HasPrefix(msg, execution+"exit status "), strings.HasPrefix(msg, execution+"signal: "):
		return "worker-exit"
	case strings.HasPrefix(msg, execution):
		return "execution"
	case strings.HasPrefix(msg, "failed to zip results: "):
		return "archive"
	default:
		return "other"
	}
}

func TestFailedReadClass(t *testing.T) {
	const prefix = "algorithm execution error: "
	for _, tc := range []struct{ message, want string }{
		{prefix + exec.ErrWaitDelay.Error(), "pipe-wait"},
		{prefix + exec.ErrWaitDelay.Error() + valueA, "execution"},
		{prefix + "exit status 1", "worker-exit"},
		{prefix + "signal: killed", "worker-exit"},
		{agent.ErrResultsNotReady.Error(), "not-ready"},
		{"failed to zip results: " + valueB, "archive"},
		{valueA, "other"},
	} {
		require.Equal(t, tc.want, failedReadClass(nil, status.Error(codes.Unknown, tc.message)))
	}
	require.Equal(t, "readable", failedReadClass([]byte(valueA), nil))
	require.Equal(t, "partial", failedReadClass([]byte(valueB), status.Error(codes.Internal, valueB)))
	require.Equal(t, "rpc", failedReadClass(nil, status.Error(codes.Unavailable, valueA)))
}

func TestReadyHandoff(t *testing.T) {
	for _, tc := range []struct {
		name, id, origin, event, reason string
	}{
		{"accepted", runID, agentKind, "ConsumingResults", ""},
		{"wrong computation", nextID, agentKind, "ConsumingResults", "mismatch"},
		{"wrong producer", runID, runnerKind, "ConsumingResults", "mismatch"},
		{"wrong state", runID, agentKind, "Running", "mismatch"},
		{"missing", "", "", "", deadlineReason},
		{"excess", runID, agentKind, "ConsumingResults", "overflow"},
		{"closed", "", "", "", "closed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c := capture{input: make(chan *cvms.ClientStreamMessage, 2), limit: 1}
				if tc.reason == "overflow" {
					c.input <- &cvms.ClientStreamMessage{}
				}
				if tc.reason == "closed" {
					close(c.input)
				}
				if tc.id != "" {
					c.input <- &cvms.ClientStreamMessage{Message: &cvms.ClientStreamMessage_AgentEvent{AgentEvent: &cvms.AgentEvent{
						ComputationId: tc.id, Originator: tc.origin, EventType: tc.event, Status: "Ready",
					}}}
				}
				start := time.Now()
				require.Equal(t, tc.reason, c.waitReady(runID))
				require.Equal(t, tc.reason == "", c.ready == 1)
				if tc.reason == deadlineReason {
					require.Equal(t, handoff, time.Since(start))
				}
			})
		})
	}
}
