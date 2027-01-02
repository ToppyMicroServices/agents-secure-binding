// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0

//go:build !cocos_vm

package cocos_test

import (
	"testing"

	"github.com/ToppyMicroServices/agents-secure-binding/v2/agent/cvms"
	"github.com/stretchr/testify/require"
)

// The failed job may share a stream with a completed predecessor. Check
// the host-visible diagnostic without starting any guest services.
func TestReadyFailureCounters(t *testing.T) {
	stream := synthetic(t, 2)
	c := capture{input: make(chan *cvms.ClientStreamMessage, len(stream.records)), limit: len(stream.records)}
	for _, msg := range stream.records {
		a := msg.GetAgentEvent()
		if a == nil || (a.EventType != "Running" && a.EventType != "AlgorithmRun") {
			continue
		}
		if a.ComputationId == nextID && a.Status == "Completed" {
			a.Status = "Failed"
			a.Details = []byte(valueA)
		}
		c.input <- msg
	}
	c.wait(t, func(m *cvms.ClientStreamMessage) bool {
		return m.GetAgentEvent().GetComputationId() == nextID && m.GetAgentEvent().GetStatus() == "Warning"
	})
	require.Equal(t, "starting=1 running=1 completed=0 failed=1 warnings=1", progress(c.records, nextID))
	require.Equal(t, "starting=1 running=1 completed=1 failed=0 warnings=1", progress(c.records, runID))
	require.Equal(t, "starting=0 running=0 completed=0 failed=0 warnings=0", progress(c.records, valueB))
}
