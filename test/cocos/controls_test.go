// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0

package cocos_test

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ToppyMicroServices/agents-secure-binding/v2/agent/cvms"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// Exercise the checker without a VM. These are parser controls only.
func control(t *testing.T, unbound ...int) transcript {
	t.Helper()
	return synthetic(t, 1, unbound...)
}

func synthetic(t *testing.T, jobs int, unbound ...int) transcript {
	t.Helper()
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	stamp := timestamppb.New(now)
	c := transcript{jobs: jobs, start: now.Add(-time.Second), end: now.Add(time.Second)}
	for i, v := range expected(jobs) {
		if slices.Contains(unbound, i) {
			v.ID = ""
		}
		m := &cvms.ClientStreamMessage{}
		switch v.Kind {
		case "stop":
			m.Message = &cvms.ClientStreamMessage_StopComputationRes{StopComputationRes: &cvms.StopComputationResponse{ComputationId: v.ID}}
		case "run":
			m.Message = &cvms.ClientStreamMessage_RunRes{RunRes: &cvms.RunResponse{ComputationId: v.ID}}
		case "state":
			m.Message = &cvms.ClientStreamMessage_AgentStateRes{AgentStateRes: &cvms.AgentStateRes{Id: v.ID, State: v.Text}}
		case "agent", runnerKind:
			l := &cvms.AgentLog{Timestamp: stamp, Message: strings.ReplaceAll(v.Text, "<elapsed>", "12ms"), Level: v.Level, ComputationId: v.ID}
			m.Message = &cvms.ClientStreamMessage_AgentLog{AgentLog: l}
			var local copies
			require.NoError(t, local.add(l))
			out, stderr := &c.agentOut, &c.agentErr
			if v.Kind == runnerKind {
				out, stderr = &c.runnerOut, &c.runnerErr
			}
			*out = append(*out, local.out[0]+"\n"...)
			*stderr = append(*stderr, "2026/01/02 03:04:05 "+local.err[0]+"\n"...)
		default:
			m.Message = &cvms.ClientStreamMessage_AgentEvent{AgentEvent: &cvms.AgentEvent{
				Timestamp: stamp, ComputationId: v.ID, EventType: v.Level, Status: v.Text, Originator: strings.TrimSuffix(v.Kind, "-event"),
			}}
		}
		c.records = append(c.records, m)
	}
	c.forwarderOut = []byte(`{"time":"2026-01-02T03:04:05Z","level":"INFO","msg":"log-forwarder started on /run/agents-secure-binding/log.sock"}
{"time":"2026-01-02T03:04:05Z","level":"INFO","msg":"Received signal, shutting down..."}
`)
	return c
}

func TestTranscriptControls(t *testing.T) {
	c := control(t)
	b, err := c.check()
	require.NoError(t, err)
	require.Contains(t, string(b), notice)
	require.NotContains(t, string(b), "ConsumingResults")
	require.NotContains(t, string(b), "AlgorithmRun")
	slices.Reverse(c.records)
	again, err := c.check()
	require.NoError(t, err)
	require.Equal(t, b, again)
	for name, change := range map[string]func(*transcript){
		"lost":                    func(c *transcript) { c.records = c.records[1:] },
		"extra":                   func(c *transcript) { c.records = append(c.records, c.records[0]) },
		"replaced with duplicate": func(c *transcript) { c.records[1] = c.records[0] },
		"changed ID":              func(c *transcript) { c.records[1].GetAgentLog().ComputationId = runID },
		"raw result":              func(c *transcript) { c.records[1].GetAgentLog().Message = valueA },
		"result digest": func(c *transcript) {
			c.records[1].GetAgentLog().Message = fmt.Sprintf("%x", sha256.Sum256([]byte(valueB)))
		},
		"event detail": func(c *transcript) { c.records[24].GetAgentEvent().Details = []byte("unexpected") },
		"unknown timestamp field": func(c *transcript) {
			c.records[24].GetAgentEvent().Timestamp.ProtoReflect().SetUnknown([]byte{0x18, 1})
		},
		"unexpected JSON":    func(c *transcript) { c.agentOut = bytes.Replace(c.agentOut, []byte("{"), []byte(`{"other":null,`), 1) },
		"missing mirror":     func(c *transcript) { c.runnerErr = nil },
		"forwarder output":   func(c *transcript) { c.forwarderErr = []byte("unexpected") },
		"clock substitution": func(c *transcript) { c.records[1].GetAgentLog().Timestamp = timestamppb.New(c.end.Add(time.Second)) },
	} {
		t.Run(name, func(t *testing.T) {
			x := control(t)
			change(&x)
			_, err := x.check()
			require.Error(t, err)
		})
	}
}

func TestUnboundSetupID(t *testing.T) {
	for _, indices := range [][]int{{15}, {16}, {15, 16}} {
		t.Run(fmt.Sprint(indices), func(t *testing.T) {
			x := control(t, indices...)
			logs, err := x.check()
			require.Nil(t, logs)
			require.EqualError(t, err, fmt.Sprintf("only unbound setup IDs at records %v", indices))
		})
	}
	t.Run("local discrepancy", func(t *testing.T) {
		x := control(t)
		x.records[15].GetAgentLog().ComputationId = ""
		_, err := x.check()
		require.EqualError(t, err, "agent stdout/stderr mismatch")
	})
	t.Run("extra diagnostic", func(t *testing.T) {
		x := control(t, 15)
		x.forwarderErr = []byte("unexpected")
		_, err := x.check()
		require.EqualError(t, err, "forwarder stdout/stderr mismatch")
	})
}

func TestConsecutiveTranscripts(t *testing.T) {
	c := synthetic(t, 2)
	require.Len(t, c.records, 69)
	good, err := c.check()
	require.NoError(t, err)
	require.Contains(t, string(good), nextID)
	slices.Reverse(c.records)
	reversed, err := c.check()
	require.NoError(t, err)
	require.Equal(t, good, reversed)
	for name, change := range map[string]func(*cvms.ClientStreamMessage) bool{
		"wrong cancellation ID": func(m *cvms.ClientStreamMessage) bool {
			if x := m.GetAgentLog(); x.GetMessage() == "context canceled" {
				x.ComputationId = nextID
				return true
			}
			return false
		},
		"stop error": func(m *cvms.ClientStreamMessage) bool {
			if x := m.GetStopComputationRes(); x != nil {
				x.Message = "not stopped"
				return true
			}
			return false
		},
		"wrong job": func(m *cvms.ClientStreamMessage) bool {
			if x := m.GetAgentEvent(); x.GetComputationId() == nextID {
				x.ComputationId = runID
				return true
			}
			return false
		},
		"stale setup ID": func(m *cvms.ClientStreamMessage) bool {
			if x := m.GetAgentLog(); x.GetComputationId() == nextID && x.Message == checkSource {
				x.ComputationId = runID
				return true
			}
			return false
		},
		"second result": func(m *cvms.ClientStreamMessage) bool {
			if x := m.GetAgentLog(); x.GetComputationId() == nextID && x.Message == methodResult {
				x.Message = valueB
				return true
			}
			return false
		},
	} {
		t.Run(name, func(t *testing.T) {
			x := synthetic(t, 2)
			require.True(t, slices.ContainsFunc(x.records, change))
			_, err := x.check()
			require.Error(t, err)
		})
	}
}

func TestLoadTranscript(t *testing.T) {
	checkBatch(t, waveJobs)
}

func TestEnduranceTranscript(t *testing.T) {
	checkBatch(t, enduranceJobs)
}

func checkBatch(t *testing.T, jobs int) {
	t.Helper()
	c := synthetic(t, jobs)
	require.Len(t, c.records, 35*jobs-1)
	_, err := c.check()
	require.NoError(t, err)
	// A real but stale Ready must not stand in for the final job.
	for _, m := range c.records {
		if a := m.GetAgentEvent(); a.GetComputationId() == jobID(jobs-1) && a.Status == "Ready" {
			a.ComputationId = nextID
			_, err = c.check()
			require.Error(t, err)
			return
		}
	}
	t.Fatal("missing last Ready")
}
