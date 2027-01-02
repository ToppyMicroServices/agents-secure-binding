// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0

package cocos_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/ToppyMicroServices/agents-secure-binding/v2/agent/cvms"
	"github.com/ToppyMicroServices/agents-secure-binding/v2/agent/events"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const (
	checkSource   = "checking if algorithm should be downloaded automatically"
	waitForUpload = "algorithm automatic download not triggered, waiting for direct upload"
	runnerKind    = "runner"
	agentKind     = "agent"
	instance      = "vm-fixture"
	runID         = "calculation-fixture"
	nextID        = "calculation-next"
	stopPrefix    = "Method StopComputation took "
	valueA        = "private-amber-917"
	valueB        = "private-cobalt-624-longer-fixture"
	methodResult  = "Method Result completed"
	methodState   = "Method State completed"
	runnerStart   = "computation-runner started on /run/agents-secure-binding/runner.sock"
	shutdown      = "Received signal, shutting down..."
	notice        = "fixed synthetic notice"
	algoPrefix    = "Method Algo took "
	elapsedSuffix = " to complete without errors"
)

type transcript struct {
	jobs                       int
	start, end                 time.Time
	records                    []*cvms.ClientStreamMessage
	agentOut, agentErr         []byte
	runnerOut, runnerErr       []byte
	forwarderOut, forwarderErr []byte
}

// Level and Text hold type and status for a lifecycle event.
type entry struct{ Kind, ID, Level, Text string }

const (
	waveJobs      = 16
	enduranceJobs = 448
)

func jobID(index int) string {
	switch index {
	case 0:
		return runID
	case 1:
		return nextID
	default:
		return fmt.Sprintf("calculation-%d", index+1)
	}
}

func expected(jobs int) []entry {
	want := []entry{
		{runnerKind, "", "INFO", runnerStart},
		{runnerKind, "", "ERROR", notice},
		{runnerKind, "", "INFO", shutdown},
		{agentKind, "", "INFO", "Detected confidential computing platform: 5"},
		{agentKind, "", "WARN", "failed to create Skopeo client"},
		{agentKind, "", "WARN", "No Confidential Computing platform detected (NoCC). Certificate provider remains nil; aTLS will not be available for computations."},
	}
	want = append(want, jobRecords(runID)...)
	last := runID
	for i := 1; i < jobs; i++ {
		want = append(want,
			entry{agentKind, last, "ERROR", "context canceled"},
			entry{agentKind, last, "INFO", stopPrefix + "<elapsed>" + elapsedSuffix},
			entry{agentKind, "", "INFO", "ingress-proxy stopped"},
			entry{agentKind, "", "DEBUG", methodState},
			entry{"agent-event", last, "Stopped", "Stopped"},
			entry{"stop", last, "", ""},
			entry{"state", last, "", "ReceivingManifest"},
			entry{runnerKind, "", "ERROR", notice},
		)
		last = jobID(i)
		want = append(want, jobRecords(last)...)
	}
	return append(want, entry{agentKind, last, "INFO", shutdown})
}

func initialization(id string) string {
	return "Method InitComputation for computation id " + id + " took "
}

func jobRecords(id string) []entry {
	return []entry{
		{agentKind, "", "DEBUG", "Received RunReq chunk"},
		{agentKind, "", "DEBUG", "Received RunReq chunk"},
		{agentKind, "", "INFO", "Received complete computation run request"},
		{agentKind, "", "INFO", "Starting computation execution"},
		{agentKind, "", "DEBUG", methodState},
		{agentKind, "", "INFO", "received computation manifest"},
		{agentKind, "", "INFO", "algorithm remote source NOT configured - will wait for direct upload"},
		{agentKind, "", "INFO", "KBS is NOT ENABLED"},
		{agentKind, id, "INFO", initialization(id) + "<elapsed>" + elapsedSuffix},
		{agentKind, id, "INFO", checkSource},
		{agentKind, id, "INFO", waitForUpload},
		{agentKind, id, "INFO", "agent service gRPC server listening at /run/agents-secure-binding/agent.sock without TLS"},
		{agentKind, id, "INFO", "ingress-proxy listening at 0.0.0.0:7002 with mTLS for synthetic (" + id + ")"},
		{agentKind, id, "INFO", algoPrefix + "<elapsed>" + elapsedSuffix},
		{agentKind, id, "DEBUG", methodState},
		{agentKind, id, "DEBUG", methodState},
		{agentKind, id, "INFO", methodResult},
		{"agent-event", id, "ReceivingAlgorithm", "InProgress"},
		{"agent-event", id, "Running", "Starting"},
		{"agent-event", id, "Running", "InProgress"},
		{"agent-event", id, "Running", "Completed"},
		{"agent-event", id, "ConsumingResults", "Ready"},
		{"agent-event", id, "Complete", "Completed"},
		{"computation-runner-event", id, "AlgorithmRun", "Warning"},
		{"run", id, "", ""},
		{"state", id, "", "ConsumingResults"},
		{"state", id, "", "Complete"},
	}
}

// Match local JSON and the stderr mirror to the received log BEFORE
// normalizing the duration slots. Keep the ID even for pre-run notices.
type copies struct{ out, err []string }

func compact(raw []byte) string {
	var b bytes.Buffer
	if json.Compact(&b, raw) != nil {
		return ""
	}
	return b.String()
}

func (c *copies) add(l *cvms.AgentLog) error {
	b, err := protojson.Marshal(&events.EventsLogs{Message: &events.EventsLogs_AgentLog{AgentLog: &events.AgentLog{
		Message: l.Message, Level: l.Level, Timestamp: l.Timestamp, ComputationId: l.ComputationId,
	}}})
	if err != nil {
		return err
	}
	c.out = append(c.out, compact(b))
	c.err = append(c.err, fmt.Sprintf("INFO logging message message=%q", l.Message))
	return nil
}

func same(a, b []string) bool {
	slices.Sort(a)
	slices.Sort(b)
	return slices.Equal(a, b)
}

func (s transcript) matches(c copies, out, stderr []byte) bool {
	const layout = "2006/01/02 15:04:05"
	var actual copies
	for line := range bytes.SplitSeq(bytes.TrimSuffix(out, []byte("\n")), []byte("\n")) {
		actual.out = append(actual.out, compact(line))
	}
	for line := range strings.SplitSeq(strings.TrimSuffix(string(stderr), "\n"), "\n") {
		if len(line) <= len(layout) || line[len(layout)] != ' ' {
			return false
		}
		stamp, err := time.Parse(layout, line[:len(layout)])
		if err != nil || stamp.Format(layout) != line[:len(layout)] || stamp.Before(s.start.Truncate(time.Second)) || stamp.After(s.end) {
			return false
		}
		actual.err = append(actual.err, line[len(layout)+1:])
	}
	return bytes.HasSuffix(out, []byte("\n")) && bytes.HasSuffix(stderr, []byte("\n")) && same(actual.out, c.out) && same(actual.err, c.err)
}

func (s transcript) forwarderOK() bool {
	lines := bytes.Split(s.forwarderOut, []byte("\n"))
	if len(s.forwarderErr) != 0 || len(lines) != 3 || len(lines[2]) != 0 {
		return false
	}
	for i, msg := range []string{"log-forwarder started on /run/agents-secure-binding/log.sock", shutdown} {
		var record struct {
			Time time.Time `json:"time"`
		}
		if json.Unmarshal(lines[i], &record) != nil || record.Time.Before(s.start) || record.Time.After(s.end) {
			return false
		}
		want := fmt.Sprintf(`{"time":%q,"level":"INFO","msg":%q}`, record.Time.UTC().Format(time.RFC3339Nano), msg)
		if string(lines[i]) != want {
			return false
		}
	}
	return true
}

func (s transcript) valid(t *timestamppb.Timestamp) bool {
	return t.CheckValid() == nil && !t.AsTime().Before(s.start) && !t.AsTime().After(s.end)
}

// Reconstruct every protobuf, including the timestamp, to reject unknown fields.
func (s transcript) check() ([]byte, error) {
	var agent, runner copies
	var got []entry
	for _, m := range s.records {
		var full cvms.ClientStreamMessage
		var e entry
		switch v := m.GetMessage().(type) {
		case *cvms.ClientStreamMessage_AgentLog:
			l := v.AgentLog
			if !s.valid(l.GetTimestamp()) {
				return nil, errors.New("bad log clock")
			}
			full.Message = &cvms.ClientStreamMessage_AgentLog{AgentLog: &cvms.AgentLog{
				Level: l.Level, Message: l.Message, ComputationId: l.ComputationId, Timestamp: timestamppb.New(l.Timestamp.AsTime()),
			}}
			e = entry{agentKind, l.ComputationId, l.Level, l.Message}
			local := &agent
			if l.Message == runnerStart || l.Message == notice || (l.Message == shutdown && l.ComputationId == "") {
				e.Kind = runnerKind
				local = &runner
			}
			if err := local.add(l); err != nil {
				return nil, err
			}
			for _, prefix := range []string{initialization(l.ComputationId), algoPrefix, stopPrefix} {
				if strings.HasPrefix(l.Message, prefix) {
					slot := strings.TrimSuffix(strings.TrimPrefix(l.Message, prefix), elapsedSuffix)
					d, err := time.ParseDuration(slot)
					if err != nil || d < 0 || d > s.end.Sub(s.start) || l.Message != prefix+d.String()+elapsedSuffix {
						return nil, errors.New("bad elapsed slot")
					}
					e.Text = prefix + "<elapsed>" + elapsedSuffix
				}
			}
		case *cvms.ClientStreamMessage_AgentEvent:
			a := v.AgentEvent
			if !s.valid(a.GetTimestamp()) {
				return nil, errors.New("bad event clock")
			}
			full.Message = &cvms.ClientStreamMessage_AgentEvent{AgentEvent: &cvms.AgentEvent{
				Timestamp: timestamppb.New(a.Timestamp.AsTime()), ComputationId: a.ComputationId, Originator: a.Originator, EventType: a.EventType, Status: a.Status,
			}}
			e = entry{a.Originator + "-event", a.ComputationId, a.EventType, a.Status}
		case *cvms.ClientStreamMessage_RunRes:
			full.Message = &cvms.ClientStreamMessage_RunRes{RunRes: &cvms.RunResponse{ComputationId: v.RunRes.GetComputationId()}}
			e = entry{"run", v.RunRes.GetComputationId(), "", ""}
		case *cvms.ClientStreamMessage_StopComputationRes:
			full.Message = &cvms.ClientStreamMessage_StopComputationRes{
				StopComputationRes: &cvms.StopComputationResponse{ComputationId: v.StopComputationRes.GetComputationId()},
			}
			e = entry{"stop", v.StopComputationRes.GetComputationId(), "", ""}
		case *cvms.ClientStreamMessage_AgentStateRes:
			full.Message = &cvms.ClientStreamMessage_AgentStateRes{AgentStateRes: &cvms.AgentStateRes{Id: v.AgentStateRes.GetId(), State: v.AgentStateRes.GetState()}}
			e = entry{"state", v.AgentStateRes.GetId(), "", v.AgentStateRes.GetState()}
		default:
			return nil, errors.New("unexpected CVMS record")
		}
		if !proto.Equal(m, &full) {
			return nil, errors.New("extra or changed envelope field")
		}
		got = append(got, e)
	}
	want := expected(s.jobs)
	if len(got) != len(want) {
		return nil, errors.New("record count")
	}
	var unbound []int
	for i, w := range want {
		j := slices.Index(got[i:], w)
		if j < 0 && (w.Text == checkSource || w.Text == waitForUpload) {
			// Still fail. Check the remaining records and all local mirrors
			// before attributing a mismatch solely to pre-upload ID binding.
			missingID := w
			missingID.ID = ""
			j = slices.Index(got[i:], missingID)
			if j >= 0 {
				unbound = append(unbound, i)
			}
		}
		if j < 0 {
			return nil, fmt.Errorf("missing or changed record %d", i)
		}
		got[i], got[i+j] = got[i+j], got[i]
	}
	if !s.matches(agent, s.agentOut, s.agentErr) {
		return nil, errors.New("agent stdout/stderr mismatch")
	}
	if !s.matches(runner, s.runnerOut, s.runnerErr) {
		return nil, errors.New("runner stdout/stderr mismatch")
	}
	if !s.forwarderOK() {
		return nil, errors.New("forwarder stdout/stderr mismatch")
	}
	if len(unbound) != 0 {
		return nil, fmt.Errorf("only unbound setup IDs at records %v", unbound)
	}
	// Compare the actual normalized producer logs across guests. The two
	// forwarder-local lines have already matched their exact templates.
	// Events and control replies are checked in full above, never folded
	// into an ordinary log fingerprint.
	var logs []entry
	for _, record := range got {
		if record.Kind == runnerKind || record.Kind == agentKind {
			logs = append(logs, record)
		}
	}
	return json.Marshal(logs)
}
