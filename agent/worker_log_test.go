// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ToppyMicroServices/agents-secure-binding/v2/agent/algorithm/docker"
	"github.com/ToppyMicroServices/agents-secure-binding/v2/agent/events/mocks"
	pb "github.com/ToppyMicroServices/agents-secure-binding/v2/agent/runner"
	"github.com/ToppyMicroServices/agents-secure-binding/v2/agent/runner/service"
	smmocks "github.com/ToppyMicroServices/agents-secure-binding/v2/agent/statemachine/mocks"
	"github.com/ToppyMicroServices/agents-secure-binding/v2/pkg/clients/grpc/runner"
	"github.com/stretchr/testify/require"
)

type localRunner struct {
	runner.Client
	service *service.RunnerService
}

func (r localRunner) Run(ctx context.Context, req *pb.RunRequest) (*pb.RunResponse, error) {
	return r.service.Run(ctx, req)
}

// Use the disabled algorithm. No container or worker is started.
func TestO09WorkerLogBoundary(t *testing.T) {
	t.Chdir(t.TempDir())
	require.NoError(t, os.WriteFile("algo", []byte("unused"), 0o600))
	synctest.Test(t, func(t *testing.T) {
		var out bytes.Buffer
		logger := slog.New(slog.NewJSONHandler(&out, nil))
		events := new(mocks.Service)
		for _, status := range []string{Starting.String(), InProgress.String(), Failed.String()} {
			events.EXPECT().SendEvent("fixture", Running.String(), status, json.RawMessage{}).Return().Once()
		}
		sm := &smmocks.StateMachine{}
		sm.On("SendEvent", RunFailed).Return().Once()
		sm.On("GetState").Return(Failed).Twice()
		svc := newTestAgentService(sm, events)
		svc.logger = logger
		svc.computation = Computation{ID: "fixture", ResultConsumers: []ResultConsumer{{}}}
		svc.algoType = "docker"
		svc.runnerClient = localRunner{service: service.New(logger, events)}
		now := time.Now().Format(time.RFC3339Nano)
		svc.runComputation(Running)
		data, err := svc.Result(t.Context())
		require.ErrorIs(t, err, ErrUndeclaredConsumer)
		require.Zero(t, len(data))
		data, err = svc.Result(IndexToContext(t.Context(), 0))
		require.EqualError(t, err, docker.ErrDockerAlgorithmDisabled.Error())
		require.Zero(t, len(data))
		sm.AssertExpectations(t)
		events.AssertExpectations(t)
		want := fmt.Sprintf(`{"time":%q,"level":"ERROR","msg":"computation failed"}
{"time":%q,"level":"WARN","msg":"failed to run computation"}
`, now, now)
		if out.String() != want {
			t.Fatalf("unexpected worker diagnostics (response copies=%d)",
				bytes.Count(out.Bytes(), []byte(docker.ErrDockerAlgorithmDisabled.Error())))
		}
	})
}
