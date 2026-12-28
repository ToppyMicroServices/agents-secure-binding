// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"context"
	"io"
	"log/slog"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ToppyMicroServices/agents-secure-binding/v2/agent/events/mocks"
	"github.com/ToppyMicroServices/agents-secure-binding/v2/agent/statemachine"
	runnermocks "github.com/ToppyMicroServices/agents-secure-binding/v2/pkg/clients/grpc/runner/mocks"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/emptypb"
)

// Hold the new loop off CPU until after the first requests. State, transitions,
// actions, the service and its Stop implementation are real.
type delayedStart struct {
	statemachine.StateMachine
	release <-chan struct{}
}

func (s delayedStart) Start(ctx context.Context) error {
	select {
	case <-s.release:
		return s.StateMachine.Start(ctx)
	case <-ctx.Done():
		return ctx.Err()
	}
}

func TestStopReadyBeforeReceiverRuns(t *testing.T) {
	t.Chdir(t.TempDir())
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		runner := new(runnermocks.Client)
		runner.On("Stop", mock.Anything, mock.Anything).Return(&emptypb.Empty{}, nil).Once()
		events := new(mocks.Service)
		events.On("SendEvent", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return()
		svc := New(ctx, slog.New(slog.DiscardHandler), events, nil, runner, 0).(*agentService)
		require.Equal(t, ReceivingManifest.String(), svc.State())
		require.NoError(t, svc.InitComputation(ctx, Computation{ID: oldComputationID}))
		synctest.Wait()
		require.Equal(t, ReceivingAlgorithm.String(), svc.State())
		release := make(chan struct{})
		defer close(release)
		svc.sm = delayedStart{StateMachine: svc.sm, release: release}
		require.NoError(t, svc.StopComputation(ctx))
		require.Equal(t, ReceivingManifest.String(), svc.State())
		program := []byte("fixture")
		next := Computation{
			ID:        "next",
			Algorithm: Algorithm{Hash: AlgorithmCommitment(normalizedAlgorithmType(""), nil, program, nil)},
			Datasets:  []Dataset{{Filename: "fixture.csv"}},
		}
		require.NoError(t, svc.InitComputation(ctx, next))
		require.Equal(t, ReceivingAlgorithm.String(), svc.State())
		require.ErrorIs(t, svc.InitComputation(ctx, next), ErrStateNotReady)
		require.NoError(t, svc.Algo(ctx, Algorithm{Algorithm: program}))
		require.Equal(t, ReceivingData.String(), svc.State())
		synctest.Wait()
		events.AssertNumberOfCalls(t, "SendEvent", 4)
		for _, id := range []string{oldComputationID, next.ID} {
			events.AssertCalled(t, "SendEvent", id, ReceivingAlgorithm.String(), InProgress.String(), mock.Anything)
		}
		events.AssertCalled(t, "SendEvent", oldComputationID, "Stopped", "Stopped", mock.Anything)
		events.AssertCalled(t, "SendEvent", next.ID, ReceivingData.String(), InProgress.String(), mock.Anything)
	})
}

// An admitted old-ID diagnostic must finish before the caller may clear that ID.
type heldCancellation struct {
	slog.Handler
	entered chan struct{}
	release chan struct{}
	calls   int
}

func (h *heldCancellation) Handle(_ context.Context, r slog.Record) error {
	if r.Message == context.Canceled.Error() {
		h.calls++
		if h.calls == 1 {
			close(h.entered)
			<-h.release
		}
	}
	return nil
}

func TestStopJoinsOldDiagnostic(t *testing.T) {
	t.Run("release", func(t *testing.T) { checkStopDiagnostic(t, false) })
	t.Run("deadline_then_retry", func(t *testing.T) { checkStopDiagnostic(t, true) })
}

func checkStopDiagnostic(t *testing.T, timeout bool) {
	t.Helper()
	t.Chdir(t.TempDir())
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		h := &heldCancellation{Handler: slog.NewTextHandler(io.Discard, nil), entered: make(chan struct{}), release: make(chan struct{})}
		runner := new(runnermocks.Client)
		runner.On("Stop", mock.Anything, mock.Anything).Return(&emptypb.Empty{}, nil)
		events := new(mocks.Service)
		events.On("SendEvent", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return()
		svc := New(ctx, slog.New(h), events, nil, runner, 0).(*agentService)
		require.NoError(t, svc.InitComputation(ctx, Computation{ID: oldComputationID}))
		synctest.Wait()
		stopCtx, end := context.WithTimeout(ctx, 2*time.Second)
		defer end()
		result := make(chan error, 1)
		go func() { result <- svc.StopComputation(stopCtx) }()
		<-h.entered
		// Advance the virtual clock past both historical startup sleeps.
		time.Sleep(time.Second)
		synctest.Wait()
		if timeout {
			err := <-result
			close(h.release)
			require.ErrorIs(t, err, context.DeadlineExceeded)
			require.Equal(t, oldComputationID, svc.computation.ID)
			require.ErrorIs(t, svc.InitComputation(ctx, Computation{ID: "next"}), ErrStateNotReady)
			require.ErrorIs(t, svc.Algo(ctx, Algorithm{}), ErrStateNotReady)
			require.NoError(t, svc.StopComputation(ctx))
		} else {
			early := len(result) != 0
			close(h.release)
			require.NoError(t, <-result)
			require.False(t, early, "returned success before old cancellation was logged")
		}
		require.Equal(t, 1, h.calls)
		require.Equal(t, ReceivingManifest.String(), svc.State())
		events.AssertNumberOfCalls(t, "SendEvent", 2)
		events.AssertCalled(t, "SendEvent", oldComputationID, "Stopped", "Stopped", mock.Anything)
	})
}

func TestStopDoesNotRestartCanceledParent(t *testing.T) {
	t.Chdir(t.TempDir())
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	runner := new(runnermocks.Client)
	runner.On("Stop", mock.Anything, mock.Anything).Return(&emptypb.Empty{}, nil).Once()
	events := new(mocks.Service)
	events.On("SendEvent", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return()
	svc := New(ctx, slog.New(slog.DiscardHandler), events, nil, runner, 0).(*agentService)
	require.NoError(t, svc.InitComputation(ctx, Computation{ID: oldComputationID}))
	cancel()
	require.ErrorIs(t, svc.StopComputation(t.Context()), context.Canceled)
	require.ErrorIs(t, svc.InitComputation(t.Context(), Computation{ID: "next"}), ErrStateNotReady)
	require.Equal(t, oldComputationID, svc.computation.ID)
	events.AssertNotCalled(t, "SendEvent", oldComputationID, "Stopped", "Stopped", mock.Anything)
}

func TestFirstManifestOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		events := new(mocks.Service)
		events.On("SendEvent", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return()
		svc := New(ctx, slog.New(slog.DiscardHandler), events, nil, nil, 0).(*agentService)
		results := make(chan error, 2)
		for _, id := range []string{"first", "second"} {
			go func() { results <- svc.InitComputation(ctx, Computation{ID: id}) }()
		}
		synctest.Wait()
		require.ElementsMatch(t, []error{nil, ErrStateNotReady}, []error{<-results, <-results})
		require.Equal(t, ReceivingAlgorithm.String(), svc.State())
		events.AssertNumberOfCalls(t, "SendEvent", 1)
		events.AssertCalled(t, "SendEvent", svc.computation.ID, ReceivingAlgorithm.String(), InProgress.String(), mock.Anything)
	})
}
