// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0

package statemachine

import (
	"context"
	"testing"
	"testing/synctest"

	"github.com/stretchr/testify/require"
)

func TestSynchronousEarlyEventsAndFailure(t *testing.T) {
	sm := NewSynchronous(StateIdle)
	sm.AddTransition(Transition{From: StateIdle, Event: EventStart, To: StateRunning})
	sm.AddTransition(Transition{From: StateRunning, Event: EventStop, To: StateStopped})
	sm.SendEvent(EventStart)
	sm.SendEvent(EventStop)
	require.Equal(t, StateStopped, sm.GetState())
	sm.Reset(StateIdle)
	sm.SendEvent(EventPause)
	sm.SendEvent(EventStart)
	require.Equal(t, StateIdle, sm.GetState())
	require.ErrorContains(t, sm.Start(t.Context()), "invalid transition")
	sm.Reset(StateIdle)
	sm.SendEvent(EventStart)
	require.Equal(t, StateRunning, sm.GetState())
}

func TestSynchronousGeneration(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		sm := NewSynchronous(StateIdle)
		sm.AddTransition(Transition{From: StateIdle, Event: EventStart, To: StateRunning})
		sm.AddTransition(Transition{From: StateRunning, Event: EventStop, To: StateStopped})
		old, cancel := context.WithCancel(t.Context())
		defer cancel()
		exit := make(chan error, 1)
		go func() { exit <- sm.Start(old) }()
		synctest.Wait()
		sm.Reset(StateIdle)
		sm.SetAction(StateRunning, func(State) { sm.SendEvent(EventStop) })
		sm.SendEvent(EventStart)
		cancel()
		require.ErrorIs(t, <-exit, context.Canceled)
		synctest.Wait()
		require.Equal(t, StateStopped, sm.GetState())
	})
}
