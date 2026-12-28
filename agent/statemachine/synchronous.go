// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0

package statemachine

import "context"

type lifetime struct {
	done chan struct{}
	err  error
}

type synchronous struct {
	stateTable
	live *lifetime
}

// NewSynchronous applies each transition before SendEvent returns, even if
// Start hasn't been scheduled. Actions still run asynchronously. Start waits
// for cancellation, reset or the first invalid transition. Reset is required
// before sending more events after a failure.
func NewSynchronous(initial State) StateMachine {
	return &synchronous{
		stateTable: newTable(initial),
		live:       &lifetime{done: make(chan struct{})},
	}
}

func (l *lifetime) finishLocked(err error) {
	if l.err == nil {
		l.err = err
		close(l.done)
	}
}

func (sm *synchronous) SendEvent(event Event) {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	if sm.live.err == nil {
		if err := sm.applyLocked(event); err != nil {
			sm.live.finishLocked(err)
		}
	}
}

func (sm *synchronous) Start(ctx context.Context) error {
	sm.mu.Lock()
	l := sm.live
	sm.mu.Unlock()
	select {
	case <-ctx.Done():
		sm.mu.Lock()
		l.finishLocked(ctx.Err())
		sm.mu.Unlock()
	case <-l.done:
	}
	return l.err
}

func (sm *synchronous) Reset(initial State) {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	sm.live.finishLocked(context.Canceled)
	sm.live = &lifetime{done: make(chan struct{})}
	sm.currentState = initial
}
