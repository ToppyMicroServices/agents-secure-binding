// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0

package llmruntime

import (
	"context"
	"errors"
	"time"
)

// KVSession is an exclusive, single-generation lease on a managed llama.cpp
// server. Only the trusted local controller should hold it. A copy still
// refers to the same lease and cannot affect a subsequent session.
type KVSession struct {
	lease *kvLease
}

// The runtime's slotMu orders admission, output release, fencing and handoff.
// No network I/O is done under that lock.
type kvLease struct {
	runtime   *managedServer
	lifetime  context.Context
	stop      func() bool
	work      chan struct{}
	cancel    context.CancelFunc
	used      bool
	uncertain bool
	purge     *purgeAttempt
}

type purgeAttempt struct {
	done chan struct{}
	err  error
}

// BeginKVSession reserves the private slot for one accepted operation.
// Bind ctx to the lifetime of that ASB session. Cancellation starts cleanup.
// Call Close to wait for confirmation, including after cancellation.
// A busy, fenced or unsupported runtime does not admit another operation.
func (g *ManagedGGUF) BeginKVSession(ctx context.Context) (*KVSession, error) {
	if g == nil || g.managedServer == nil || !g.llama {
		return nil, ErrInvalidConfig
	}
	if ctx == nil || ctx.Err() != nil {
		return nil, ErrInvalidRequest
	}
	g.slotMu.Lock()
	defer g.slotMu.Unlock()
	if g.active != nil && g.active.purge != nil && g.active.purge.err != nil {
		return nil, ErrKVUnconfirmed
	}
	if g.stopped() || g.active != nil {
		return nil, ErrProvider
	}
	l := &kvLease{runtime: g.managedServer, lifetime: ctx}
	g.active = l
	l.stop = context.AfterFunc(ctx, func() { _ = l.close() })
	return &KVSession{lease: l}, nil
}

// Generate runs at most once. It grants no authorization and requires the
// caller's normal ASB acceptance checks. A concurrent purge suppresses output.
func (s *KVSession) Generate(ctx context.Context, request Request) (Response, error) {
	if s == nil || s.lease == nil || ctx == nil || ctx.Err() != nil {
		return Response{}, ErrInvalidRequest
	}
	l := s.lease
	g := l.runtime
	g.slotMu.Lock()
	if g.stopped() || g.active != l || l.work != nil || l.purge != nil || l.lifetime.Err() != nil {
		g.slotMu.Unlock()
		return Response{}, ErrProvider
	}
	// Let a started request drain before erase. An HTTP disconnect alone
	// does not establish that llama.cpp stopped processing the request.
	generation, cancel := context.WithCancel(context.WithoutCancel(ctx))
	l.work = make(chan struct{})
	l.cancel = cancel
	g.slotMu.Unlock()
	stop := context.AfterFunc(ctx, func() { _ = l.close() })
	defer stop()
	defer cancel()
	response, err := g.generator.Generate(generation, request)
	g.slotMu.Lock()
	l.used = !errors.Is(err, ErrInvalidRequest)
	l.uncertain = errors.Is(err, ErrProvider)
	close(l.work)
	fenced := l.purge != nil || g.stopped() || ctx.Err() != nil || l.lifetime.Err() != nil
	g.slotMu.Unlock()
	if fenced || err != nil {
		if fenced {
			err = ErrProvider
		}
		return Response{}, errors.Join(err, l.close())
	}
	return response, nil
}

// Purge fences this session immediately and waits for verified logical
// erasure. Cancelling ctx stops the wait, not cleanup. A retry after a
// failed readback can only address the original, still quarantined slot.
func (s *KVSession) Purge(ctx context.Context) error {
	if s == nil || s.lease == nil || ctx == nil {
		return ErrInvalidRequest
	}
	attempt := s.lease.startPurge(true)
	select {
	case <-attempt.done:
		return attempt.err
	case <-ctx.Done():
		return errors.Join(ErrKVUnconfirmed, ctx.Err())
	}
}

// Close ends the session and waits for the same bounded cleanup as Purge.
func (s *KVSession) Close() error {
	if s == nil || s.lease == nil {
		return ErrInvalidRequest
	}
	return s.lease.close()
}

func (l *kvLease) close() error {
	attempt := l.startPurge(false)
	<-attempt.done
	return attempt.err
}

func (l *kvLease) startPurge(retry bool) *purgeAttempt {
	g := l.runtime
	g.slotMu.Lock()
	defer g.slotMu.Unlock()
	if a := l.purge; a != nil {
		if !retry || a.err == nil || g.stopped() || g.active != l || l.uncertain {
			return a
		}
	}
	l.stop()
	a := &purgeAttempt{done: make(chan struct{})}
	l.purge = a
	go l.cleanup(l.lifetime, a)
	return a
}

func (l *kvLease) cleanup(session context.Context, a *purgeAttempt) {
	// Cleanup survives session cancellation, but has a separate local bound.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(session), slotCheckTimeout)
	defer cancel()
	if l.work != nil {
		timer := time.NewTimer(time.Second)
		select {
		case <-l.work:
			timer.Stop()
		case <-timer.C:
			l.cancel()
			<-l.work
		}
	}
	g := l.runtime
	var err error
	if l.uncertain {
		// An interrupted generation may still be processing. llama.cpp
		// queues erase behind it. Never hand off this ambiguous slot.
		_, err = g.requestErase(ctx)
	} else {
		err = g.eraseSlot(ctx, l.used)
	}
	g.slotMu.Lock()
	defer g.slotMu.Unlock()
	// A delayed POST must never erase a subsequent owner's work.
	if errors.Is(err, errSlotReceipt) {
		l.uncertain = true
	}
	if l.uncertain || err != nil {
		a.err = ErrKVUnconfirmed
	} else {
		g.active = nil
	}
	close(a.done)
}
