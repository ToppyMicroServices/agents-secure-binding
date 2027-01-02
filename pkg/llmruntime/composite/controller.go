// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0

package composite

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ToppyMicroServices/agents-secure-binding/v2/pkg/atls/identitypolicy"
	"github.com/ToppyMicroServices/agents-secure-binding/v2/pkg/clients"
	"github.com/ToppyMicroServices/agents-secure-binding/v2/pkg/llmruntime"
	"github.com/ToppyMicroServices/agents-secure-binding/v2/pkg/production"
)

// Lease is supplied by the measured guest's platform integration. It must
// keep the allocation exclusive and immutable until Close, synchronously
// fence the device and cancel Lifetime on any loss of assurance. Acquire
// reads the live authenticated path under its invalidation lock and returns
// the unlock function. Never implement it by echoing the challenge.
type Lease struct {
	Evidence Evidence
	Lifetime context.Context
	Acquire  func(context.Context) (Path, func(), error)
	Close    func() error
	// Required for llama.cpp. Replaces Close after an uncertain erase.
	// Persist the isolation decision and drain without allowing reuse.
	Quarantine func() error
}

// Config comes from trusted local policy. Pin must obtain independent
// signed appraisals of the actual serving endpoint and protected GPU path.
// All trust sources must remain current for the duration of an attempt.
type Config struct {
	Verifier production.Profile
	Policy   Policy
	Worker   llmruntime.ManagedModelConfig
	Pin      func(context.Context, Challenge) (Lease, error)
}

// Attempt is a single inference on a dedicated mTLS connection. Copies
// share the same one-shot state. No reusable permit or output is exported.
type Attempt struct{ state *attempt }

type attempt struct {
	cfg             Config
	conn            *tls.Conn
	request         llmruntime.Request
	action          []byte
	binding         identitypolicy.Binding
	start, deadline time.Time
	used            atomic.Bool
	llama           bool
}

func randomID() string {
	var b [32]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// Begin selects the extension locally on an already accepted server-side
// mTLS 1.3 connection. The verifier supplies all expected identities.
func Begin(cfg Config, ch *Channel, request llmruntime.Request) (*Attempt, error) {
	return begin(cfg, ch, request, false)
}

func begin(cfg Config, ch *Channel, request llmruntime.Request, llama bool) (*Attempt, error) {
	p := cfg.Policy
	v := cfg.Verifier.IdentityPolicy
	e := v.Expected
	if !p.valid() || cfg.Pin == nil || ch == nil || ch.state == nil || ch.state.endpoint != p.EndpointKey || cfg.Worker.Device != "cuda" ||
		cfg.Worker.Bundle.ManifestCID != "" || !digestID.MatchString(cfg.Worker.Bundle.ManifestSHA256) ||
		(!llama && !digestID.MatchString(cfg.Worker.PythonSHA256)) ||
		!textOK(request.Input, 128<<10) || (request.System != "" && !textOK(request.System, 64<<10)) ||
		v.Mode != identitypolicy.ModeRequired || !v.Require.L3 || !v.Require.L4 || !v.Require.L5 || !v.Require.L6 ||
		!name(e.Service) || !name(e.Agent) || !name(e.TaskID) || !name(e.Tenant) || !name(e.CapabilityRef) {
		return nil, ErrDenied
	}
	cfg.Policy.CPUAuthority = bytes.Clone(p.CPUAuthority)
	cfg.Policy.GPUAuthority = bytes.Clone(p.GPUAuthority)
	if cfg.Verifier.Now == nil {
		cfg.Verifier.Now = time.Now
	}
	now := cfg.Verifier.Now()
	timeout := cfg.Worker.RequestTimeout
	if timeout == 0 {
		timeout = 20 * time.Second
	}
	if now.IsZero() || timeout <= 0 || timeout > 10*time.Minute {
		return nil, ErrDenied
	}
	body, err := json.Marshal(request)
	if err != nil {
		return nil, ErrDenied
	}
	action, err := json.Marshal(struct {
		Profile, Revision, Operation, Service, Tenant, Agent, Task, Capability string
		Endpoint, DeviceKey, Runtime, Python, Model, Input                     string
		Llama                                                                  *llamaTarget `json:",omitempty"`
	}{
		ProfileID, p.Revision, "generate", e.Service, e.Tenant, e.Agent, e.TaskID, e.CapabilityRef,
		p.EndpointKey, p.GPUKey, p.Runtime, cfg.Worker.PythonSHA256, cfg.Worker.Bundle.ManifestSHA256, digest(body),
		launchTarget(cfg, llama),
	})
	if err != nil {
		return nil, ErrDenied
	}
	if !now.Before(ch.state.expires) || !ch.state.claimed.CompareAndSwap(false, true) {
		return nil, ErrDenied
	}
	a := &attempt{cfg: cfg, conn: ch.state.conn, request: request, action: action, start: now, deadline: earliest(now.Add(timeout), ch.state.expires), llama: llama}
	a.binding, err = a.derive(randomID())
	if err != nil {
		return nil, ErrDenied
	}
	return &Attempt{state: a}, nil
}

// Challenge returns the exact action and verifier nonce for production v1.
// The peer must compare the action to its intent before signing.
func (a *Attempt) Challenge() ([]byte, string) {
	return bytes.Clone(a.state.action), a.state.binding.Nonce
}

func (a *attempt) derive(nonce string) (identitypolicy.Binding, error) {
	s := a.conn.ConnectionState()
	if s.Version != tls.VersionTLS13 || !s.HandshakeComplete || len(s.PeerCertificates) == 0 ||
		len(s.VerifiedChains) == 0 || len(s.VerifiedChains[0]) == 0 ||
		!s.VerifiedChains[0][0].Equal(s.PeerCertificates[0]) {
		return identitypolicy.Binding{}, ErrDenied
	}
	return production.BindingFromTLS(&s, s.PeerCertificates[0], a.action, nonce)
}

// Execute consumes the attempt, authenticates the caller and, only on
// success, writes a single JSON response on the original TLS connection.
// This dedicated connection must have no other readers or writers. A
// failed write may have been partial. Never redispatch on an uncertain result.
func (a *Attempt) Execute(ctx context.Context, req production.VerifyRequest) error {
	return a.execute(ctx, req, launch)
}

type launcher func(context.Context, llmruntime.ManagedModelConfig) (*worker, error)

func (a *Attempt) execute(parent context.Context, req production.VerifyRequest, start launcher) (result error) {
	if a == nil || a.state == nil || !a.state.used.CompareAndSwap(false, true) {
		return ErrDenied
	}
	s := a.state
	defer func() { s.request = llmruntime.Request{} }()
	now := s.cfg.Verifier.Now()
	if parent == nil || parent.Err() != nil || now.Before(s.start) || !now.Before(s.deadline) {
		_ = s.conn.NetConn().Close()
		return ErrDenied
	}
	ctx, cancel := context.WithDeadline(parent, s.deadline)
	defer cancel()
	// EOF, extra input and TLS errors all retire this dedicated channel.
	done := make(chan struct{})
	go func() {
		defer close(done)
		var b [1]byte
		_, _ = s.conn.Read(b[:])
		cancel()
	}()
	defer func() {
		_ = s.conn.NetConn().Close()
		<-done
	}()
	req.ExpectedBinding = s.binding
	identity, refresh, err := s.cfg.Verifier.VerifyForExecution(ctx, req)
	if err != nil {
		return ErrDenied
	}
	limit := earliest(s.deadline, identity.GrantExpiresAt, identity.SessionBindingExpiresAt, identity.AttestationExpiresAt)
	ctxRun, stop := context.WithDeadline(ctx, limit)
	defer stop()
	if s.llama {
		start = launchLlama
	}
	w, err := start(ctxRun, s.cfg.Worker)
	if err != nil {
		if err == ErrCleanup {
			return ErrCleanup
		}
		return ErrDenied
	}
	var lease Lease
	defer func() {
		if result != nil {
			stop()
		}
		workerErr := w.stop()
		if workerErr == ErrCleanup || (workerErr != nil && result == nil) {
			result = ErrCleanup
		}
		closeLease := lease.Close
		if s.llama && result == ErrCleanup {
			closeLease = lease.Quarantine
		}
		if closeLease != nil && closeLease() != nil {
			result = ErrCleanup
		}
	}()
	cfg := s.cfg
	if w.pid <= 0 {
		return ErrDenied
	}
	work := Execution{
		WorkerPID: w.pid, Device: cfg.Policy.Device, Generation: randomID(), Runtime: cfg.Policy.Runtime,
		Model: cfg.Worker.Bundle.ManifestSHA256, Python: cfg.Worker.PythonSHA256,
	}
	if s.llama {
		work.Server = cfg.Worker.ServerSHA256
	}
	ready, err := w.read("ready", work)
	if err != nil || ctxRun.Err() != nil || (s.llama && w.ready() != nil) {
		return ErrDenied
	}
	work.Context = ready.Context
	record, err := json.Marshal(struct {
		Profile, Grant, Audience, Result string
		Binding                          identitypolicy.Binding
	}{
		ProfileID, clients.IdentityGrantHash(req.GrantJWT), cfg.Verifier.GrantAuthority.ExpectedAudience,
		req.Attestation.ResultID, s.binding,
	})
	if err != nil {
		return ErrDenied
	}
	q := Challenge{Attempt: digest(record), Work: work}
	lease, err = cfg.Pin(ctxRun, q)
	if err != nil || lease.Lifetime == nil || lease.Close == nil || lease.Acquire == nil || (s.llama && lease.Quarantine == nil) {
		return ErrDenied
	}
	go func() {
		select {
		case <-lease.Lifetime.Done():
			stop()
		case <-ctxRun.Done():
		}
	}()
	e := lease.Evidence
	e.CPUSignature = bytes.Clone(e.CPUSignature)
	e.GPUSignature = bytes.Clone(e.GPUSignature)
	if !e.verify(cfg.Policy, q, cfg.Verifier.Now()) || lease.Lifetime.Done() == nil {
		return ErrDenied
	}
	limit = earliest(limit, time.Unix(e.CPU.Expires, 0), time.Unix(e.GPU.Expires, 0),
		time.Unix(e.CPU.Issued, 0).Add(cfg.Policy.MaxAge), time.Unix(e.GPU.Issued, 0).Add(cfg.Policy.MaxAge))
	if t, ok := lease.Lifetime.Deadline(); ok {
		limit = earliest(limit, t)
	}
	if t, ok := ctxRun.Deadline(); ok {
		limit = earliest(limit, t)
	}
	ctxUse, finish := context.WithDeadline(ctxRun, limit)
	defer finish()
	stopWorker := context.AfterFunc(ctxUse, stop)
	defer stopWorker()
	run := execution{a: s, worker: w, lease: lease, refresh: refresh, limit: limit, last: now, evidence: e, challenge: q}
	if s.llama {
		return run.inferLlama(ctxUse)
	}
	return run.infer(ctxUse)
}

func earliest(t time.Time, others ...time.Time) time.Time {
	for _, other := range others {
		if other.Before(t) {
			t = other
		}
	}
	return t
}

type execution struct {
	mu          sync.Mutex
	a           *attempt
	worker      *worker
	lease       Lease
	refresh     func(context.Context) error
	limit, last time.Time
	evidence    Evidence
	challenge   Challenge
}

func (r *execution) guard(ctx context.Context, use func() error) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if ctx.Err() != nil || r.lease.Lifetime.Err() != nil || r.refresh(ctx) != nil {
		return ErrDenied
	}
	path, unlock, err := r.lease.Acquire(ctx)
	if err != nil || unlock == nil {
		return ErrDenied
	}
	defer unlock()
	b, err := r.a.derive(r.a.binding.Nonce)
	now := r.a.cfg.Verifier.Now()
	if err != nil || b != r.a.binding || now.Before(r.last) || !now.Before(r.limit) ||
		path != r.evidence.CPU.Path || !r.evidence.verify(r.a.cfg.Policy, r.challenge, now) ||
		ctx.Err() != nil || r.lease.Lifetime.Err() != nil {
		return ErrDenied
	}
	r.last = now
	return use()
}

func (r *execution) infer(ctx context.Context) error {
	messages := make([]message, 0, 2)
	if r.a.request.System != "" {
		messages = append(messages, message{"system", r.a.request.System})
	}
	messages = append(messages, message{"user", r.a.request.Input})
	var response llmruntime.Response
	for _, step := range []struct {
		op, stage string
		input     []message
	}{
		{"feed", "loaded", messages},
		{"submit", "transfer", nil},
		{"transfer", "generate", nil},
		{"generate", stageDone, nil},
		{"release", "released", nil},
	} {
		if err := r.guard(ctx, func() error {
			return r.worker.send(command{Op: step.op, Until: r.limit.UnixMilli(), Messages: step.input})
		}); err != nil {
			return ErrDenied
		}
		result, err := r.worker.read(step.stage, r.challenge.Work)
		if err != nil {
			return ErrDenied
		}
		if step.stage == stageDone {
			response.Text = result.Text
		}
	}
	return r.release(ctx, response)
}

func (r *execution) release(ctx context.Context, response llmruntime.Response) error {
	return r.guard(ctx, func() error {
		if r.a.conn.SetWriteDeadline(r.limit) != nil {
			return ErrDenied
		}
		interrupt := context.AfterFunc(ctx, func() { _ = r.a.conn.NetConn().Close() })
		defer interrupt()
		if json.NewEncoder(r.a.conn).Encode(response) != nil {
			return ErrDenied
		}
		return nil
	})
}
