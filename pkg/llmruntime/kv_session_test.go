// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0

package llmruntime

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

const (
	chatPath     = "/v1/chat/completions"
	chatResult   = `{"choices":[{"index":0,"message":{"role":"assistant","content":"private result"}}]}`
	pristineSlot = `[{"id":0,"is_processing":false}]`
	loadedSlot   = `[{"id":0,"is_processing":false,"n_prompt_tokens":17,"id_task":1}]`
	clearedSlot  = `[{"id":0,"is_processing":false,"n_prompt_tokens":0,"id_task":1}]`
	validReceipt = `{"id_slot":0,"n_erased":17}`
	emptyReceipt = `{"id_slot":0,"n_erased":0}`
)

type slotStep struct {
	path   string
	body   string
	status int
	media  string
	wait   func(context.Context)
}

func statusStep(body string) slotStep { return slotStep{path: "/slots", body: body} }
func eraseStep(body string) slotStep  { return slotStep{path: "/slots/0?action=erase", body: body} }
func generateStep() slotStep          { return slotStep{path: chatPath, body: chatResult} }

type slotTransport struct {
	t     *testing.T
	mu    sync.Mutex
	steps []slotStep
}

func (f *slotTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	f.mu.Lock()
	if len(f.steps) == 0 {
		f.mu.Unlock()
		f.t.Errorf("unexpected slot request %s", req.URL.RequestURI())
		return nil, errors.New("unexpected request")
	}
	step := f.steps[0]
	f.steps = f.steps[1:]
	f.mu.Unlock()
	method := http.MethodPost
	if step.path == "/slots" {
		method = http.MethodGet
	}
	if req.Method != method || req.URL.RequestURI() != step.path || req.URL.Host != "asb-managed.invalid" || req.Header.Get("Authorization") != "" {
		f.t.Errorf("unexpected target %s %s, want %s %s", req.Method, req.URL.RequestURI(), method, step.path)
	}
	if req.Body != nil {
		defer req.Body.Close()
		if step.path != chatPath && req.Body != http.NoBody {
			f.t.Error("unexpected slot body")
		}
	}
	if step.wait != nil {
		step.wait(req.Context())
	}
	if req.Context().Err() != nil {
		return nil, req.Context().Err()
	}
	if step.status == 0 {
		step.status = http.StatusOK
	}
	if step.media == "" {
		step.media = "application/json; charset=utf-8"
	}
	return &http.Response{StatusCode: step.status, Header: http.Header{"Content-Type": []string{step.media}}, Body: io.NopCloser(strings.NewReader(step.body)), Request: req}, nil
}

func slotRuntime(t *testing.T, steps ...slotStep) *ManagedGGUF {
	t.Helper()
	transport := &slotTransport{t: t, steps: steps}
	t.Cleanup(func() {
		transport.mu.Lock()
		defer transport.mu.Unlock()
		if len(transport.steps) != 0 {
			t.Errorf("missing %d slot calls", len(transport.steps))
		}
	})
	generator := &openAICompatible{
		model:    managedModelAlias,
		endpoint: &url.URL{Scheme: "http", Host: "asb-managed.invalid", Path: chatPath},
		client:   &http.Client{Transport: transport, Timeout: 2 * time.Second},
	}
	return &ManagedGGUF{managedServer: &managedServer{llama: true, generator: generator}}
}

func openSlot(t *testing.T, g *ManagedGGUF) *KVSession {
	t.Helper()
	s, err := g.BeginKVSession(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestKVScopeAndStaleSession(t *testing.T) {
	ctx := t.Context()
	g := slotRuntime(t,
		statusStep(pristineSlot), eraseStep(emptyReceipt), statusStep(pristineSlot),
		generateStep(), statusStep(loadedSlot), eraseStep(validReceipt), statusStep(clearedSlot),
		generateStep(), statusStep(loadedSlot), eraseStep(validReceipt), statusStep(clearedSlot))
	if err := g.checkSlot(ctx); err != nil {
		t.Fatal(err)
	}
	input := Request{Input: "local fixture"}
	otherHandle := *g
	first := openSlot(t, g)
	alias := *first
	if _, err := first.Generate(ctx, input); err != nil {
		t.Fatal(err)
	}
	if _, err := first.Generate(ctx, input); err == nil {
		t.Fatal("session admitted a second generation")
	}
	if _, err := otherHandle.Generate(ctx, input); err == nil {
		t.Fatal("overlapping admission")
	}
	if err := first.Purge(ctx); err != nil {
		t.Fatal(err)
	}
	next := openSlot(t, g)
	if _, err := next.Generate(ctx, input); err != nil {
		t.Fatal(err)
	}
	if err := alias.Purge(ctx); err != nil {
		t.Fatal(err)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := alias.Generate(ctx, input); err == nil {
		t.Fatal("old lease reopened")
	}
	if err := next.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestKVProbeRequiresOneIdlePrivateSlot(t *testing.T) {
	for _, raw := range []string{
		"[]", `[{"id":1,"is_processing":false}]`,
		`[{"id":0,"is_processing":false},{"id":1,"is_processing":false}]`,
		`[{"id":0,"is_processing":true}]`, `[{"id":0}]`,
		`[{"id":0,"is_processing":false,"id_task":1}]`,
	} {
		g := slotRuntime(t, statusStep(raw))
		if !errors.Is(g.checkSlot(t.Context()), ErrKVUnconfirmed) {
			t.Fatalf("accepted %q", raw)
		}
	}
	other := &ManagedGGUF{}
	if _, err := other.BeginKVSession(t.Context()); !errors.Is(err, ErrInvalidConfig) {
		t.Fatal("non-llama slot admitted")
	}
}

func TestKVRejectsInvalidErase(t *testing.T) {
	for name, raw := range map[string]string{
		"foreign":       `{"id_slot":1,"n_erased":17}`,
		"missing-id":    `{"n_erased":17}`,
		"missing-count": `{"id_slot":0}`,
		"null":          `{"id_slot":0,"n_erased":null}`,
		"negative":      `{"id_slot":0,"n_erased":-1}`,
		"fractional":    `{"id_slot":0,"n_erased":17.0}`,
		"wrong-count":   emptyReceipt,
		"duplicate":     `{"id_slot":9,"id_slot":0,"n_erased":17}`,
		"status-only":   `{"success":true}`,
		"case":          `{"ID_SLOT":0,"n_erased":17}`,
		"extra":         `{"id_slot":0,"n_erased":17,"prompt":"PRIVATE"}`,
		"trailing":      validReceipt + " {}",
		"oversize":      validReceipt + strings.Repeat(" ", maxSlotResponse),
		"encoding":      validReceipt + string([]byte{0xff}),
		"media":         validReceipt, "http": "PRIVATE", "accepted": validReceipt,
	} {
		t.Run(name, func(t *testing.T) {
			ack := eraseStep(raw)
			switch name {
			case "http":
				ack.status = http.StatusServiceUnavailable
			case "accepted":
				ack.status = http.StatusAccepted
			case "media":
				ack.media = "text/plain"
			}
			g := slotRuntime(t, generateStep(), statusStep(loadedSlot), ack)
			out, err := g.Generate(t.Context(), Request{Input: "fixture"})
			if !errors.Is(err, ErrKVUnconfirmed) || out.Text != "" || strings.Contains(err.Error(), "PRIVATE") {
				t.Fatalf("failed erase leaked a result or provider detail: %v", err)
			}
			if _, err := g.BeginKVSession(t.Context()); !errors.Is(err, ErrKVUnconfirmed) {
				t.Fatal("unconfirmed slot was not quarantined")
			}
		})
	}
}

func TestKVRequiresReadback(t *testing.T) {
	for name, raw := range map[string]string{
		"not-empty": loadedSlot, "missing-count": pristineSlot,
		"busy":         `[{"id":0,"is_processing":true,"n_prompt_tokens":0}]`,
		"missing-id":   `[{"is_processing":false,"n_prompt_tokens":0}]`,
		"duplicate":    `[{"id":0,"is_processing":false,"n_prompt_tokens":17,"n_prompt_tokens":0}]`,
		"unknown-slot": `[{"id":1,"is_processing":false,"n_prompt_tokens":0}]`,
	} {
		t.Run(name, func(t *testing.T) {
			g := slotRuntime(t, generateStep(), statusStep(loadedSlot), eraseStep(validReceipt), statusStep(raw))
			r, err := g.Generate(t.Context(), Request{Input: "fixture"})
			if !errors.Is(err, ErrKVUnconfirmed) || r.Text != "" {
				t.Fatal("unconfirmed result released")
			}
		})
	}
}

func TestKVRetryFailedReadback(t *testing.T) {
	ctx := t.Context()
	g := slotRuntime(t, generateStep(), statusStep(loadedSlot), eraseStep(validReceipt), statusStep(loadedSlot),
		statusStep(clearedSlot), eraseStep(emptyReceipt), statusStep(clearedSlot))
	s := openSlot(t, g)
	if _, err := s.Generate(ctx, Request{Input: "fixture"}); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(s.Close(), ErrKVUnconfirmed) {
		t.Fatal("premature completion")
	}
	if _, err := g.BeginKVSession(ctx); err == nil {
		t.Fatal("slot reassigned during pending purge")
	}
	if err := s.Purge(ctx); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestKVPurgeDuringGeneration(t *testing.T) {
	ctx := t.Context()
	started, release := make(chan struct{}), make(chan struct{})
	chat := generateStep()
	chat.wait = func(c context.Context) {
		close(started)
		select {
		case <-release:
		case <-c.Done():
		}
	}
	g := slotRuntime(t, chat, statusStep(loadedSlot), eraseStep(validReceipt), statusStep(clearedSlot))
	s := openSlot(t, g)
	result := make(chan error, 1)
	go func() {
		output, err := s.Generate(ctx, Request{Input: "fixture"})
		if output.Text != "" {
			t.Error("released in-flight output after purge")
		}
		result <- err
	}()
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("generation not started")
	}
	wait, cancel := context.WithCancel(ctx)
	cancel()
	if err := s.Purge(wait); !errors.Is(err, ErrKVUnconfirmed) {
		t.Fatal("reported completion while the worker was active")
	}
	if _, err := g.BeginKVSession(ctx); err == nil {
		t.Fatal("admitted while draining")
	}
	close(release)
	if err := <-result; !errors.Is(err, ErrProvider) {
		t.Fatalf("in-flight generation: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestKVConcurrentPurgeAndCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	g := slotRuntime(t, generateStep(), statusStep(loadedSlot), eraseStep(validReceipt), statusStep(clearedSlot))
	s, err := g.BeginKVSession(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Generate(ctx, Request{Input: "fixture"}); err != nil {
		t.Fatal(err)
	}
	var group sync.WaitGroup
	for range 8 {
		group.Go(func() {
			if err := s.Purge(t.Context()); err != nil {
				t.Error(err)
			}
		})
	}
	cancel()
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	group.Wait()
}

func TestKVUnknownGenerationCannotBeReassigned(t *testing.T) {
	chat := generateStep()
	chat.status = http.StatusServiceUnavailable
	g := slotRuntime(t, chat, eraseStep(emptyReceipt))
	s := openSlot(t, g)
	if _, err := s.Generate(t.Context(), Request{Input: "fixture"}); !errors.Is(err, ErrKVUnconfirmed) {
		t.Fatalf("generation failure: %v", err)
	}
	if err := s.Purge(t.Context()); !errors.Is(err, ErrKVUnconfirmed) {
		t.Fatal("acknowledged ambiguous operation")
	}
	if _, err := g.BeginKVSession(t.Context()); err == nil {
		t.Fatal("ambiguous slot reused")
	}
}

func TestKVTimeoutDoesNotReopenSlot(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ack := eraseStep(validReceipt)
		ack.wait = func(ctx context.Context) { <-ctx.Done() }
		g := slotRuntime(t, generateStep(), statusStep(loadedSlot), ack)
		s := openSlot(t, g)
		if _, err := s.Generate(t.Context(), Request{Input: "fixture"}); err != nil {
			t.Fatal(err)
		}
		if !errors.Is(s.Close(), ErrKVUnconfirmed) || !errors.Is(s.Purge(t.Context()), ErrKVUnconfirmed) {
			t.Fatal("timed out POST allowed a late erase to be mistaken for success")
		}
		if _, err := g.BeginKVSession(t.Context()); !errors.Is(err, ErrKVUnconfirmed) {
			t.Fatal("ambiguous erase allowed handoff")
		}
	})
}

func TestKVEmptySession(t *testing.T) {
	g := slotRuntime(t, statusStep(pristineSlot), eraseStep(emptyReceipt), statusStep(pristineSlot))
	s := openSlot(t, g)
	if err := s.Purge(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Generate(t.Context(), Request{Input: "fixture"}); err == nil {
		t.Fatal("purged empty session admitted a fill")
	}
}
