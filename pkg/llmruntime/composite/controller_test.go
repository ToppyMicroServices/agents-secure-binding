// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0

package composite

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ToppyMicroServices/agents-secure-binding/v2/pkg/llmruntime"
)

const (
	device          = "GPU-00010203-0405-0607-0809-0a0b0c0d0e0f"
	otherDevice     = "GPU-00010203-0405-0607-0809-0a0b0c0d0eff"
	syntheticOutput = "synthetic-output"
	syntheticReply  = `{"Text":"synthetic-output"}` + "\n"
)

type simulation struct {
	*v1Fixture
	cfg                        Config
	cpu, gpu                   ed25519.PrivateKey
	challenge                  Challenge
	evidence                   Evidence
	change                     func(*Evidence)
	afterSign                  func(*Evidence)
	observe                    func(int, *Path)
	reply                      func(*reply)
	fence                      context.CancelFunc
	commands                   []command
	pathMu                     sync.Mutex
	acquired, unlocked, closed int
}

func setup(t *testing.T) *simulation {
	t.Helper()
	f := newV1Fixture(t, []byte("init"), "initial")
	s := &simulation{v1Fixture: f, cpu: fixtureKey(t), gpu: fixtureKey(t)}
	s.cfg = Config{
		Verifier: f.profile,
		Policy: Policy{
			AllowPublicPreload: true, Revision: "approved-1", TEE: "TDX", CPUMeasurement: "guest", GPUMeasurement: "firmware",
			EndpointKey: digest(f.client.ConnectionState().PeerCertificates[0].RawSubjectPublicKeyInfo),
			GPUKey:      digest([]byte("gpu-key")), Device: device, Runtime: digest([]byte("runtime")),
			CPUAuthority: s.cpu.Public().(ed25519.PublicKey), GPUAuthority: s.gpu.Public().(ed25519.PublicKey),
			MaxAge: time.Minute,
		},
		Worker: llmruntime.ManagedModelConfig{Device: "cuda", Bundle: llmruntime.ModelBundleConfig{ManifestSHA256: digest([]byte("model"))}, PythonSHA256: digest([]byte("python"))},
		Pin:    s.pin,
	}
	return s
}

func (s *simulation) pin(ctx context.Context, q Challenge) (Lease, error) {
	s.challenge = q
	p := s.cfg.Policy
	v := Validity{Issued: s.now().Unix(), Expires: s.now().Add(15 * time.Second).Unix()}
	path := Path{Work: q.Work, EndpointKey: p.EndpointKey, PeerKey: p.GPUKey, Link: "protected-link-1", Protected: true, Exclusive: true, DeviceFence: true}
	e := Evidence{
		CPU: CPU{Nonce: q.CPUNonce(), TEE: p.TEE, Measurement: p.CPUMeasurement, Production: true, Path: path, Validity: v},
		GPU: GPU{Nonce: q.GPUNonce(), Device: device, Key: p.GPUKey, Mode: "CC-On", Measurement: p.GPUMeasurement, Production: true, Validity: v},
	}
	if s.change != nil {
		s.change(&e)
	}
	e.CPUSignature = ed25519.Sign(s.cpu, e.CPU.SigningBytes())
	e.GPUSignature = ed25519.Sign(s.gpu, e.GPU.SigningBytes())
	if s.afterSign != nil {
		s.afterSign(&e)
	}
	s.evidence = e
	life, cancel := context.WithCancel(ctx)
	s.fence = cancel
	return Lease{Lifetime: life, Evidence: e, Acquire: func(context.Context) (Path, func(), error) {
		s.pathMu.Lock()
		s.acquired++
		n := s.acquired
		s.pathMu.Unlock()
		current := path
		if s.observe != nil {
			s.observe(n, &current)
		}
		return current, func() {
			s.pathMu.Lock()
			s.unlocked++
			s.pathMu.Unlock()
		}, nil
	}, Close: func() error { s.closed++; cancel(); return nil }}, nil
}

// A guarded HTTP write can run on the transport's own goroutine. Snapshot
// both counters together without waiting for a missing unlock.
func (s *simulation) pathCounts() (int, int) {
	s.pathMu.Lock()
	defer s.pathMu.Unlock()
	return s.acquired, s.unlocked
}

func (s *simulation) prepare(t *testing.T) *Attempt {
	t.Helper()
	a, err := Begin(s.cfg, s.channel, llmruntime.Request{System: "policy", Input: "request"})
	if err != nil {
		t.Fatal(err)
	}
	action, nonce := a.Challenge()
	s.issue(t, action, nonce)
	return a
}

// Observe actual writes to the worker and reads on the original TLS
// connection. Returning a denial after sending data must fail these tests.
type commandLog struct{ *simulation }

func (l commandLog) Write(b []byte) (int, error) {
	var c command
	if err := json.Unmarshal(b, &c); err != nil {
		return 0, err
	}
	l.commands = append(l.commands, c)
	return len(b), nil
}
func (commandLog) Close() error { return nil }

func (s *simulation) launch(context.Context, llmruntime.ManagedModelConfig) (*worker, error) {
	var buf bytes.Buffer
	for _, stage := range []string{"ready", "loaded", "transfer", "generate", "done", "released"} {
		r := reply{Stage: stage, Device: device, Context: "123"}
		if stage == stageDone {
			r.Text = syntheticOutput
		}
		if s.reply != nil {
			s.reply(&r)
		}
		if err := json.NewEncoder(&buf).Encode(r); err != nil {
			return nil, err
		}
	}
	return &worker{pid: 10, input: commandLog{s}, output: bufio.NewReader(&buf), stop: func() error { return nil }}, nil
}

func (s *simulation) run(t *testing.T, a *Attempt, start launcher, wantErr error, output bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 24*time.Second)
	defer cancel()
	if err := s.client.SetReadDeadline(time.Now().Add(25 * time.Second)); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		if start == nil {
			done <- a.Execute(ctx, s.request)
		} else {
			done <- a.execute(ctx, s.request, start)
		}
	}()
	body, readErr := io.ReadAll(s.client)
	err := <-done
	if !errors.Is(err, wantErr) || readErr != nil {
		t.Fatalf("operation %v read %v", err, readErr)
	}
	if output {
		if string(body) != syntheticReply {
			t.Fatalf("unexpected result length %d", len(body))
		}
	} else if len(body) != 0 {
		t.Fatalf("released %d bytes on denial", len(body))
	}
	if acquired, unlocked := s.pathCounts(); acquired != unlocked {
		t.Fatal("path lock leaked")
	}
}

func (s *simulation) checkWrites(t *testing.T, n int) {
	t.Helper()
	want := []string{"feed", "submit", "transfer", "generate", "release"}[:n]
	var got []string
	for _, c := range s.commands {
		got = append(got, c.Op)
	}
	if !slices.Equal(got, want) || s.commits() != 1 {
		t.Fatalf("writes %v want %v commits %d", got, want, s.commits())
	}
}

func TestCompositePinnedRequest(t *testing.T) {
	s := setup(t)
	a := s.prepare(t)
	copyAttempt := *a
	s.run(t, a, s.launch, nil, true)
	s.checkWrites(t, 5)
	if acquired, _ := s.pathCounts(); s.closed != 1 || acquired != 6 || s.challenge.CPUNonce() == s.challenge.GPUNonce() {
		t.Fatal("wrong lease or role binding")
	}
	if !slices.Equal(s.commands[0].Messages, []message{{"system", "policy"}, {"user", "request"}}) {
		t.Fatal("wrong prompt")
	}
	for _, c := range s.commands {
		if c.Until != s.evidence.GPU.Expires*1000 {
			t.Fatal("wrong worker deadline")
		}
	}
	if !errors.Is(copyAttempt.execute(t.Context(), s.request, s.launch), ErrDenied) {
		t.Fatal("duplicate invocation")
	}
	s.checkWrites(t, 5)
}

func TestCompositeRejectEvidence(t *testing.T) {
	cases := map[string]func(*Evidence){
		"cpu-other-attempt":    func(e *Evidence) { e.CPU.Nonce[0] ^= 1 },
		"gpu-other-attempt":    func(e *Evidence) { e.GPU.Nonce[0] ^= 1 },
		"role-swap":            func(e *Evidence) { e.GPU.Nonce = e.CPU.Nonce },
		"wrong-tee":            func(e *Evidence) { e.CPU.TEE = "SEV-SNP" },
		"cpu-debug":            func(e *Evidence) { e.CPU.Production = false },
		"gpu-debug":            func(e *Evidence) { e.GPU.Production = false },
		"gpu-off":              func(e *Evidence) { e.GPU.Mode = "CC-Off" },
		"gpu-dev":              func(e *Evidence) { e.GPU.Mode = "CC-DevTools" },
		"other-peer-same-uuid": func(e *Evidence) { e.CPU.Path.PeerKey = digest([]byte("different")) },
		"wrong-key":            func(e *Evidence) { e.GPU.Key = digest([]byte("other")) },
		"both-wrong":           func(e *Evidence) { e.GPU.Key = digest([]byte("other")); e.CPU.Path.PeerKey = e.GPU.Key },
		"other-device":         func(e *Evidence) { e.GPU.Device = otherDevice },
		"other-endpoint":       func(e *Evidence) { e.CPU.Path.EndpointKey = e.GPU.Key },
		"cpu-measurement":      func(e *Evidence) { e.CPU.Measurement = "other" },
		"gpu-measurement":      func(e *Evidence) { e.GPU.Measurement = "other" },
		"unprotected":          func(e *Evidence) { e.CPU.Path.Protected = false },
		"no-fence":             func(e *Evidence) { e.CPU.Path.DeviceFence = false },
		"shared":               func(e *Evidence) { e.CPU.Path.Exclusive = false },
		"missing-link":         func(e *Evidence) { e.CPU.Path.Link = "" },
		"future":               func(e *Evidence) { e.CPU.Issued++ },
		"expired":              func(e *Evidence) { e.GPU.Expires = e.GPU.Issued },
		"stale":                func(e *Evidence) { e.GPU.Issued -= 60 },
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			s := setup(t)
			s.change = change
			s.run(t, s.prepare(t), s.launch, ErrDenied, false)
			s.checkWrites(t, 0)
			if s.closed != 1 {
				t.Fatal("failed to release")
			}
		})
	}
}

func TestCompositeSignedResultIntegrity(t *testing.T) {
	for name, after := range map[string]func(*Evidence){
		"cpu":             func(e *Evidence) { e.CPUSignature[0] ^= 1 },
		"gpu":             func(e *Evidence) { e.GPUSignature[0] ^= 1 },
		"role-key":        func(e *Evidence) { e.GPUSignature = e.CPUSignature },
		"tampered-expiry": func(e *Evidence) { e.GPU.Expires++ },
	} {
		t.Run(name, func(t *testing.T) {
			s := setup(t)
			s.afterSign = after
			s.run(t, s.prepare(t), s.launch, ErrDenied, false)
			s.checkWrites(t, 0)
		})
	}
}

func TestCompositePathDrift(t *testing.T) {
	for _, tc := range []struct {
		name   string
		at     int
		change func(*Path)
	}{
		{"link-before-input", 1, func(p *Path) { p.Link = "replacement" }},
		{"gpu-after-feed", 2, func(p *Path) { p.PeerKey = "replacement" }},
		{"context-before-transfer", 3, func(p *Path) { p.Work.Context = "456" }},
		{"model-before-generation", 4, func(p *Path) { p.Work.Model = "changed" }},
		{"runtime-before-generation", 4, func(p *Path) { p.Work.Runtime = "changed" }},
		{"worker-before-generation", 4, func(p *Path) { p.Work.WorkerPID++ }},
		{"reset-same-device", 4, func(p *Path) { p.Work.Generation = "new" }},
		{"late-fallback", 5, func(p *Path) { p.Protected = false }},
		{"after-confirmation", 6, func(p *Path) { p.Work.Device = otherDevice }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := setup(t)
			s.observe = func(n int, path *Path) {
				if n == tc.at {
					tc.change(path)
				}
			}
			s.run(t, s.prepare(t), s.launch, ErrDenied, false)
			s.checkWrites(t, tc.at-1)
		})
	}
}

func TestCompositeIndependentWorker(t *testing.T) {
	for n, stage := range []string{"ready", "loaded", "transfer", "generate", "done", "released"} {
		t.Run(stage, func(t *testing.T) {
			s := setup(t)
			s.reply = func(r *reply) {
				if r.Stage == stage {
					r.Device = otherDevice
				}
			}
			s.run(t, s.prepare(t), s.launch, ErrDenied, false)
			s.checkWrites(t, n)
		})
	}
}

func TestCompositeContextAndCutoff(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*simulation)
	}{
		{"fence", func(s *simulation) { s.fence() }},
		{"rollback", func(s *simulation) { s.advance(-time.Second) }},
		{"deadline", func(s *simulation) { s.advance(15 * time.Second) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := setup(t)
			s.observe = func(n int, _ *Path) {
				if n == 4 {
					tc.change(s)
				}
			}
			s.run(t, s.prepare(t), s.launch, ErrDenied, false)
			s.checkWrites(t, 3)
		})
	}
}

func TestCompositeRequiresActualV1(t *testing.T) {
	for _, test := range []string{"action", "attestation", "grant", "nonce", "connection"} {
		t.Run(test, func(t *testing.T) {
			s := setup(t)
			a := s.prepare(t)
			action, nonce := a.Challenge()
			switch test {
			case "action":
				s.issue(t, append(action, ' '), nonce)
			case "attestation":
				s.request.Attestation.Signature = nil
			case "grant":
				s.request.GrantJWT += "x"
			case "nonce":
				s.issue(t, action, nonce+"x")
			case "connection":
				old := s.client
				client, ch := fixtureMTLS(t)
				s.client, s.state = client, ch.Conn().ConnectionState()
				s.issue(t, action, nonce)
				s.client = old
			}
			// Read the actual channel, even when the supplied proof refers
			// to an entirely different, correctly authenticated connection.
			s.run(t, a, s.launch, ErrDenied, false)
			if s.commits() != 0 || len(s.commands) > 0 || s.closed != 0 {
				t.Fatal("invalid v1 reached worker")
			}
		})
	}
}

func TestCompositeWorkerProtocol(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("Python 3 required for the synthetic CUDA bridge")
	}
	for _, divert := range []bool{false, true} {
		name := "success"
		if divert {
			name = "divert-before-generate"
		}
		t.Run(name, func(t *testing.T) {
			s := setup(t)
			file := filepath.Join(t.TempDir(), "effects")
			start := func(ctx context.Context, _ llmruntime.ManagedModelConfig) (*worker, error) {
				cmd := exec.CommandContext(ctx, python, "-I", "-S", "-B", "testdata/composite_probe.py", file)
				return startWorker(cmd, func() error { return nil })
			}
			want := "transfer\ngenerate\n"
			var wantErr error
			if divert {
				wantErr = ErrDenied
				want = "transfer\n"
				s.observe = func(n int, p *Path) {
					if n == 4 {
						p.Work.Context = "999"
					}
				}
			}
			s.run(t, s.prepare(t), start, wantErr, !divert)
			data, err := os.ReadFile(file)
			if err != nil || string(data) != want || s.closed != 1 || s.commits() != 1 {
				t.Fatalf("effects %q, %v", strings.TrimSpace(string(data)), err)
			}
		})
	}
}

func TestCompositeLocalSelection(t *testing.T) {
	for name, change := range map[string]func(*Config){
		"missing-controller":  func(c *Config) { c.Pin = nil },
		"no-preload":          func(c *Config) { c.Policy.AllowPublicPreload = false },
		"endpoint":            func(c *Config) { c.Policy.EndpointKey = c.Policy.GPUKey },
		"authority-collision": func(c *Config) { c.Policy.CPUAuthority = c.Policy.GPUAuthority },
		"no-tenant":           func(c *Config) { c.Verifier.IdentityPolicy.Expected.Tenant = "" },
		"missing-capability":  func(c *Config) { c.Verifier.IdentityPolicy.Require.L6 = false },
		"default":             func(c *Config) { c.Verifier.IdentityPolicy.Mode = "" },
		"disabled":            func(c *Config) { c.Verifier.IdentityPolicy.Mode = "disabled" },
		"remote":              func(c *Config) { c.Worker.Bundle.ManifestCID = "unverified" },
		"cpu-fallback":        func(c *Config) { c.Worker.Device = "cpu" },
	} {
		t.Run(name, func(t *testing.T) {
			s := setup(t)
			change(&s.cfg)
			a, err := Begin(s.cfg, s.channel, llmruntime.Request{Input: "request"})
			if !errors.Is(err, ErrDenied) || a != nil || s.commits() != 0 {
				t.Fatal("unqualified path")
			}
		})
	}
}

func TestCompositeShorterCallerDeadline(t *testing.T) {
	s := setup(t)
	a := s.prepare(t)
	deadline := time.Now().Add(6 * time.Second)
	ctx, cancel := context.WithDeadline(t.Context(), deadline)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- a.execute(ctx, s.request, s.launch) }()
	if _, err := io.ReadAll(s.client); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	s.checkWrites(t, 5)
	for _, c := range s.commands {
		if c.Until != deadline.UnixMilli() {
			t.Fatal("extended caller deadline")
		}
	}
}

func TestCompositeOldReportsAcrossSessions(t *testing.T) {
	first := setup(t)
	first.run(t, first.prepare(t), first.launch, nil, true)
	next := setup(t)
	next.cfg.Policy.CPUAuthority = first.cfg.Policy.CPUAuthority
	next.cfg.Policy.GPUAuthority = first.cfg.Policy.GPUAuthority
	next.afterSign = func(e *Evidence) { *e = first.evidence }
	next.run(t, next.prepare(t), next.launch, ErrDenied, false)
	next.checkWrites(t, 0)
	if next.challenge.Attempt == first.challenge.Attempt || next.challenge.Work.Generation == first.challenge.Work.Generation {
		t.Fatal("reused attempt or worker generation")
	}
}

func TestCompositeRejectMalformedReplies(t *testing.T) {
	for _, members := range []string{
		`"device":"a","device":"b","context":"1"`,
		`"Device":"b","context":"1"`,
		`"device":"b","context":"0"`,
		`"device":"b","context":"01"`,
		`"device":"b","context":"1","text":"early"`,
		`"device":"b","context":"1","extra":true`,
	} {
		line := "{\"stage\":\"ready\"," + members + "}\n"
		w := worker{output: bufio.NewReader(strings.NewReader(line))}
		if _, err := w.read("ready", Execution{Device: "b"}); !errors.Is(err, ErrDenied) {
			t.Fatal("invalid worker reply accepted")
		}
	}
}

func TestCompositeRetainsReservationAfterDenial(t *testing.T) {
	s := setup(t)
	s.observe = func(n int, p *Path) {
		if n == 3 {
			p.Protected = false
		}
	}
	s.run(t, s.prepare(t), s.launch, ErrDenied, false)
	s.checkWrites(t, 2)
	if _, err := s.profile.Verify(t.Context(), s.request); err == nil || s.commits() != 1 {
		t.Fatal("replay reopened after denial")
	}
}

func TestCompositeCleanupUncertain(t *testing.T) {
	s := setup(t)
	s.cfg.Pin = func(ctx context.Context, q Challenge) (Lease, error) {
		lease, err := s.pin(ctx, q)
		lease.Close = func() error { s.fence(); return errors.New("quarantine") }
		return lease, err
	}
	s.run(t, s.prepare(t), s.launch, ErrCleanup, true)
	s.checkWrites(t, 5)
}

func TestCompositeCancelledAttempt(t *testing.T) {
	s := setup(t)
	a := s.prepare(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if a.Execute(ctx, s.request) != ErrDenied || a.execute(t.Context(), s.request, s.launch) != ErrDenied ||
		s.commits() != 0 || len(s.commands) != 0 {
		t.Fatal("cancelled attempt remained usable")
	}
}

func TestCompositeConcurrentUse(t *testing.T) {
	s := setup(t)
	a := s.prepare(t)
	copyAttempt := *a
	results := make(chan error, 2)
	for _, candidate := range []*Attempt{a, &copyAttempt} {
		go func() { results <- candidate.execute(t.Context(), s.request, s.launch) }()
	}
	body, err := io.ReadAll(s.client)
	first, second := <-results, <-results
	if err != nil || string(body) != syntheticReply ||
		!((first == nil && second == ErrDenied) || (first == ErrDenied && second == nil)) {
		t.Fatalf("duplicate decision or wrong stream %v %v %v", first, second, err)
	}
	s.checkWrites(t, 5)
}

func TestCompositeFailedCleanupAfterDenial(t *testing.T) {
	s := setup(t)
	s.change = func(e *Evidence) { e.GPU.Production = false }
	start := func(ctx context.Context, cfg llmruntime.ManagedModelConfig) (*worker, error) {
		w, err := s.launch(ctx, cfg)
		if err != nil {
			return nil, err
		}
		w.stop = func() error { return ErrCleanup }
		return w, nil
	}
	s.run(t, s.prepare(t), start, ErrCleanup, false)
	s.checkWrites(t, 0)
}
