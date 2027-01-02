// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0

package composite

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ToppyMicroServices/agents-secure-binding/v2/pkg/llmruntime"
)

const (
	cancelQueue   = "cancel-queue"
	llamaManifest = `{"schema":"asb.model-bundle/v1","format":"gguf","model":{"entrypoint":"tiny.gguf","files":[{"path":"tiny.gguf","sha256":%q,"size":%d}]}}`
	probeOnly     = "probe"
	promptOnly    = probeOnly + " prompt"
	job           = promptOnly + " upload compute download"
	full          = job + " erase readback"
)

type llamaFixture struct {
	*simulation
	root     string
	isolated int

	acquiredAtRetirement int
	unlockedAtRetirement int
}

func llamaSetup(t *testing.T, scenario string) *llamaFixture {
	t.Helper()
	f := &llamaFixture{simulation: setup(t), root: t.TempDir()}
	raw, err := os.ReadFile("testdata/llama_probe.py")
	if err != nil {
		t.Fatal(err)
	}
	server := strings.NewReplacer(`"__ROOT__"`, strconv.Quote(f.root), `"__CASE__"`, strconv.Quote(scenario)).Replace(string(raw))
	write := func(name, body string, mode os.FileMode) string {
		p := filepath.Join(f.root, name)
		if err := os.WriteFile(p, []byte(body), mode); err != nil {
			t.Fatal(err)
		}
		return p
	}
	if err := os.Mkdir(filepath.Join(f.root, "model"), 0o700); err != nil {
		t.Fatal(err)
	}
	const model = "public synthetic fixture"
	write("model/tiny.gguf", model, 0o600)
	manifest := fmt.Sprintf(llamaManifest, digest([]byte(model)), len(model))
	f.cfg.Worker = llmruntime.ManagedModelConfig{
		Device: "cuda", ServerPath: write("server", server, 0o700), ServerSHA256: digest([]byte(server)),
		Bundle: llmruntime.ModelBundleConfig{RootPath: f.root, ManifestPath: write("manifest.json", manifest, 0o600), ManifestSHA256: digest([]byte(manifest))},
	}
	f.cfg.Pin = func(ctx context.Context, q Challenge) (Lease, error) {
		l, err := f.pin(ctx, q)
		if err != nil {
			return l, err
		}
		recordRetirement := func() {
			f.acquiredAtRetirement, f.unlockedAtRetirement = f.pathCounts()
		}
		closeLease := l.Close
		l.Close = func() error {
			recordRetirement()
			return closeLease()
		}
		if scenario != "no-quarantine" {
			l.Quarantine = func() error {
				recordRetirement()
				f.isolated++
				f.fence()
				return nil
			}
		}
		return l, nil
	}
	return f
}

func (f *llamaFixture) begin(t *testing.T, change bool) *Attempt {
	t.Helper()
	req := llmruntime.Request{Input: "local fixture"}
	a, err := BeginLlama(f.cfg, f.channel, req)
	if err != nil {
		t.Fatal(err)
	}
	raw, nonce := a.Challenge()
	var action struct {
		Llama                llamaTarget
		Input, Model, Python string
	}
	payload, err := json.Marshal(req)
	if err != nil || json.Unmarshal(raw, &action) != nil || action.Python != "" || action.Llama.Profile != "llama.cpp/cuda-slot-v1" ||
		action.Llama.Device != device || action.Llama.Server != f.cfg.Worker.ServerSHA256 ||
		action.Model != f.cfg.Worker.Bundle.ManifestSHA256 || action.Input != digest(payload) {
		t.Fatal("action target mismatch")
	}
	if change {
		raw = append(raw, ' ')
	}
	f.issue(t, raw, nonce)
	return a
}

func (f *llamaFixture) read(name string) string {
	b, _ := os.ReadFile(filepath.Join(f.root, name))
	return strings.Join(strings.Fields(string(b)), " ")
}

func (f *llamaFixture) expect(t *testing.T, effects string, commits, closed, isolated int) {
	t.Helper()
	if got := f.read("effects"); got != effects {
		t.Fatalf("effects %q, want %q", got, effects)
	}
	acquired, unlocked := f.pathCounts()
	if f.commits() != commits || f.closed != closed || f.isolated != isolated || acquired != unlocked {
		t.Fatalf("replay %d close %d quarantine %d acquired/unlocked %d/%d", f.commits(), f.closed, f.isolated, acquired, unlocked)
	}
	if closed+isolated > 0 {
		work := f.challenge.Work
		if f.read("pid") != strconv.Itoa(work.WorkerPID) || work.WorkerPID <= 0 || work.Context != "123" || work.Device != device ||
			work.Generation == "" || work.Python != "" || work.Model != f.cfg.Worker.Bundle.ManifestSHA256 || work.Server != f.cfg.Worker.ServerSHA256 {
			t.Fatal("worker binding mismatch")
		}
	}
}

// Do not wait for a missing unlock. The counters must already balance on
// entry to Close or Quarantine, and even a later balanced pair is unexpected.
func (f *llamaFixture) checkRetiredPath(t *testing.T) {
	t.Helper()
	a, u := f.pathCounts()
	if a == 0 || a != u || a != f.acquiredAtRetirement || u != f.unlockedAtRetirement {
		t.Fatalf("path counts at retirement %d/%d, now %d/%d", f.acquiredAtRetirement, f.unlockedAtRetirement, a, u)
	}
}

func (f *llamaFixture) checkNextAttempt(t *testing.T) {
	t.Helper()
	f.checkRetiredPath(t)

	// Use a fresh synthetic lease, channel, directory and effect ledger.
	// The old lease stays retired even if the new worker succeeds.
	next := llamaSetup(t, "success")
	next.run(t, next.begin(t, false), nil, nil, true)
	next.expect(t, full, 1, 1, 0)
	next.checkRetiredPath(t)
	f.checkRetiredPath(t)
}

func TestLlamaComposite(t *testing.T) {
	for _, tc := range []struct {
		name, effects             string
		err                       error
		commits, closed, isolated int
	}{
		{"success", full, nil, 1, 1, 0},
		{"repeated", job + " upload compute download erase readback", nil, 1, 1, 0},
		{"wrong-action", "", ErrDenied, 0, 0, 0},
		{"wrong-binary", "", ErrDenied, 1, 0, 0},
		{"stock", probeOnly, ErrDenied, 1, 0, 0},
		{"silent", probeOnly, ErrDenied, 1, 0, 0},
		{"no-quarantine", probeOnly, ErrDenied, 1, 1, 0},
		{"other-peer", probeOnly, ErrDenied, 1, 1, 0},
		{"other-executable", probeOnly, ErrDenied, 1, 1, 0},
		{"devtools", probeOnly, ErrDenied, 1, 1, 0},
		// A denied socket write still triggers the original conservative
		// cleanup for an uncertain HTTP request. No prompt reached the peer.
		{"wrong-link", probeOnly + " erase", ErrCleanup, 1, 0, 1},
		{"before-transfer", promptOnly, ErrCleanup, 1, 0, 1},
		{"before-compute", promptOnly + " upload", ErrCleanup, 1, 0, 1},
		{"context", promptOnly + " upload", ErrCleanup, 1, 0, 1},
		{"order", promptOnly, ErrCleanup, 1, 0, 1},
		{"partial", promptOnly + " upload", ErrCleanup, 1, 0, 1},
		{"unfinished", job + " upload erase readback", ErrCleanup, 1, 0, 1},
		{"open-pipe", full, ErrCleanup, 1, 0, 1},
		{"no-cuda", promptOnly + " erase readback", ErrCleanup, 1, 0, 1},
		{"no-clear", full, ErrCleanup, 1, 0, 1},
		{"other-clear", full, ErrCleanup, 1, 0, 1},
		{"duplicate", full, ErrCleanup, 1, 0, 1},
		{"wrong-count", job + " erase", ErrCleanup, 1, 0, 1},
		{"lost-receipt", job + " erase", ErrCleanup, 1, 0, 1},
		{"extra", job + " erase", ErrCleanup, 1, 0, 1},
		{"empty", full, ErrCleanup, 1, 0, 1},
		{"residual", full, ErrCleanup, 1, 0, 1},
		{"missing-count", full, ErrCleanup, 1, 0, 1},
		{"before-release", full, ErrDenied, 1, 1, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := llamaSetup(t, tc.name)
			if tc.name == "wrong-binary" {
				s.cfg.Worker.ServerSHA256 = digest(nil)
			}
			s.change = func(e *Evidence) {
				switch tc.name {
				case "other-peer":
					e.CPU.Path.PeerKey = digest([]byte("different"))
				case "other-executable":
					e.CPU.Path.Work.Server = digest(nil)
				case "devtools":
					e.GPU.Mode = "CC-DevTools"
				}
			}
			s.observe = func(n int, p *Path) {
				switch {
				case tc.name == "wrong-link" && n == 1:
					p.Link = "changed-link"
				case tc.name == "before-transfer" && n == 2:
					p.Work.Generation = "changed-generation"
				case tc.name == "before-compute" && n == 3:
					p.DeviceFence = false
				case tc.name == "before-release" && n == 5:
					p.Protected = false
				}
			}
			a := s.begin(t, tc.name == "wrong-action")
			copyAttempt := *a
			s.run(t, a, nil, tc.err, tc.err == nil)
			if !errors.Is(copyAttempt.Execute(t.Context(), s.request), ErrDenied) {
				t.Fatal("retry accepted")
			}
			s.expect(t, tc.effects, tc.commits, tc.closed, tc.isolated)
			if tc.name == "no-cuda" {
				s.checkNextAttempt(t)
			}
		})
	}
}

func TestLlamaReleaseBarrier(t *testing.T) {
	for _, scenario := range []string{"hold", "cancel", "expire", cancelQueue} {
		t.Run(scenario, func(t *testing.T) {
			s := llamaSetup(t, scenario)
			a := s.begin(t, false)
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- a.Execute(ctx, s.request) }()
			bytes := make(chan []byte, 1)
			first := make(chan struct{})
			go func() {
				var b [1]byte
				n, _ := s.client.Read(b[:])
				close(first)
				more, _ := io.ReadAll(s.client)
				bytes <- append(b[:n], more...)
			}()
			checkpoint := full
			if scenario == cancelQueue {
				checkpoint = promptOnly + " upload"
			}
			for s.read("effects") != checkpoint {
				select {
				case err := <-done:
					t.Fatalf("ended before readback: %v", err)
				case <-ctx.Done():
					t.Fatal("no readback")
				case <-time.After(5 * time.Millisecond):
				}
			}
			select {
			case <-first:
				t.Fatal("response started before readback")
			case <-time.After(50 * time.Millisecond):
			}
			switch scenario {
			case "cancel", cancelQueue:
				cancel()
			case "expire":
				s.advance(time.Minute)
			}
			if err := os.WriteFile(filepath.Join(s.root, "resume"), nil, 0o600); err != nil {
				t.Fatal(err)
			}
			out := <-bytes
			err := <-done
			if scenario == "hold" {
				if err != nil || string(out) != syntheticReply {
					t.Fatalf("result %d bytes, %v", len(out), err)
				}
				s.expect(t, full, 1, 1, 0)
				s.checkRetiredPath(t)
				return
			}
			if scenario == cancelQueue {
				if !errors.Is(err, ErrCleanup) || len(out) != 0 {
					t.Fatal("cancelled CUDA enqueue failed to quarantine")
				}
				s.expect(t, checkpoint, 1, 0, 1)
			} else {
				if err == nil || len(out) != 0 {
					t.Fatalf("late response %d bytes, %v", len(out), err)
				}
				// At the readback checkpoint the reply may still be in
				// flight. Both retirement modes require exactly one decision.
				if s.closed == 1 {
					s.expect(t, full, 1, 1, 0)
				} else {
					s.expect(t, full, 1, 0, 1)
				}
			}
			s.checkNextAttempt(t)
		})
	}
}

func TestLlamaTarget(t *testing.T) {
	for name, change := range map[string]func(*Config){
		"no-preload":     func(c *Config) { c.Policy.AllowPublicPreload = false },
		"no-platform":    func(c *Config) { c.Pin = nil },
		"sample-cpu":     func(c *Config) { c.Worker.Device = "cpu" },
		"server":         func(c *Config) { c.Worker.ServerSHA256 = "" },
		"remote":         func(c *Config) { c.Worker.Bundle.ManifestCID = "synthetic" },
		"mixed-runtimes": func(c *Config) { c.Worker.PythonSHA256 = digest(nil) },
	} {
		t.Run(name, func(t *testing.T) {
			s := llamaSetup(t, name)
			change(&s.cfg)
			if _, err := BeginLlama(s.cfg, s.channel, llmruntime.Request{Input: "fixture"}); !errors.Is(err, ErrDenied) {
				t.Fatal("unqualified launch")
			}
			s.expect(t, "", 0, 0, 0)
		})
	}
}

// Exercise the actual C++ guard and the Go controller in the same test.
// The HTTP fixture and hardware observations remain synthetic.
func TestLlamaNativeBridge(t *testing.T) {
	if _, err := exec.LookPath("c++"); err != nil {
		t.Skip("requires the host C++ compiler used by the native controls")
	}
	dir := t.TempDir()
	for _, header := range []string{"cuda.h", "nvml.h"} {
		if err := os.WriteFile(filepath.Join(dir, header), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	lib := filepath.Join(dir, "guard.so")
	cmd := exec.CommandContext(t.Context(), "c++", "-std=c++17", "-pthread", "-shared", "-fPIC",
		"-I", dir, "../../../integrations/llama/testdata/guard_host.cpp", "-o", lib)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("host build: %v %s", err, out)
	}
	for _, tc := range []struct {
		name, effects string
		err           error
	}{
		{"native-ok", full, nil},
		{"native-drift", promptOnly, ErrCleanup},
		{"native-unconfirmed", job + " erase", ErrCleanup},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := llamaSetup(t, tc.name)
			if err := os.Symlink(lib, filepath.Join(s.root, "guard.so")); err != nil {
				t.Fatal(err)
			}
			s.run(t, s.begin(t, false), nil, tc.err, tc.err == nil)
			if tc.err == nil {
				s.expect(t, tc.effects, 1, 1, 0)
			} else {
				s.expect(t, tc.effects, 1, 0, 1)
			}
		})
	}
}

// Use the exact same unmodified binary and tiny GGUF as the successful
// TestManagedLlamaSlotIntegration. Require usable, pinned files so a missing
// executable or incorrect digest cannot accidentally satisfy this test.
func TestLlamaStockCPU(t *testing.T) {
	if os.Getenv("ASB_TEST_LLAMA_STOCK_CPU") != "1" {
		t.Skip("set ASB_TEST_LLAMA_STOCK_CPU=1 with the pinned CPU slot test fixtures")
	}
	s := llamaSetup(t, "stock")
	w := &s.cfg.Worker
	w.ServerPath = os.Getenv("ASB_TEST_LLAMA_SERVER")
	w.ServerSHA256 = os.Getenv("ASB_TEST_LLAMA_SERVER_SHA256")
	server, err := os.ReadFile(w.ServerPath)
	if err != nil || digest(server) != w.ServerSHA256 {
		t.Fatal("unpinned CPU server")
	}
	model, err := os.ReadFile(os.Getenv("ASB_TEST_LLAMA_GGUF"))
	if err != nil || digest(model) != os.Getenv("ASB_TEST_LLAMA_GGUF_SHA256") {
		t.Fatal("unpinned synthetic GGUF")
	}
	if err := os.WriteFile(filepath.Join(s.root, "model", "tiny.gguf"), model, 0o600); err != nil {
		t.Fatal(err)
	}
	manifest := fmt.Sprintf(llamaManifest, digest(model), len(model))
	if err := os.WriteFile(w.Bundle.ManifestPath, []byte(manifest), 0o600); err != nil {
		t.Fatal(err)
	}
	w.Bundle.ManifestSHA256 = digest([]byte(manifest))
	s.run(t, s.begin(t, false), nil, ErrDenied, false)
	s.expect(t, "", 1, 0, 0)
	if s.challenge != (Challenge{}) {
		t.Fatal("stock CPU server admitted for appraisal")
	}
}
