// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0

package llmruntime

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestPrepareCUDAWorker(t *testing.T) {
	root, manifest := bundleTestSafetensors(t)
	manifest.Adapter = &bundleComponent{Format: formatPEFTLoRA, Files: bundleTestFiles(t, root, "adapter", map[string]string{
		"adapter_config.json": `{"peft_type":"LORA"}`, "adapter_model.safetensors": "approved adaptation",
	})}
	python := filepath.Join(root, "python")
	launcher := []byte("test interpreter, not executed")
	if err := os.WriteFile(python, launcher, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := ManagedModelConfig{
		Bundle: bundleTestPolicy(t, root, manifest), Device: "cuda",
		PythonPath: python, PythonSHA256: testSHA256(launcher), PythonSitePackages: bundleTestDirectory(t),
	}
	t.Setenv("PYTHONPATH", "untrusted")
	t.Setenv("HF_TOKEN", "not-for-worker")
	cmd, bundle, err := PrepareCUDAWorker(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer bundle.Close()
	dir := bundle.Directory()
	want := []string{
		filepath.Join(dir, "python"), "-I", "-S", "-B", filepath.Join(dir, "composite_worker.py"),
		"--site-packages", cfg.PythonSitePackages, "--model", bundle.ModelPath(),
		"--device", "cuda", "--adapter", bundle.AdapterPath(),
	}
	if cmd.Process != nil || cmd.Dir != dir || cmd.Path != want[0] || !slices.Equal(cmd.Args, want) {
		t.Fatalf("expected an unstarted private worker, got %v in %s", cmd.Args, cmd.Dir)
	}
	if data, err := os.ReadFile(cmd.Path); err != nil || testSHA256(data) != cfg.PythonSHA256 {
		t.Fatalf("staged interpreter: %v", err)
	}
	env := strings.Join(cmd.Env, "\n")
	if strings.Contains(env, "PYTHONPATH") || strings.Contains(env, "HF_TOKEN") ||
		!slices.Contains(cmd.Env, "HF_HUB_OFFLINE=1") || !slices.Contains(cmd.Env, "TRANSFORMERS_OFFLINE=1") {
		t.Fatal("worker environment allows inheritance or remote loading")
	}

	gguf := bundleTestDirectory(t)
	unsupported := bundleTestPolicy(t, gguf, modelBundleManifest{
		Schema: modelBundleSchema, Format: formatGGUF,
		Model: bundleComponent{Entrypoint: "base.gguf", Files: bundleTestFiles(t, gguf, "model", map[string]string{"base.gguf": "GGUF base"})},
	})
	reject := func(t *testing.T, bad ManagedModelConfig, reason error) {
		t.Helper()
		worker, staged, err := PrepareCUDAWorker(t.Context(), bad)
		if staged != nil {
			defer staged.Close()
		}
		if worker != nil || staged != nil || !errors.Is(err, reason) {
			t.Fatalf("unexpected worker or bundle on rejection: %v", err)
		}
	}
	for _, device := range []string{"", "cpu", "mps"} {
		t.Run("device="+device, func(t *testing.T) {
			bad := cfg
			bad.Device = device
			reject(t, bad, ErrInvalidConfig)
		})
	}
	t.Run("gguf", func(t *testing.T) {
		bad := cfg
		bad.Bundle = unsupported
		reject(t, bad, ErrInvalidConfig)
	})
	t.Run("remote", func(t *testing.T) {
		bad := cfg
		bad.Bundle.ManifestPath = ""
		bad.Bundle.ManifestCID = "remote"
		reject(t, bad, ErrInvalidConfig)
	})
	t.Run("interpreter digest", func(t *testing.T) {
		bad := cfg
		bad.PythonSHA256 = testSHA256(nil)
		reject(t, bad, ErrDigestMismatch)
	})
	t.Run("manifest digest", func(t *testing.T) {
		bad := cfg
		bad.Bundle.ManifestSHA256 = testSHA256(nil)
		reject(t, bad, ErrDigestMismatch)
	})
}

// Run the real staged entry point. The synthetic torch package records the
// availability check so a missing import or broken launcher cannot pass.
func TestCUDAWorkerUnavailable(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the NVIDIA worker targets Linux libcuda.so.1")
	}
	python, err := filepath.EvalSymlinks("/usr/bin/python3")
	if errors.Is(err, os.ErrNotExist) {
		t.Skip("system Python 3 unavailable")
	}
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(python)
	if err != nil {
		t.Fatal(err)
	}
	const probe = `import sys
from pathlib import Path

def observe(event, args):
    if (event.startswith("socket.") or event == "subprocess.Popen" or
            (event == "import" and args[0] == "transformers")):
        Path("fallback").touch()
        raise RuntimeError("unexpected fallback")

sys.addaudithook(observe)

class cuda:
    @staticmethod
    def is_available():
        Path("checked").touch()
        return False

    @staticmethod
    def device_count():
        # A reported device must not override the unavailable runtime.
        return 1
`
	packages := bundleTestDirectory(t)
	if err := os.WriteFile(filepath.Join(packages, "torch.py"), []byte(probe), 0o400); err != nil {
		t.Fatal(err)
	}
	root, manifest := bundleTestSafetensors(t)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	cmd, bundle, err := PrepareCUDAWorker(ctx, ManagedModelConfig{
		Bundle: bundleTestPolicy(t, root, manifest), Device: "cuda",
		PythonPath: python, PythonSHA256: testSHA256(data), PythonSitePackages: packages,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer bundle.Close()
	out, err := cmd.Output()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 1 || len(out) != 0 || ctx.Err() != nil {
		t.Fatalf("missing CUDA must abort before ready: %d stdout bytes, %v", len(out), err)
	}
	if _, err := os.Stat(filepath.Join(bundle.Directory(), "checked")); err != nil {
		t.Fatalf("worker did not probe CUDA: %v", err)
	}
	for _, name := range []string{"fallback", "llama.sock"} {
		if _, err := os.Lstat(filepath.Join(bundle.Directory(), name)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("unexpected fallback artifact %s: %v", name, err)
		}
	}
}
