// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0

package llmruntime

import (
	"context"
	_ "embed"
	"os"
	"os/exec"
	"path/filepath"
)

const cudaDevice = "cuda"

//go:embed composite_worker.py
var cudaWorker []byte

// PrepareCUDAWorker stages the pinned interpreter, private Transformers
// loader and one verified Safetensors bundle. The caller owns the returned
// bundle and unstarted command. Only the composite controller should feed
// the worker. Preparation alone makes no attestation or admission decision.
func PrepareCUDAWorker(ctx context.Context, cfg ManagedModelConfig) (*exec.Cmd, *PreparedModelBundle, error) {
	if cfg.Device != cudaDevice || cfg.Bundle.ManifestCID != "" {
		return nil, nil, ErrInvalidConfig
	}
	bundle, err := PrepareModelBundle(ctx, cfg.Bundle)
	if err != nil {
		return nil, nil, err
	}
	if bundle.Format() != formatSafetensors {
		_ = bundle.Close()
		return nil, nil, ErrInvalidConfig
	}
	cmd, err := transformersCommand(ctx, bundle, cfg, "")
	if err != nil {
		_ = bundle.Close()
		return nil, nil, err
	}
	cmd.Dir = bundle.Directory()
	script := filepath.Join(cmd.Dir, "composite_worker.py")
	if err := os.WriteFile(script, cudaWorker, 0o400); err != nil {
		_ = bundle.Close()
		return nil, nil, err
	}
	cmd.Args = []string{
		cmd.Path, "-I", "-S", "-B", script, "--site-packages", cfg.PythonSitePackages,
		"--model", bundle.ModelPath(), "--device", cfg.Device,
	}
	if bundle.HasAdapter() {
		cmd.Args = append(cmd.Args, "--adapter", bundle.AdapterPath())
	}
	return cmd, bundle, nil
}
