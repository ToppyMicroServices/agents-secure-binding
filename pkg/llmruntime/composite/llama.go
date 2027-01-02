// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0

package composite

import (
	"bufio"
	"context"
	"encoding/binary"
	"io"
	"os"
	"runtime"
	"sync/atomic"
	"time"

	"github.com/ToppyMicroServices/agents-secure-binding/v2/pkg/llmruntime"
)

// The launch profile fixes single-slot GGUF, one CUDA device, full layer
// offload, no fitting or warmup, and the private CUDA permission protocol.
type llamaTarget struct {
	Profile, Server, Device string
}

func launchTarget(cfg Config, llama bool) *llamaTarget {
	if !llama {
		return nil
	}
	return &llamaTarget{"llama.cpp/cuda-slot-v1", cfg.Worker.ServerSHA256, cfg.Policy.Device}
}

// BeginLlama selects the guarded single-GPU GGUF path before signing.
// The server digest must identify the instrumented build. The deployment
// supplies independent platform appraisals and an enforceable driver lease.
func BeginLlama(cfg Config, ch *Channel, request llmruntime.Request) (*Attempt, error) {
	w := cfg.Worker
	if runtime.GOOS != "linux" || !digestID.MatchString(w.ServerSHA256) ||
		w.ServerPath == "" || w.Bundle.ManifestPath == "" || w.Bundle.RootPath == "" ||
		w.PythonSHA256 != "" || w.PythonPath != "" || w.PythonSitePackages != "" {
		return nil, ErrDenied
	}
	return begin(cfg, ch, request, true)
}

func launchLlama(ctx context.Context, cfg llmruntime.ManagedModelConfig) (*worker, error) {
	events, writeEvents, err := os.Pipe()
	if err != nil {
		return nil, ErrDenied
	}
	defer writeEvents.Close()
	readPermits, permits, err := os.Pipe()
	if err != nil {
		_ = events.Close()
		return nil, ErrDenied
	}
	defer readPermits.Close()
	interrupt := func() {
		_ = permits.Close()
		_ = events.Close()
	}
	server, err := llmruntime.StartLlamaCUDA(ctx, cfg, writeEvents, readPermits)
	if err != nil {
		interrupt()
		return nil, ErrDenied
	}
	// The probe must write ready before returning its HTTP receipt.
	// A stock server can keep the pipe open forever without writing it.
	if events.SetReadDeadline(time.Now().Add(time.Second)) != nil {
		interrupt()
		_ = server.Close()
		return nil, ErrDenied
	}
	unwatch := context.AfterFunc(ctx, interrupt)
	return &worker{
		pid: server.PID(), input: permits, output: bufio.NewReaderSize(events, 512),
		ready: func() error { return events.SetReadDeadline(time.Time{}) },
		llama: server, interrupt: interrupt, stop: func() error {
			unwatch()
			interrupt()
			if server.Close() != nil {
				return ErrCleanup
			}
			return nil
		},
	}, nil
}

// A permit authorizes just the operation currently blocked inside the
// measured CUDA backend. Keep the path locked through its enqueue. The
// independent device fence covers asynchronous execution after that point.
func (r *execution) permit(ctx context.Context) error {
	return r.guard(ctx, func() error {
		var b [8]byte
		binary.BigEndian.PutUint64(b[:], uint64(r.limit.UnixMilli()))
		if n, err := r.worker.input.Write(b[:]); err != nil || n != len(b) {
			return ErrDenied
		}
		_, err := r.worker.read("queued", r.challenge.Work)
		return err
	})
}

// Multiple token batches can belong to the same one-shot generation.
// Require actual work in both directions before accepting the native clear.
func (r *execution) authorizeCUDA(ctx context.Context, handedOff *atomic.Bool) error {
	var uploaded, computed, downloaded bool
	for {
		ev, err := r.worker.read("", r.challenge.Work)
		if err != nil || !handedOff.Load() {
			return ErrDenied
		}
		switch ev.Stage {
		case "upload":
			uploaded, computed, downloaded = true, false, false
		case "compute":
			if !uploaded {
				return ErrDenied
			}
			computed, downloaded = true, false
		case "download":
			if !computed {
				return ErrDenied
			}
			downloaded = true
		case "cleared":
			if _, err := r.worker.output.ReadByte(); !downloaded || err != io.EOF {
				return ErrDenied
			}
			return nil
		default:
			return ErrDenied
		}
		if r.permit(ctx) != nil {
			return ErrDenied
		}
	}
}

func (r *execution) inferLlama(ctx context.Context) error {
	run, stop := context.WithCancel(ctx)
	defer stop()
	w := r.worker
	interrupt := context.AfterFunc(run, w.interrupt)
	defer interrupt()
	complete := make(chan error, 1)
	var handedOff atomic.Bool
	go func() {
		err := r.authorizeCUDA(run, &handedOff)
		if err != nil {
			stop()
		}
		complete <- err
	}()
	// The HTTP result remains private until both independent confirmations
	// arrive. The slot path drains and attempts cleanup after cancellation.
	response, err := w.llama.Run(run, r.a.request, func(write func() error) error {
		return r.guard(run, func() error {
			handedOff.Store(true)
			return write()
		})
	})
	if err != nil {
		stop()
	}
	// The native clear must precede the erase receipt. Bound an absent
	// event even when the HTTP backend has already reported success.
	timer := time.AfterFunc(time.Second, stop)
	nativeErr := <-complete
	timer.Stop()
	if err != nil || nativeErr != nil {
		return ErrCleanup
	}
	return r.release(run, response)
}
