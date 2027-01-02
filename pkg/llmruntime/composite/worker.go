// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0

package composite

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"os/exec"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/ToppyMicroServices/agents-secure-binding/v2/internal/strictjson"
	"github.com/ToppyMicroServices/agents-secure-binding/v2/pkg/llmruntime"
)

const (
	maxFrame  = 2 << 20
	stageDone = "done"
)

type message struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type command struct {
	Op       string    `json:"op"`
	Until    int64     `json:"until"`
	Messages []message `json:"messages,omitempty"`
}

type reply struct {
	Stage   string `json:"stage"`
	Device  string `json:"device"`
	Context string `json:"context"`
	Text    string `json:"text,omitempty"`
}

// Exactly one invocation owns both anonymous pipes. There is no route,
// shared socket, client-selected backend or other outstanding request.
type worker struct {
	llama     *llmruntime.LlamaCUDA
	interrupt func()
	ready     func() error
	pid       int
	input     io.WriteCloser
	output    *bufio.Reader
	stop      func() error
}

func launch(ctx context.Context, cfg llmruntime.ManagedModelConfig) (*worker, error) {
	cmd, bundle, err := llmruntime.PrepareCUDAWorker(ctx, cfg)
	if err != nil {
		return nil, ErrDenied
	}
	w, err := startWorker(cmd, bundle.Close)
	if err != nil {
		if bundle.Close() != nil {
			return nil, ErrCleanup
		}
		return nil, ErrDenied
	}
	return w, nil
}

func startWorker(cmd *exec.Cmd, cleanup func() error) (*worker, error) {
	in, err := cmd.StdinPipe()
	if err != nil {
		return nil, ErrDenied
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		_ = in.Close()
		return nil, ErrDenied
	}
	if err = cmd.Start(); err != nil {
		_ = in.Close()
		_ = out.Close()
		return nil, ErrDenied
	}
	return &worker{pid: cmd.Process.Pid, input: in, output: bufio.NewReaderSize(out, maxFrame), stop: func() error {
		_ = in.Close()
		waitErr := cmd.Wait()
		if cleanup() != nil {
			return ErrCleanup
		}
		if waitErr != nil {
			return ErrDenied
		}
		return nil
	}}, nil
}

func (w *worker) send(c command) error {
	line, err := json.Marshal(c)
	if err != nil || len(line) >= maxFrame {
		return ErrDenied
	}
	n, err := w.input.Write(append(line, '\n'))
	if err != nil || n != len(line)+1 {
		return ErrDenied
	}
	return nil
}

func (w *worker) read(stage string, work Execution) (reply, error) {
	raw, err := w.output.ReadSlice('\n')
	if err != nil || strictjson.ValidateDocument(raw, maxFrame) != nil {
		return reply{}, ErrDenied
	}
	// Require exact member names. Struct decoding alone accepts aliases
	// differing only in case and can overwrite an earlier observation.
	var fields map[string]string
	count := 3
	if stage == stageDone {
		count++
	}
	if json.Unmarshal(raw, &fields) != nil || len(fields) != count {
		return reply{}, ErrDenied
	}
	r := reply{Stage: fields["stage"], Device: fields["device"], Context: fields["context"], Text: fields["text"]}
	if (stage != "" && r.Stage != stage) || r.Device != work.Device ||
		(work.Context != "" && r.Context != work.Context) {
		return reply{}, ErrDenied
	}
	id, err := strconv.ParseUint(r.Context, 10, 64)
	if err != nil || id == 0 || strconv.FormatUint(id, 10) != r.Context {
		return reply{}, ErrDenied
	}
	if stage == stageDone {
		if !textOK(r.Text, 128<<10) {
			return reply{}, ErrDenied
		}
	} else if r.Text != "" {
		return reply{}, ErrDenied
	}
	return r, nil
}

func textOK(s string, max int) bool {
	return len(s) <= max && utf8.ValidString(s) && strings.TrimSpace(s) != "" &&
		strings.IndexFunc(s, func(c rune) bool { return c < 32 && c != '\n' && c != '\r' && c != '\t' }) < 0
}
