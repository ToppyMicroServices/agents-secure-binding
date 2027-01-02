//go:build linux

// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0

package algorithm

import (
	"bytes"
	"errors"
	"io"
	"os/exec"
	"testing"
	"time"
)

type heldOutput struct {
	release  <-chan struct{}
	entered  chan<- struct{}
	got      bytes.Buffer
	writeErr error
	short    bool
}

func (w *heldOutput) Write(p []byte) (int, error) {
	select {
	case w.entered <- struct{}{}:
	default:
	}
	<-w.release
	if w.writeErr != nil {
		return 0, w.writeErr
	}
	if w.short {
		return w.got.Write(p[:len(p)-1])
	}
	return w.got.Write(p)
}

// The contained process has closed both descriptors. A delayed local
// writer must still finish, and a real output failure must reach Wait.
func TestContainedOutput(t *testing.T) {
	sentinel := errors.New("synthetic writer error")
	for _, tc := range []struct {
		name           string
		writerErr      error
		short, nonzero bool
		want           error
	}{
		{name: "complete"},
		{name: "write", writerErr: sentinel, want: sentinel},
		{name: "short", short: true, want: io.ErrShortWrite},
		{name: "nonzero", nonzero: true},
		{name: "nonzeroAndWrite", nonzero: true, writerErr: sentinel, want: sentinel},
	} {
		t.Run(tc.name, func(t *testing.T) {
			release := make(chan struct{})
			out := &heldOutput{release: release}
			diag := &heldOutput{release: release, writeErr: tc.writerErr, short: tc.short}
			script := "printf 'output'; printf 'notice' >&2"
			if tc.nonzero {
				script += "; exit 7"
			}
			cmd := exec.Command("/bin/sh", "-c", script)
			cmd.Stdout, cmd.Stderr = out, diag
			if err := StartCommand(cmd); err != nil {
				t.Fatalf("namespace setup failed: %v", err)
			}
			// Give the real WaitDelay a chance to expire while both copies
			// are inside the writer. No running worker or open writer is needed.
			time.AfterFunc(1500*time.Millisecond, func() { close(release) })
			err := WaitCommand(cmd)
			select {
			case <-release:
			default:
				t.Fatal("early completion before output writer")
			}
			if cmd.ProcessState == nil || cmd.ProcessState.Success() == tc.nonzero {
				t.Fatal("unexpected command result")
			}
			if out.got.String() != "output" || (tc.want == nil && diag.got.String() != "notice") {
				t.Fatal("incomplete output")
			}
			if tc.nonzero {
				var exit *exec.ExitError
				if !errors.As(err, &exit) || exit.ExitCode() != 7 {
					t.Fatal("unexpected command result for nonzero exit")
				}
			} else if errors.Is(err, exec.ErrWaitDelay) {
				t.Fatal("unexpected pipe delay after worker exit")
			} else if !errors.Is(err, tc.want) {
				t.Fatal("lost write error or false worker failure")
			}
		})
	}
}
