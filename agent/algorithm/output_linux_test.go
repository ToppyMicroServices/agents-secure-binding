//go:build linux

// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0

package algorithm

import (
	"bytes"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
	"time"
)

func TestOutputPipeDeadline(t *testing.T) {
	for _, name := range []string{"buffered", "open", "unreadable"} {
		t.Run(name, func(t *testing.T) {
			var ps outputPipes
			var dst bytes.Buffer
			if _, err := ps.attach(&dst); err != nil {
				t.Fatal(err)
			}
			p := ps[0]
			t.Cleanup(func() { _ = p.child.Close(); _ = p.reader.Close() })
			if _, err := p.child.WriteString("bounded"); err != nil {
				t.Fatal(err)
			}
			var want error
			switch name {
			case "buffered":
				if err := p.child.Close(); err != nil {
					t.Fatal(err)
				}
			case "open":
				want = exec.ErrWaitDelay
			case "unreadable":
				if err := p.reader.Close(); err != nil {
					t.Fatal(err)
				}
				want = os.ErrClosed
			}
			// Force a copy that starts only after the deadline. A hung-up
			// pipe must return all remaining bytes and EOF, even in this order.
			p.boundRead(time.Now().Add(-time.Second))
			go p.copy()
			select {
			case err := <-p.done:
				if !errors.Is(err, want) {
					t.Fatalf("unexpected copy status: %v", err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("timeout joining output copy")
			}
			if want == nil && dst.String() != "bounded" {
				t.Fatal("incomplete output")
			}
		})
	}
}

func TestContainedOutputShared(t *testing.T) {
	var dst bytes.Buffer
	for _, cmd := range []*exec.Cmd{
		exec.Command(filepath.Join(t.TempDir(), "missing")),
		exec.Command("/bin/sh", "-c", "printf 'one'; printf 'two' >&2"),
	} {
		cmd.Stdout, cmd.Stderr = &dst, &dst
		err := StartCommand(cmd)
		if cmd.Path == "/bin/sh" {
			if err != nil {
				t.Fatalf("namespace setup failed: %v", err)
			}
			if err := WaitCommand(cmd); err != nil || dst.String() != "onetwo" {
				t.Fatal("incomplete output or reordered shared stream")
			}
		} else if err == nil {
			t.Fatal("unexpected command result for missing file")
		}
		if _, ok := commandOutput.Load(cmd); ok || cmd.Stdout != &dst || cmd.Stderr != &dst {
			t.Fatal("unexpected command result after cleanup")
		}
	}
}

func TestOutputPipePendingRead(t *testing.T) {
	var ps outputPipes
	entered := make(chan struct{}, 1)
	open := make(chan struct{})
	close(open)
	dst := &heldOutput{entered: entered, release: open}
	if _, err := ps.attach(dst); err != nil {
		t.Fatal(err)
	}
	p := ps[0]
	t.Cleanup(func() { _ = p.child.Close(); _ = p.reader.Close() })
	go p.copy()
	if _, err := p.child.WriteString("one"); err != nil {
		t.Fatal(err)
	}
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("timeout entering writer")
	}
	// Keep the producer open with no more bytes after the first chunk.
	done := make(chan error, 1)
	go func() { done <- ps.wait(time.Second, nil) }()
	select {
	case err := <-done:
		if !errors.Is(err, exec.ErrWaitDelay) || dst.got.String() != "one" {
			t.Fatal("unexpected pipe delay result")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timeout on open descriptor")
	}
}

func TestContainedOutputStop(t *testing.T) {
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	resume := sync.OnceFunc(func() { close(release) })
	defer resume()
	diag := &heldOutput{entered: entered, release: release}
	cmd := exec.Command("/bin/sh", "-c", "printf 'notice' >&2; exec sleep 30")
	cmd.Stderr = diag
	if err := StartCommand(cmd); err != nil {
		t.Fatalf("namespace setup failed: %v", err)
	}
	defer func() { _ = StopCommand(cmd) }()
	done := make(chan error, 1)
	go func() { done <- WaitCommand(cmd) }()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("timeout entering writer")
	}
	if err := StopCommand(cmd); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
		t.Fatal("early completion during stopped worker output")
	case <-time.After(1200 * time.Millisecond):
	}
	resume()
	select {
	case err := <-done:
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL || diag.got.String() != "notice" {
			t.Fatal("unexpected command result after stop")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timeout joining stopped worker output")
	}
}

func TestContainedOutputRejected(t *testing.T) {
	// More than one copy buffer. A rejected write must close the reader
	// even before the producer exits, or the producer can never finish.
	release := make(chan struct{})
	close(release)
	cmd := exec.Command("/bin/sh", "-c", "exec head -c 262144 /dev/zero")
	entered := make(chan struct{}, 1)
	cmd.Stdout = &heldOutput{entered: entered, release: release, writeErr: io.ErrClosedPipe}
	if err := StartCommand(cmd); err != nil {
		t.Fatalf("namespace setup failed: %v", err)
	}
	defer func() { _ = StopCommand(cmd) }()
	done := make(chan error, 1)
	go func() { done <- WaitCommand(cmd) }()
	select {
	case err := <-done:
		if err == nil || len(entered) != 1 {
			t.Fatal("lost write error while worker was producing output")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timeout joining failed writer")
	}
}
