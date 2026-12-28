//go:build linux

// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0

package algorithm

import (
	"errors"
	"io"
	"os"
	"os/exec"
	"reflect"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// os/exec's WaitDelay closes a pipe even when the last producer has
// already exited and only a local Write is slow. It then waits for the
// copy but discards its result. Own the two reads so we can distinguish
// that case from a descriptor that really is still held open.
type outputPipe struct {
	reader, child *os.File
	dst           io.Writer
	done          chan error
}

type outputPipes []*outputPipe

// StartCommand and WaitCommand are paired once per command. Only commands
// with non-file output need an entry. Stop never takes ownership of a copy.
var commandOutput sync.Map // *exec.Cmd -> outputPipes

func (ps *outputPipes) attach(w io.Writer) (io.Writer, error) {
	if _, file := w.(*os.File); w == nil || file {
		return w, nil
	}
	r, child, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	*ps = append(*ps, &outputPipe{reader: r, child: child, dst: w, done: make(chan error, 1)})
	return child, nil
}

func (p *outputPipe) Read(buf []byte) (int, error) {
	n, err := p.reader.Read(buf)
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return n, exec.ErrWaitDelay
	}
	return n, err
}

func (p *outputPipe) copy() {
	// Drive the reads through EOF even if dst also implements ReaderFrom.
	_, err := io.Copy(struct{ io.Writer }{p.dst}, p)
	// A failed writer must also unblock a child still producing output.
	closeErr := p.reader.Close()
	if err == nil {
		err = closeErr
	}
	p.done <- err
}

func startWithOutput(cmd *exec.Cmd) (err error) {
	out, diag := cmd.Stdout, cmd.Stderr
	var ps outputPipes
	defer func() {
		cmd.Stdout, cmd.Stderr = out, diag
		for _, p := range ps {
			_ = p.child.Close()
			if err != nil {
				_ = p.reader.Close()
			}
		}
	}()

	if cmd.Stdout, err = ps.attach(out); err != nil {
		return err
	}
	// Match os/exec's single copy for a shared, comparable writer.
	if out != nil && reflect.ValueOf(out).Comparable() && out == diag {
		cmd.Stderr = cmd.Stdout
	} else if cmd.Stderr, err = ps.attach(diag); err != nil {
		return err
	}
	if err = cmd.Start(); err != nil {
		return err
	}
	if len(ps) != 0 {
		commandOutput.Store(cmd, ps)
		for _, p := range ps {
			go p.copy()
		}
	}
	return nil
}

// A Linux pipe can report HUP while bytes are still buffered. Drain those
// bytes through EOF. If a writer is still open or the check fails, keep the
// original descriptor deadline. Never cancel or detach a local writer.
func (p *outputPipe) boundRead(deadline time.Time) {
	var hungUp bool
	raw, err := p.reader.SyscallConn()
	if err == nil {
		err = raw.Control(func(fd uintptr) {
			fds := []unix.PollFd{{Fd: int32(fd)}}
			n, pollErr := unix.Poll(fds, 0)
			hungUp = pollErr == nil && n == 1 && fds[0].Revents == unix.POLLHUP
		})
	}
	if err == nil && hungUp {
		return
	}
	if err := p.reader.SetReadDeadline(deadline); err != nil {
		_ = p.reader.Close()
	}
}

func (ps outputPipes) wait(delay time.Duration, workerErr error) error {
	deadline := time.Now().Add(delay)
	for _, p := range ps {
		p.boundRead(deadline)
	}
	for _, p := range ps {
		if err := <-p.done; workerErr == nil {
			workerErr = err
		}
	}
	return workerErr
}
