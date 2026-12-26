// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0

package s3product

import (
	"context"
	"errors"
	"io"
	"os/exec"
	"strings"
	"testing"
	"testing/iotest"
)

var (
	errJournalSize    = errors.New("journal envelope exceeds size limit")
	errJournalRead    = errors.New("journal envelope read failed")
	errJournalCommand = errors.New("journal envelope command failed")
)

func captureJournalEnvelope(cmd *exec.Cmd, cancel context.CancelFunc) ([]byte, error) {
	pipe, err := cmd.StdoutPipe()
	if err != nil || cmd.Start() != nil {
		return nil, errJournalCommand
	}
	return finishJournalCapture(pipe, cancel, cmd.Wait)
}

func finishJournalCapture(pipe io.Reader, cancel context.CancelFunc, wait func() error) ([]byte, error) {
	raw, readErr := io.ReadAll(io.LimitReader(pipe, envelopeLimit+1))
	var failure error
	switch {
	case len(raw) > envelopeLimit:
		failure = errJournalSize
	case readErr != nil:
		failure = errJournalRead
	}
	if failure != nil {
		cancel()
	}
	waitErr := wait()
	if failure != nil {
		return nil, failure
	}
	if waitErr != nil {
		return nil, errJournalCommand
	}
	return raw, nil
}

func TestJournalCaptureReasons(t *testing.T) {
	private := errors.New("synthetic private error")
	for _, tc := range []struct {
		name          string
		reader        io.Reader
		waitErr, want error
	}{
		{"success", strings.NewReader("fixture"), nil, nil},
		{"size", strings.NewReader(strings.Repeat(" ", envelopeLimit+1)), nil, errJournalSize},
		{"read", iotest.ErrReader(private), nil, errJournalRead},
		{"exit", strings.NewReader("synthetic private stdout"), private, errJournalCommand},
		{"size_before_wait", strings.NewReader(strings.Repeat(" ", envelopeLimit+1)), private, errJournalSize},
		{"read_before_wait", iotest.ErrReader(private), private, errJournalRead},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cancelled, waited := false, false
			raw, err := finishJournalCapture(tc.reader, func() { cancelled = true }, func() error {
				waited = true
				if cancelled != (tc.want == errJournalSize || tc.want == errJournalRead) {
					t.Fatal("incorrect cancellation at wait")
				}
				return tc.waitErr
			})
			if !waited || err != tc.want || (err != nil && raw != nil) || (err == nil && string(raw) != "fixture") {
				t.Fatal("unexpected capture result")
			}
		})
	}
	t.Run("start", func(t *testing.T) {
		cmd := exec.Command(t.TempDir() + "/missing-synthetic-command")
		raw, err := captureJournalEnvelope(cmd, func() {})
		if err != errJournalCommand || raw != nil {
			t.Fatal("unexpected start failure")
		}
	})
}
