// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ToppyMicroServices/agents-secure-binding/v2/pkg/operationjournal"
)

// Lookup returns RUNNING at both crash points. A separate append-only
// file observes the synthetic effect. The retry path cannot read this file.
func TestOperationSessionV2CrashAtDispatch(t *testing.T) {
	const (
		marker  = "ASB_TEST_OPERATION_CRASH_POINT"
		stopped = 73
		journal = "acceptance.json"
		sink    = "effects"
	)
	op := operationjournal.Reservation{
		OperationID:   "a2a-v2:" + strings.Repeat("1", 64),
		RequestDigest: "sha256:" + strings.Repeat("2", 64),
	}
	line := op.OperationID + " " + op.RequestDigest + "\n"
	open := func(t *testing.T, path string) *operationjournal.FileStore {
		t.Helper()
		store, err := operationjournal.OpenFileStore(path)
		if err != nil {
			t.Fatal(err)
		}
		return store
	}
	ctx := t.Context()
	if point := os.Getenv(marker); point != "" {
		store := open(t, journal)
		session := newOperationSessionV2(ctx, newOperationAcceptanceTestClient(t, store), op)
		deadline := time.Now().Add(time.Minute)
		if err := session.MarkUsed(testReplayKeyV2("first"), deadline); err != nil {
			t.Fatal(err)
		}
		_, err := session.executeOnce(ctx, deadline, time.Now, func(context.Context) (operationResultV2, error) {
			if point == "before" {
				os.Exit(stopped)
			}
			if point != "after" {
				t.Fatal("unknown crash point")
			}
			file, err := os.OpenFile(sink, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = file.WriteString(line); err != nil {
				t.Fatal(err)
			}
			if err = file.Sync(); err != nil {
				t.Fatal(err)
			}
			if err = file.Close(); err != nil {
				t.Fatal(err)
			}
			os.Exit(stopped)
			return operationResultV2{}, nil
		})
		t.Fatalf("child did not reach dispatch: %v", err)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, point := range []string{"before", "after"} {
		t.Run(point, func(t *testing.T) {
			dir := t.TempDir()
			child := exec.CommandContext(ctx, self, "-test.run=^TestOperationSessionV2CrashAtDispatch$")
			child.Dir = dir
			child.Env = append(os.Environ(), marker+"="+point)
			out, err := child.CombinedOutput()
			var status *exec.ExitError
			if !errors.As(err, &status) || status.ExitCode() != stopped {
				t.Fatalf("expected child exit %d, got %v: %s", stopped, err, out)
			}
			store := open(t, filepath.Join(dir, journal))
			retry := newOperationSessionV2(ctx, newOperationAcceptanceTestClient(t, store), op)
			checkOutcome := func() {
				t.Helper()
				record, err := store.Lookup(ctx, op.OperationID, op.RequestDigest)
				if err != nil || record.State != operationjournal.StateRunning {
					t.Fatalf("reopened journal: %v, %v", record.State, err)
				}
				got, err := os.ReadFile(filepath.Join(dir, sink))
				if point == "before" {
					if !errors.Is(err, os.ErrNotExist) {
						t.Fatalf("expected no effect, got %q, %v", got, err)
					}
				} else if err != nil || string(got) != line {
					t.Fatalf("expected one effect, got %q, %v", got, err)
				}
			}
			checkOutcome()
			deadline := time.Now().Add(time.Minute)
			if err := retry.MarkUsed(testReplayKeyV2("retry"), deadline); err != nil {
				t.Fatal(err)
			}
			_, err = retry.executeOnce(ctx, deadline, time.Now, func(context.Context) (operationResultV2, error) {
				t.Fatal("retry dispatched an unresolved operation")
				return operationResultV2{}, nil
			})
			var unresolved *operationStateV2Error
			if !errors.As(err, &unresolved) || unresolved.Record.State != operationjournal.StateRunning {
				t.Fatalf("expected unresolved RUNNING, got %v", err)
			}
			checkOutcome()
		})
	}
}
