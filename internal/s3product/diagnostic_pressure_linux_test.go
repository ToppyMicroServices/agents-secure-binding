// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0

package s3product

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	lp "github.com/ToppyMicroServices/agents-secure-binding/v2/pkg/leastprivilege"
)

type heldDiagnosticWriter struct {
	bytes.Buffer
	release chan struct{}
}

func (w *heldDiagnosticWriter) Write(p []byte) (int, error) {
	<-w.release
	return w.Buffer.Write(p)
}

// Even when a new diagnostic would be dropped, its suppression count
// would be observable on the next record. Verify that channel as well.
func TestO09SuppressionUnderPressure(t *testing.T) {
	for _, state := range []lp.ExecutionState{lp.ExecutionSucceeded, lp.ExecutionFailed, lp.ExecutionUnknown} {
		t.Run(string(state), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				out := &heldDiagnosticWriter{release: make(chan struct{})}
				d := newDiagnostics(out)
				fill := func(n int) string {
					stamp := time.Now().UTC().Format(time.RFC3339Nano)
					for range n {
						d.emit("transport", "server_error")
					}
					synctest.Wait()
					return strings.Repeat(`{"time":"`+stamp+`","stage":"transport","code":"server_error"}`+"\n", n)
				}
				// Hold one write in progress. Fill the remaining slots in
				// the next window so the rate limit cannot mask overflow.
				want := fill(60)
				time.Sleep(30 * time.Second)
				want += fill(5)
				if len(d.queue) != 64 || cap(d.queue) != 64 || d.count != 5 || d.suppressed != 0 {
					t.Fatal("did not reach the queue boundary")
				}
				result := lp.EffectResult{State: state, EvidenceDigest: fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(state)))}
				var failure error
				if state == lp.ExecutionUnknown {
					result = lp.EffectResult{}
					failure = errors.New("synthetic private lost response")
				}
				calls := 0
				next := d.executor(func(context.Context, string, lp.Request, lp.Solution) (lp.EffectResult, error) {
					calls++
					return result, failure
				})
				got, err := next(t.Context(), "synthetic", lp.Request{}, lp.Solution{})
				if got != result || err != failure || calls != 1 || d.suppressed != 0 || len(d.queue) != 64 {
					t.Fatal("protected outcome affected queue state or dispatch")
				}
				d.emit("transport", "server_error")
				if d.suppressed != 1 {
					t.Fatal("ordinary overflow was not counted exactly once")
				}
				close(out.release)
				synctest.Wait()
				d.emit("shutdown", "draining")
				d.Close()
				<-d.done
				want += `{"time":"` + time.Now().UTC().Format(time.RFC3339Nano) + `","stage":"shutdown","code":"draining","suppressed":1}` + "\n"
				if out.String() != want {
					t.Fatal("unexpected diagnostic transcript after pressure")
				}
			})
		})
	}
}
