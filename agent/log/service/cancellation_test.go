// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0
package service

import (
	"context"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ToppyMicroServices/agents-secure-binding/v2/agent/cvms"
	"github.com/ToppyMicroServices/agents-secure-binding/v2/agent/log"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestEnqueueContext(t *testing.T) {
	for _, method := range []string{"SendLog", "SendEvent"} {
		for _, tc := range []struct {
			name    string
			blocked bool
			code    codes.Code
		}{
			{"cancelled", false, codes.Canceled},
			{"expired", false, codes.DeadlineExceeded},
			{"cancel-blocked", true, codes.Canceled},
			{"expire-blocked", true, codes.DeadlineExceeded},
			{"resume", true, codes.OK},
		} {
			t.Run(method+"/"+tc.name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					queue := make(chan *cvms.ClientStreamMessage, 1)
					s := New(nil, nil, queue)
					ctx, cancel := context.WithCancel(t.Context())
					defer cancel()
					if tc.code == codes.DeadlineExceeded {
						var stop context.CancelFunc
						ctx, stop = context.WithTimeout(ctx, time.Second)
						defer stop()
					}
					interrupt := func() {
						if tc.code == codes.Canceled {
							cancel()
						} else {
							<-ctx.Done()
						}
					}
					held := &cvms.ClientStreamMessage{}
					if tc.blocked {
						queue <- held
					} else {
						interrupt()
					}
					done := make(chan error, 1)
					go func() {
						var err error
						if method == "SendLog" {
							_, err = s.SendLog(ctx, &log.LogEntry{Message: "notice"})
						} else {
							_, err = s.SendEvent(ctx, &log.EventEntry{Status: "ready"})
						}
						done <- err
					}()
					synctest.Wait()
					if tc.blocked {
						require.Empty(t, done)
						if tc.code == codes.OK {
							require.Same(t, held, <-queue)
						} else {
							interrupt()
						}
						synctest.Wait()
					}
					if len(done) == 0 && tc.blocked && tc.code != codes.OK {
						<-queue // Release a broken implementation before failing.
						t.Fatal("send remained blocked after cancellation")
					}
					require.Len(t, done, 1)
					require.Equal(t, tc.code, status.Code(<-done))
					if tc.code == codes.OK {
						require.Len(t, queue, 1)
						if method == "SendLog" {
							require.Equal(t, "notice", (<-queue).GetAgentLog().GetMessage())
						} else {
							require.Equal(t, "ready", (<-queue).GetAgentEvent().GetStatus())
						}
					} else if tc.blocked {
						require.Same(t, held, <-queue)
					}
					require.Empty(t, queue)
				})
			})
		}
	}
}
