// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0
package log

import (
	"context"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ToppyMicroServices/agents-secure-binding/v2/agent/log"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

type retryCollector struct {
	attempt func(context.Context, *timestamppb.Timestamp) error
}

func (c retryCollector) SendLog(ctx context.Context, entry *log.LogEntry, _ ...grpc.CallOption) (*emptypb.Empty, error) {
	return nil, c.attempt(ctx, entry.Timestamp)
}

func (c retryCollector) SendEvent(ctx context.Context, entry *log.EventEntry, _ ...grpc.CallOption) (*emptypb.Empty, error) {
	return nil, c.attempt(ctx, entry.Timestamp)
}

func TestRetryContext(t *testing.T) {
	for _, method := range []string{"SendLog", "SendEvent"} {
		for _, tc := range []struct {
			name  string
			after time.Duration
			code  codes.Code
			calls int
		}{
			{"cancelled", 0, codes.Canceled, 0},
			{"expired", 0, codes.DeadlineExceeded, 0},
			{"cancel-backoff", 50 * time.Millisecond, codes.Canceled, 1},
			{"expire-backoff", 50 * time.Millisecond, codes.DeadlineExceeded, 1},
			{"exhausted", 11100 * time.Millisecond, codes.Unavailable, 11},
		} {
			t.Run(method+"/"+tc.name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					ctx, cancel := context.WithCancel(t.Context())
					defer cancel()
					switch tc.code {
					case codes.Canceled:
						if tc.after == 0 {
							cancel()
						} else {
							time.AfterFunc(tc.after, cancel)
						}
					case codes.DeadlineExceeded:
						var stop context.CancelFunc
						ctx, stop = context.WithTimeout(ctx, tc.after)
						defer stop()
					}
					start := time.Now()
					// The last attempt follows the tenth without another sleep.
					offsets := []int64{0, 100, 300, 700, 1500, 3100, 5100, 7100, 9100, 11100, 11100}
					calls := 0
					c := client{client: retryCollector{attempt: func(attempt context.Context, stamp *timestamppb.Timestamp) error {
						require.Less(t, calls, tc.calls)
						require.Equal(t, offsets[calls], time.Since(start).Milliseconds())
						require.True(t, start.Equal(stamp.AsTime()))
						if tc.code == codes.Unavailable {
							deadline, ok := attempt.Deadline()
							require.True(t, ok)
							require.Equal(t, 5*time.Second, time.Until(deadline))
						}
						calls++
						return status.Error(codes.Unavailable, "temporary")
					}}}
					var err error
					if method == "SendLog" {
						err = c.SendLog(ctx, &log.LogEntry{})
					} else {
						err = c.SendEvent(ctx, &log.EventEntry{})
					}
					require.Equal(t, tc.code, status.Code(err))
					require.Equal(t, tc.calls, calls)
					require.Equal(t, tc.after, time.Since(start))
				})
			})
		}
	}
}
