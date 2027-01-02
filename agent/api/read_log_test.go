// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0

//go:build !test

package api_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ToppyMicroServices/agents-secure-binding/v2/agent"
	"github.com/ToppyMicroServices/agents-secure-binding/v2/agent/api"
)

type privateRead struct {
	agent.Service
	state string
	data  []byte
	err   error
}

func (r privateRead) State() string                          { return r.state }
func (r privateRead) Result(context.Context) ([]byte, error) { return r.data, r.err }

func TestO09ReadLogBoundary(t *testing.T) {
	for name, source := range map[string]privateRead{
		"one":     {state: "Complete", data: []byte("one")},
		"other":   {state: "Complete", data: []byte("a different private result")},
		"failure": {state: "Failed", err: errors.New("synthetic private decision")},
		"denial":  {state: "Complete", err: agent.ErrUndeclaredConsumer},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var out bytes.Buffer
				logger := slog.New(slog.NewJSONHandler(&out, &slog.HandlerOptions{Level: slog.LevelDebug}))
				svc := api.LoggingMiddleware(source, logger)
				now := time.Now().Format(time.RFC3339Nano)
				state := svc.State()
				data, err := svc.Result(t.Context())
				if state != source.state || !bytes.Equal(data, source.data) || err != source.err {
					t.Fatal("private response changed")
				}
				want := fmt.Sprintf(`{"time":%q,"level":"DEBUG","msg":"Method State completed"}
{"time":%q,"level":"INFO","msg":"Method Result completed"}
`, now, now)
				if out.String() != want {
					t.Fatalf("unexpected ordinary read diagnostics (state=%t, caller error=%t)",
						bytes.Contains(out.Bytes(), []byte(state)), err != nil && bytes.Contains(out.Bytes(), []byte(err.Error())))
				}
			})
		})
	}
}
