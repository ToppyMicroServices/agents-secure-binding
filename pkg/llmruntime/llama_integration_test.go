// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0

package llmruntime

import (
	"context"
	"os"
	"testing"
	"time"
)

// This opt-in check expects a locally pinned llama-server and a tiny GGUF
// that produces a bounded plain-text response. It never fetches model data.
func TestManagedLlamaSlotIntegration(t *testing.T) {
	if os.Getenv("ASB_TEST_LLAMA_SERVER") == "" {
		t.Skip("set ASB_TEST_LLAMA_SERVER and supply pinned local fixtures")
	}
	ctx := t.Context()
	parent, stopServer := context.WithCancel(ctx)
	defer stopServer()
	g, err := NewManagedGGUF(parent, ManagedGGUFConfig{
		ServerPath:   os.Getenv("ASB_TEST_LLAMA_SERVER"),
		ServerSHA256: os.Getenv("ASB_TEST_LLAMA_SERVER_SHA256"),
		ModelPath:    os.Getenv("ASB_TEST_LLAMA_GGUF"),
		ModelSHA256:  os.Getenv("ASB_TEST_LLAMA_GGUF_SHA256"),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := g.Close(); err != nil {
			t.Error(err)
		}
	}()
	input := Request{Input: "This is a synthetic fixture"}
	for _, mode := range []string{"manual", "end", "cancel", "one-shot"} {
		t.Run(mode, func(t *testing.T) {
			lifetime, cancel := context.WithCancel(ctx)
			defer cancel()
			if mode == "one-shot" {
				if _, err := g.Generate(lifetime, input); err != nil {
					t.Fatal(err)
				}
			} else {
				session, err := g.BeginKVSession(lifetime)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := session.Generate(ctx, input); err != nil {
					t.Fatal(err)
				}
				before, err := g.slotTokens(ctx, true)
				if err != nil || before < 1 {
					t.Fatalf("expected a populated slot, got %d, %v", before, err)
				}
				t.Logf("retained prompt tokens before cleanup: %d", before)
				switch mode {
				case "manual":
					if err := session.Purge(ctx); err != nil {
						t.Fatal(err)
					}
				case "cancel":
					cancel()
					deadline := time.Now().Add(2 * slotCheckTimeout)
					for {
						g.slotMu.Lock()
						released := g.active == nil
						g.slotMu.Unlock()
						if released {
							break
						}
						if time.Now().After(deadline) {
							t.Fatal("cancellation did not release the slot")
						}
						time.Sleep(10 * time.Millisecond)
					}
				}
				if err := session.Close(); err != nil {
					t.Fatal(err)
				}
			}
			if after, err := g.slotTokens(ctx, true); err != nil || after != 0 {
				t.Fatalf("expected an idle empty slot, got %d, %v", after, err)
			}
		})
	}
	t.Run("runtime-cancel", func(t *testing.T) {
		session, err := g.BeginKVSession(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := session.Generate(ctx, input); err != nil {
			t.Fatal(err)
		}
		stopServer()
		select {
		case <-g.wait:
		case <-time.After(2 * slotCheckTimeout):
			t.Fatal("server still running after parent cancellation")
		}
		// At this point the server is gone. Only a confirmation received
		// before process exit can satisfy the session's final Close.
		if err := session.Close(); err != nil {
			t.Fatal(err)
		}
		if err := g.Close(); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(g.dir); !os.IsNotExist(err) {
			t.Fatal("private slot directory still present")
		}
	})
}
