// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0

package sbaipv2

import (
	"bytes"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"testing"
)

// Exercise the distinction between the shared channel handle and the
// context-specific output in two_distinct_tasks_on_same_channel.
func TestExporterContextsOnOneChannel(t *testing.T) {
	peer := make(chan tls.ConnectionState, 1)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		peer <- *r.TLS
		w.WriteHeader(http.StatusNoContent)
	}))
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	srv.StartTLS()
	defer srv.Close()
	resp, err := srv.Client().Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	client, server := resp.TLS, <-peer
	const label = "EXPERIMENTAL-ASB-Local-Context-Check"
	base := ContextInputs{
		EndpointRole: "client-tls-endpoint", InteractionType: "agent-to-tool",
		ProtocolID: "https-jws-direct-v2", Audience: "https://verifier.example/api",
		TaskContext: []byte("task-a"), TargetContext: []byte("target-a"),
		VerifierNonce: bytes.Repeat([]byte{1}, MinVerifierNonceLength),
	}
	secondTask := func(v *ContextInputs) {
		v.TaskContext = []byte("task-b")
		v.TargetContext = []byte("target-b")
		v.VerifierNonce = bytes.Repeat([]byte{2}, MinVerifierNonceLength)
	}
	seenContext, seenOutput := map[string]string{}, map[string]string{}
	for _, tc := range []struct {
		name   string
		change func(*ContextInputs)
	}{
		{"baseline", func(*ContextInputs) {}},
		{"task", func(v *ContextInputs) { v.TaskContext = []byte("task-b") }},
		{"target", func(v *ContextInputs) { v.TargetContext = []byte("target-b") }},
		{"nonce", func(v *ContextInputs) { v.VerifierNonce = bytes.Repeat([]byte{2}, MinVerifierNonceLength) }},
		{"attempt", func(v *ContextInputs) { v.AttemptID = []byte("attempt") }},
		{"grant", func(v *ContextInputs) { v.GrantHash[0] = 1 }},
		{"second task and nonce", secondTask},
	} {
		v := base
		tc.change(&v)
		encoded, err := EncodeContext(v)
		if err != nil {
			t.Fatal(err)
		}
		a, err := client.ExportKeyingMaterial(label, encoded, ExporterLength)
		if err != nil {
			t.Fatal(err)
		}
		b, err := server.ExportKeyingMaterial(label, encoded, ExporterLength)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(a, b) {
			t.Fatalf("%s: endpoints disagree", tc.name)
		}
		if prev := seenContext[string(encoded)]; prev != "" {
			t.Fatalf("%s repeats context from %s", tc.name, prev)
		}
		if prev := seenOutput[string(a)]; prev != "" {
			t.Fatalf("%s repeats output from %s", tc.name, prev)
		}
		seenContext[string(encoded)], seenOutput[string(a)] = tc.name, tc.name
	}
}
