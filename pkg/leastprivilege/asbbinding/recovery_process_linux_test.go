// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0

package asbbinding

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"
	"time"
)

const effectTest = "TestO08AdmissionAtEffectBoundary"

// The transport log has its own oracle. Also check for any other output
// from the process, including writes outside the HTTP server's logger.
func TestO09RecoveryProcess(t *testing.T) {
	binary, err := os.Executable()
	if err != nil {
		t.Fatal("cannot locate test binary")
	}
	for _, selection := range []string{
		"revoked", "changed_policy", "success", "lost_reply", "lost_commit", "lost_refusal",
		"lost_commit|lost_refusal", "success|lost_commit",
	} {
		t.Run(selection, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			cmd := exec.CommandContext(ctx, binary, "-test.v", "-test.run=^"+effectTest+"$/^("+selection+")$")
			cmd.Dir = t.TempDir()
			cmd.Env = []string{"TMPDIR=" + cmd.Dir, "GOCOVERDIR=" + t.TempDir()}
			var stdout, stderr bytes.Buffer
			cmd.Stdout, cmd.Stderr = &stdout, &stderr
			err := cmd.Run()
			if err != nil || !recoveryTranscript(stdout.Bytes(), stderr.Bytes(), selection, testing.CoverMode() != "") {
				t.Fatalf("unexpected recovery process exit or output (stdout=%d stderr=%d)", stdout.Len(), stderr.Len())
			}
		})
	}
}

func recoveryTranscript(stdout, stderr []byte, selection string, coverage bool) bool {
	if len(stderr) != 0 {
		return false
	}
	const elapsed = " \\([0-9]+\\.[0-9]{2}s\\)\n"
	run := "=== RUN   " + effectTest + "\n"
	pass := "--- PASS: " + effectTest + elapsed
	for _, name := range strings.Split(selection, "|") {
		child := effectTest + "/" + regexp.QuoteMeta(name)
		run += "=== RUN   " + child + "\n"
		pass += "    --- PASS: " + child + elapsed
	}
	pattern := "^" + run + pass + "PASS\n"
	if coverage {
		// The ordinary CI matrix also runs coverage-instrumented binaries.
		pattern += "coverage: ([0-9]{1,2}\\.[0-9]|100\\.0)% of statements\n"
	}
	return regexp.MustCompile(pattern + "$").Match(stdout)
}

func TestO09ProcessControls(t *testing.T) {
	const run = "=== RUN   TestO08AdmissionAtEffectBoundary\n"
	const child = "=== RUN   TestO08AdmissionAtEffectBoundary/success\n"
	const pass = "--- PASS: TestO08AdmissionAtEffectBoundary (1.00s)\n" +
		"    --- PASS: TestO08AdmissionAtEffectBoundary/success (0.99s)\nPASS\n"
	const good = run + child + pass
	if !recoveryTranscript([]byte(good), nil, "success", false) ||
		!recoveryTranscript([]byte(good+"coverage: 42.0% of statements\n"), nil, "success", true) {
		t.Fatal("valid test transcript rejected")
	}
	for name, output := range map[string]string{
		"missing":   run + pass,
		"duplicate": run + child + child + pass,
		"skipped":   strings.Replace(good, "PASS:", "SKIP:", 1),
		"extra":     run + child + "synthetic outcome\n" + pass,
		"truncated": strings.TrimSuffix(good, "\n"),
		"coverage":  good + "coverage: 42.0% of statements\n",
	} {
		t.Run(name, func(t *testing.T) {
			if recoveryTranscript([]byte(output), nil, "success", false) {
				t.Fatal("unexpected output accepted")
			}
		})
	}
	if recoveryTranscript([]byte(good), []byte("synthetic outcome\n"), "success", false) ||
		recoveryTranscript([]byte(good), nil, "success|lost_commit", false) {
		t.Fatal("unexpected stderr or missing paired scenario accepted")
	}
}
