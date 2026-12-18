//go:build linux && awsiam_live

// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0

package s3product

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	lp "github.com/ToppyMicroServices/agents-secure-binding/v2/pkg/leastprivilege"
)

const (
	stsExpiredCode         = "ExpiredToken"
	stsExpiredIdentityCode = "InvalidIdentityToken (token_expired)"
	stsDeniedCode          = "AccessDenied"
)

// The real issuer's original token is first accepted, then allowed to expire.
// Its unverified exp claim schedules the wait; AWS's diagnostic proves denial.
func TestLiveSystemdIdentityRecovery(t *testing.T) {
	if os.Getenv("ASB_AWS_LIVE_CONFIRM") != liveAWSConfirmation || os.Getenv("ASB_S3_SYSTEMD_LIVE") != "1" {
		t.Skip("explicit live fixture and disposable systemd runner required")
	}
	if os.Geteuid() != 0 || os.Getenv("TMPDIR") != "/var/lib/asb-s3/qa" {
		t.Fatal("isolated root harness and private state fixtures required")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 22*time.Minute)
	defer cancel()
	fixture, solution, action := loadLiveProductFixture(t, ctx)
	token, err := privateFile(fixture.WebIdentityTokenFile, 64<<10)
	if err != nil {
		t.Fatal("projected identity unavailable")
	}
	parts := strings.Split(strings.TrimSpace(string(token)), ".")
	var claims struct {
		Expires int64 `json:"exp"`
	}
	if len(parts) != 3 {
		t.Fatal("identity format unavailable")
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || json.Unmarshal(raw, &claims) != nil {
		t.Fatal("identity expiry unavailable")
	}
	expires := time.Unix(claims.Expires, 0)
	if time.Until(expires) < time.Minute || time.Until(expires) > 12*time.Minute {
		t.Fatal("identity lifetime is outside this bounded qualification window")
	}
	h := newLiveProduct(t, ctx, os.Getenv("ASB_S3_LIVE_BINARY"))
	h.config.ProfileFile = h.write(t, "profile.json", fixture.Specification)
	h.config.AWSCLI, h.config.WebIdentityTokenFile = fixture.CLIPath, fixture.WebIdentityTokenFile
	var initial lp.SQLiteStatus
	h.admin(t, &initial, "init-store", "--directory", h.config.StoreDirectory)
	h.configure(t, initial.Namespace, action, solution.ProblemDigest)
	mandates := []lp.Mandate{h.mandate, h.mandate, h.mandate}
	for i := range mandates {
		mandates[i].ID += "-" + strconv.Itoa(i)
		mandates[i].ExpiresAt = time.Now().Add(30 * time.Minute).UTC().Truncate(time.Second)
	}
	h.config.MandatesFile = h.write(t, "mandates.json", liveJSON(t, mandates))
	if err := os.WriteFile("/etc/asb-s3/config.json", liveJSON(t, h.config), 0o600); err != nil {
		t.Fatal("cannot install private service configuration")
	}
	if err := exec.CommandContext(ctx, "chown", "-R", "asb-s3:asb-s3", "/var/lib/asb-s3", "/etc/asb-s3").Run(); err != nil {
		t.Fatal("cannot set dedicated service ownership")
	}
	h.transport = &http.Transport{TLSClientConfig: h.clientTLS.Clone(), MaxConnsPerHost: 1, MaxIdleConnsPerHost: 1, ForceAttemptHTTP2: false}
	h.client = &http.Client{Transport: h.transport, Timeout: 40 * time.Second}
	t.Cleanup(h.transport.CloseIdleConnections)
	systemctl(t, "daemon-reload")
	cleanupSystemdUnit(t, "asb-s3.service")
	systemctl(t, "enable", "--now", "asb-s3.service")
	waitProduct(t, h)
	pid := systemctl(t, "show", "asb-s3.service", "--property=MainPID", "--value")
	if pid == "0" || systemctl(t, "is-enabled", "asb-s3.service") != "enabled" {
		t.Fatal("installed service is not enabled and running")
	}
	assertLiveServiceIdentity(t, pid)
	selectOperation := func(i int) {
		h.mandate = mandates[i]
		h.operation.ID = initial.Namespace + "/read-" + strconv.Itoa(i)
		h.operation.MandateID = mandates[i].ID
	}
	selectOperation(0)
	first := h.execute(t, h.authorize(t, solution))
	t.Log("installed systemd service completed its first authorized AWS read")
	// IAM accepts OIDC JWTs for five minutes beyond exp to allow clock skew.
	// Wait beyond that documented window, with one additional minute of margin.
	// https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_providers_oidc.html
	const expiryAllowance = 6 * time.Minute
	timer := time.NewTimer(time.Until(expires.Add(expiryAllowance)))
	defer timer.Stop()
	select {
	case <-ctx.Done():
		t.Fatal("identity expiry deadline exceeded")
	case <-timer.C:
	}
	selectOperation(1)
	capability := h.authorize(t, solution)
	window := startDiagnosticWindow(t)
	status := <-executeAsync(t, h, capability)
	var before lp.SQLiteStatus
	h.admin(t, &before, "status", "--directory", h.config.StoreDirectory)

	if status != http.StatusConflict {
		t.Fatal("identity beyond the AWS clock-skew window did not leave an uncertain operation")
	}
	code := awaitSystemdSTSDiagnostic(t, ctx, window, stsExpiredCode, stsExpiredIdentityCode)
	if before.Operations != 2 || before.Uncertain != 1 || before.Accepted != 0 {
		t.Fatal("expired identity did not preserve consumed authority")
	}
	// This marker contains no identity material. The trusted runner projects a
	// fresh token atomically, then acknowledges via a separate private marker.
	if err := os.WriteFile("/var/lib/asb-s3/renew-request", []byte("renew\n"), 0o600); err != nil {
		t.Fatal("cannot request runner identity renewal")
	}
	deadline := time.Now().Add(time.Minute)
	for {
		if _, err := os.Stat("/var/lib/asb-s3/renew-ready"); err == nil {
			break
		}
		if time.Now().After(deadline) || ctx.Err() != nil {
			t.Fatal("runner identity renewal deadline exceeded")
		}
		time.Sleep(100 * time.Millisecond)
	}
	renewed, err := privateFile(fixture.WebIdentityTokenFile, 64<<10)
	if err != nil || sha256.Sum256(renewed) == sha256.Sum256(token) {
		t.Fatal("runner did not replace the projected identity")
	}
	// Renewal never clears UNKNOWN or permits replay of its consumed authority.
	if status := <-executeAsync(t, h, capability); status != http.StatusConflict {
		t.Fatal("renewal changed the old operation's uncertainty")
	}
	selectOperation(2)
	h.execute(t, h.authorize(t, solution))
	if systemctl(t, "show", "asb-s3.service", "--property=MainPID", "--value") != pid {
		t.Fatal("identity recovery restarted the service")
	}
	assertLiveServiceIdentity(t, pid)
	var final lp.SQLiteStatus
	h.admin(t, &final, "status", "--directory", h.config.StoreDirectory)
	if final.Operations != 3 || final.Uncertain != 1 || final.Accepted != 0 {
		t.Fatal("recovered service lost execution history")
	}
	var retained lp.ExecutionRecord
	h.admin(t, &retained, "inspect", "--directory", h.config.StoreDirectory, "--operation", first.OperationID, "--request-digest", first.RequestDigest)
	if retained != first {
		t.Fatal("first receipt changed across identity expiry")
	}
	systemctl(t, "stop", "asb-s3.service")
	if systemctl(t, "show", "asb-s3.service", "--property=MainPID", "--value") != "0" {
		t.Fatal("installed service did not stop")
	}
	report := map[string]any{
		"schema": "asb.s3-systemd-live-evidence/v1", "os": "Linux", "installed_unit": true,
		"nonroot": true, "no_new_privileges": true, "effective_capabilities_zero": true,
		"initial_authorized_read": true, "aws_expiry_code": code, "natural_expiry_denied": true,
		"expiry_allowance_seconds": int(expiryAllowance.Seconds()),
		"atomic_identity_renewal":  true, "same_process_recovered": true, "renewed_authorized_read": true,
		"old_operation_conflict": true, "uncertain_records": final.Uncertain, "completed_reads": 2,
		"first_receipt_retained": true, "service_stopped": true,
		"organization_deployment_qualified": false, "physical_power_loss_tested": false,
	}
	if err := os.WriteFile("/var/lib/asb-s3/systemd-result.json", liveJSON(t, report), 0o600); err != nil {
		t.Fatal("cannot save bounded systemd evidence")
	}
	t.Log("real AWS expiry denied; renewed identity enabled a new read without restart; UNKNOWN and prior receipt retained")
}

func assertLiveServiceIdentity(t *testing.T, pid string) {
	t.Helper()
	if _, err := strconv.Atoi(pid); err != nil {
		t.Fatal("invalid service PID")
	}
	identity, err := user.Lookup("asb-s3")
	if err != nil || identity.Uid == "" || identity.Uid == "0" {
		t.Fatal("dedicated service UID unavailable")
	}
	uid := identity.Uid
	raw, err := os.ReadFile(filepath.Join("/proc", pid, "status"))
	if err != nil {
		t.Fatal("service identity unavailable")
	}
	fields := make(map[string][]string)
	for line := range strings.SplitSeq(string(raw), "\n") {
		parts := strings.Fields(line)
		if len(parts) > 1 {
			fields[parts[0]] = parts[1:]
		}
	}
	if strings.Join(fields["Uid:"], ",") != strings.Join([]string{uid, uid, uid, uid}, ",") ||
		strings.Join(fields["NoNewPrivs:"], "") != "1" || strings.Join(fields["CapEff:"], "") != "0000000000000000" {
		t.Fatal("service did not retain its unprivileged identity")
	}
}

// The isolated runner owns this service invocation. The offline check
// observes it from its first message, including any startup diagnostics.
type diagnosticWindow []string

func serviceInvocation(t *testing.T) diagnosticWindow {
	t.Helper()
	id := systemctl(t, "show", "asb-s3.service", "--property=InvocationID", "--value")
	if b, err := hex.DecodeString(id); err != nil || len(b) != 16 || id == strings.Repeat("0", 32) {
		t.Fatal("missing systemd invocation")
	}
	return diagnosticWindow{"--namespace=asb-s3", "--quiet", "--no-pager", "_SYSTEMD_UNIT=asb-s3.service", "_SYSTEMD_INVOCATION_ID=" + id}
}

// The separate opt-in expiry probe must exclude preceding messages from
// this same invocation. No operation ID or result is used as a lookup key.
func startDiagnosticWindow(t *testing.T) diagnosticWindow {
	t.Helper()
	args := serviceInvocation(t)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "journalctl", append(args, "--lines=1", "--output=json", "--output-fields=__CURSOR")...).Output()
	if err != nil || len(out) > 64<<10 {
		t.Fatal("journal baseline unavailable")
	}
	if len(bytes.TrimSpace(out)) != 0 {
		var entry struct {
			Cursor string `json:"__CURSOR"`
		}
		if json.Unmarshal(out, &entry) != nil || entry.Cursor == "" {
			t.Fatal("invalid journal cursor")
		}
		args = append(args, "--after-cursor="+entry.Cursor)
	}
	return args
}

func (w diagnosticWindow) read(t *testing.T, ctx context.Context) []byte {
	t.Helper()
	raw, err := exec.CommandContext(ctx, "journalctl", append(w, "--output=cat", "--lines=33")...).Output()
	if err != nil || len(raw) > 64<<10 || bytes.Count(raw, []byte{'\n'}) > 32 {
		t.Fatal("bounded service diagnostics unavailable or incomplete")
	}
	return raw
}

func (w diagnosticWindow) checkStopped(t *testing.T, want ...string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	for {
		raw := w.read(t, ctx)
		if bytes.Count(raw, []byte{'\n'}) >= len(want) {
			checkO09Events(t, raw, want...)
			return
		}
		select {
		case <-ctx.Done():
			t.Fatal("missing required journal events")
		case <-time.After(100 * time.Millisecond):
		}
	}
}

func awaitSystemdSTSDiagnostic(t *testing.T, ctx context.Context, window diagnosticWindow, expected ...string) string {
	t.Helper()
	deadline, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var decoded int
	observed := "none"
	logged := false
	for deadline.Err() == nil {
		raw := window.read(t, deadline)
		decoded = 0
		for _, line := range strings.Split(string(raw), "\n") {
			var event diagnosticEvent
			if json.Unmarshal([]byte(line), &event) != nil {
				continue
			}
			decoded++
			if event.Stage != "sts" {
				continue
			}
			// Failure logs contain only a fixed vocabulary, never raw journal text.
			switch event.Code {
			case stsExpiredCode, stsExpiredIdentityCode, stsDeniedCode, "InvalidIdentityToken", "IDPRejectedClaim", "unclassified failure", "request_failed":
				observed = event.Code
			default:
				observed = "other"
			}
			if !logged {
				t.Logf("sts_diagnostic code=%s", observed)
				if cli := event.CLI; cli != nil {
					label := func(value string, allowed ...string) string {
						if slices.Contains(allowed, value) {
							return value
						}
						return "other"
					}
					t.Logf("cli_diagnostic exit_code=%d failure=%s format=%s parse=%s provider_code=%s stderr_bytes=%d stderr_limit_exceeded=%t stdout_limit_exceeded=%t",
						cli.ExitCode,
						label(cli.Failure, "exit", "deadline", "cancelled", "launch_or_io"),
						label(cli.Format, "empty", "json", "invalid_json", "legacy", "traceback", "cli_text", "text"),
						label(cli.Parse, "classified", "unknown_code", "missing_code", "invalid_fields", "invalid_json", "unrecognized"),
						label(cli.ProviderCode, "", "ExpiredToken", "ExpiredTokenException", "InvalidIdentityToken", "AccessDenied", "IDPCommunicationError", "IDPRejectedClaim", "MalformedPolicyDocument", "PackedPolicyTooLarge", "RegionDisabled", "Throttling", "ValidationError"),
						cli.StderrBytes, cli.StderrLimitExceeded, cli.StdoutLimitExceeded)
				} else {
					t.Fatal("STS failure is missing CLI diagnostic metadata")
				}
				logged = true
			}
			if slices.Contains(expected, event.Code) {
				return event.Code
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("expected STS diagnostic unavailable: decoded_events=%d bounded_sts_code=%s", decoded, observed)
	return ""
}
