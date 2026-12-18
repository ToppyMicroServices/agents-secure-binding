// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0

package awsiam

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

type credentials struct {
	AccessKey, SecretKey, Token string
	Expiration                  time.Time
}

const (
	stsExpiredToken        = "ExpiredToken"
	stsUnclassifiedFailure = "unclassified failure"
	stsJSONFormat          = "json"
)

var keyPatternAWS = regexp.MustCompile(`^[A-Z0-9]{16,128}$`)

var webIdentityPattern = regexp.MustCompile(`^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$`)

var stsErrorPattern = regexp.MustCompile(`(?m)^(?:aws: \[ERROR\]: )?An error occurred \(([A-Za-z]+)\) when calling the (?:AssumeRole|AssumeRoleWithWebIdentity) operation:`)

// Only known codes and fixed reason labels may leave the CLI boundary. Never
// include raw diagnostics, which can contain identities or credential material.
func stsErrorDiagnostic(raw []byte) (string, CLIFailure) {
	detail := CLIFailure{ExitCode: -1, Format: "text", Parse: "unrecognized", StderrBytes: len(raw)}
	var response struct {
		Code    string
		Message string
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		detail.Format = "empty"
	} else if err := json.Unmarshal(raw, &response); err != nil {
		var fieldError *json.UnmarshalTypeError
		switch {
		case errors.As(err, &fieldError):
			detail.Format, detail.Parse = stsJSONFormat, "invalid_fields"
			return stsUnclassifiedFailure, detail
		case trimmed[0] == '{' || trimmed[0] == '[':
			detail.Format, detail.Parse = "invalid_json", "invalid_json"
			return stsUnclassifiedFailure, detail
		case bytes.Contains(raw, []byte("Traceback (most recent call last):")):
			detail.Format = "traceback"
		case bytes.HasPrefix(trimmed, []byte("aws: [ERROR]:")):
			detail.Format = "cli_text"
		}
		// Older CLI versions ignore AWS_CLI_ERROR_FORMAT; retain their format.
		if match := stsErrorPattern.FindSubmatch(raw); len(match) == 2 {
			response.Code = string(match[1])
			detail.Format = "legacy"
		} else {
			// Do not classify a partially decoded or malformed JSON document.
			return stsUnclassifiedFailure, detail
		}
	} else {
		detail.Format = stsJSONFormat
	}
	if response.Code == "" {
		if detail.Format == stsJSONFormat {
			detail.Parse = "missing_code"
		}
		return stsUnclassifiedFailure, detail
	}
	code := normalizeSTSError(response.Code, response.Message)
	if code == stsUnclassifiedFailure {
		detail.Parse = "unknown_code"
	} else {
		detail.Parse, detail.ProviderCode = "classified", response.Code
	}
	return code, detail
}

func normalizeSTSError(code, message string) string {
	switch code {
	case "ExpiredTokenException":
		// The CLI STS model names this ExpiredTokenException; the API reference
		// calls it ExpiredToken. Keep one bounded diagnostic for both spellings.
		return stsExpiredToken
	case "InvalidIdentityToken":
		// Match documented AWS reasons, but discard all URLs and identity details.
		for _, reason := range []struct{ prefix, label string }{
			{"No OpenIDConnect provider found in your account", "oidc_provider_not_found"},
			{"Incorrect token audience", "audience_mismatch"},
			{"Couldn't retrieve verification key from your identity provider", "verification_key_unavailable"},
			{"OpenIDConnect provider's HTTPS certificate doesn't match configured thumbprint", "provider_certificate_mismatch"},
			{"Token is expired", "token_expired"},
			{"The ID Token provided is not a valid JWT", "malformed_token"},
		} {
			if strings.HasPrefix(message, reason.prefix) {
				return code + " (" + reason.label + ")"
			}
		}
		return code
	case "AccessDenied", stsExpiredToken, "IDPCommunicationError", "IDPRejectedClaim", "MalformedPolicyDocument", "PackedPolicyTooLarge", "RegionDisabled", "Throttling", "ValidationError":
		return code
	}
	return stsUnclassifiedFailure
}

func safeCredential(value string, max int) bool {
	if value == "" || len(value) > max {
		return false
	}
	for _, r := range value {
		if r < 0x21 || r > 0x7e {
			return false
		}
	}
	return true
}

// staticProfile extracts only three static keys from the explicitly named
// profile. Nothing here discovers ~/.aws, source_profile or credential_process.
func staticProfile(raw []byte, profile string) ([]byte, error) {
	if len(raw) == 0 || len(raw) > 64<<10 {
		return nil, ErrProvider
	}
	section := ""
	found := false
	values := map[string]string{}
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") {
			if !strings.HasSuffix(line, "]") {
				return nil, ErrProvider
			}
			section = strings.TrimSpace(line[1 : len(line)-1])
			if section == profile {
				if found {
					return nil, ErrProvider
				}
				found = true
			}
			continue
		}
		if section != profile {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		key = strings.TrimSpace(key)
		value = strings.TrimSpace(value)
		if !ok || (key != "aws_access_key_id" && key != "aws_secret_access_key" && key != "aws_session_token") || values[key] != "" || !safeCredential(value, 16384) {
			return nil, ErrProvider
		}
		values[key] = value
	}
	if !found || !keyPatternAWS.MatchString(values["aws_access_key_id"]) || !safeCredential(values["aws_secret_access_key"], 128) {
		return nil, ErrProvider
	}
	text := "[" + profile + "]\naws_access_key_id=" + values["aws_access_key_id"] + "\naws_secret_access_key=" + values["aws_secret_access_key"] + "\n"
	if token := values["aws_session_token"]; token != "" {
		text += "aws_session_token=" + token + "\n"
	}
	return []byte(text), nil
}

type boundedOutput struct {
	data     []byte
	limit    int
	exceeded bool
}

func (b *boundedOutput) Write(p []byte) (int, error) {
	if len(p) > b.limit-len(b.data) {
		b.exceeded = true
		return 0, ErrProvider
	}
	b.data = append(b.data, p...)
	return len(p), nil
}

func readPrivateSource(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, ErrProvider
	}
	info, statErr := f.Stat()
	if statErr != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		f.Close()
		return nil, ErrProvider
	}
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	f.Close()
	if err != nil || int64(len(raw)) > limit {
		clear(raw)
		return nil, ErrProvider
	}
	return raw, nil
}

func (e *Executor) assume(ctx context.Context, policy []byte) (result credentials, resultErr error) {
	stage, code := "identity", "source_unavailable"
	var cli *CLIFailure
	defer func() {
		if resultErr != nil {
			resultErr = &providerError{stage: stage, code: code, cause: resultErr, cli: cli}
		}
	}()
	dir, err := os.MkdirTemp("", "asb-aws-session-")
	if err != nil {
		return credentials{}, ErrProvider
	}
	defer os.RemoveAll(dir)
	credentialFile := filepath.Join(dir, "credentials")
	configFile := filepath.Join(dir, "config")
	if err := os.WriteFile(credentialFile, nil, 0o600); err != nil {
		return credentials{}, ErrProvider
	}
	if err := os.WriteFile(configFile, []byte{}, 0o600); err != nil {
		return credentials{}, ErrProvider
	}
	// Session names can appear in provider logs. Keep the existing shape
	// without exposing an operation ID or a stable derivative of it.
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return credentials{}, ErrProvider
	}
	name := "asb-" + hex.EncodeToString(nonce[:])
	args := []string{"--region", e.profile.spec.Region, "--endpoint-url", "https://sts." + e.profile.spec.Region + ".amazonaws.com", "--output", "json", "--no-cli-pager", "--no-cli-auto-prompt"}
	if e.config.WebIdentityTokenFile != "" {
		raw, readErr := readPrivateSource(e.config.WebIdentityTokenFile, 20001)
		if readErr != nil {
			return credentials{}, readErr
		}
		defer clear(raw)
		token := bytes.TrimSpace(raw)
		if len(token) < 4 || len(token) > 20000 || !webIdentityPattern.Match(token) {
			return credentials{}, ErrProvider
		}
		tokenFile := filepath.Join(dir, "web-identity-token")
		if err := os.WriteFile(tokenFile, token, 0o600); err != nil {
			return credentials{}, ErrProvider
		}
		args = append(args, "--no-sign-request", "sts", "assume-role-with-web-identity", "--web-identity-token", "file://"+tokenFile)
	} else {
		raw, readErr := readPrivateSource(e.config.CredentialsFile, 64<<10)
		if readErr != nil {
			return credentials{}, readErr
		}
		defer clear(raw)
		static, profileErr := staticProfile(raw, e.profile.spec.CredentialProfile)
		if profileErr != nil {
			return credentials{}, profileErr
		}
		defer clear(static)
		if err := os.WriteFile(credentialFile, static, 0o600); err != nil {
			return credentials{}, ErrProvider
		}
		args = append(args, "--profile", e.profile.spec.CredentialProfile, "sts", "assume-role")
	}
	args = append(args, "--role-arn", e.profile.spec.RoleARN, "--role-session-name", name, "--duration-seconds", "900", "--policy", string(policy), "--query", "Credentials")
	stage, code = "sts", "request_failed"
	cmd := exec.CommandContext(ctx, e.config.Path, args...)
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LANG=C", "AWS_CONFIG_FILE=" + configFile, "AWS_SHARED_CREDENTIALS_FILE=" + credentialFile, "AWS_EC2_METADATA_DISABLED=true", "AWS_STS_REGIONAL_ENDPOINTS=regional", "AWS_MAX_ATTEMPTS=1", "AWS_PAGER=", "AWS_CLI_AUTO_PROMPT=off", "AWS_CLI_ERROR_FORMAT=json"}
	cmd.Dir = dir
	cmd.WaitDelay = time.Second
	confineCommand(cmd)
	output := &boundedOutput{limit: 64 << 10}
	diagnostic := &boundedOutput{limit: 16 << 10}
	defer func() { clear(diagnostic.data) }()
	cmd.Stdout = output
	cmd.Stderr = diagnostic
	if err := cmd.Run(); err != nil {
		clear(output.data)
		parsed, detail := stsErrorDiagnostic(diagnostic.data)
		detail.Failure = "launch_or_io"
		detail.StderrLimitExceeded, detail.StdoutLimitExceeded = diagnostic.exceeded, output.exceeded
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			detail.ExitCode, detail.Failure = exit.ExitCode(), "exit"
		}
		cli = &detail
		if ctx.Err() != nil {
			detail.Failure = "cancelled"
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				detail.Failure = "deadline"
			}
			return credentials{}, ctx.Err()
		}
		if exit != nil {
			code = parsed
			return credentials{}, fmt.Errorf("%w: STS CLI exit %d: %s", ErrProvider, exit.ExitCode(), code)
		}
		return credentials{}, fmt.Errorf("%w: STS CLI could not complete", ErrProvider)
	}
	defer clear(output.data)
	code = "invalid_response"
	var response struct {
		AccessKeyID     string `json:"AccessKeyId"`
		SecretAccessKey string `json:"SecretAccessKey"`
		SessionToken    string `json:"SessionToken"`
		Expiration      string `json:"Expiration"`
	}
	if err := strictJSON(output.data, &response, 64<<10); err != nil {
		return credentials{}, fmt.Errorf("%w: invalid STS credential response", ErrProvider)
	}
	expiry, err := time.Parse(time.RFC3339, response.Expiration)
	if err != nil || !e.clock().Before(expiry) || expiry.After(e.clock().Add(17*time.Minute)) || !strings.HasPrefix(response.AccessKeyID, "ASIA") || !keyPatternAWS.MatchString(response.AccessKeyID) || !safeCredential(response.SecretAccessKey, 128) || !safeCredential(response.SessionToken, 16384) {
		return credentials{}, fmt.Errorf("%w: invalid STS credential values or expiry", ErrProvider)
	}
	return credentials{response.AccessKeyID, response.SecretAccessKey, response.SessionToken, expiry}, nil
}

// signRequest implements only the no-query S3 GET used by this profile. Keys
// are already restricted to unreserved ASCII and slash, so escaping is exact.
func signRequest(req *http.Request, c credentials, region string, now time.Time) {
	payload := sha256.Sum256(nil)
	req.Header.Set("X-Amz-Content-Sha256", hex.EncodeToString(payload[:]))
	req.Header.Set("X-Amz-Date", now.UTC().Format("20060102T150405Z"))
	if c.Token != "" {
		req.Header.Set("X-Amz-Security-Token", c.Token)
	}
	names := []string{"host"}
	for name := range req.Header {
		names = append(names, strings.ToLower(name))
	}
	slices.Sort(names)
	var headers strings.Builder
	for _, name := range names {
		value := req.Header.Get(name)
		if name == "host" {
			value = req.URL.Host
		}
		headers.WriteString(name + ":" + strings.Join(strings.Fields(value), " ") + "\n")
	}
	signed := strings.Join(names, ";")
	canonical := strings.Join([]string{http.MethodGet, req.URL.EscapedPath(), "", headers.String(), signed, hex.EncodeToString(payload[:])}, "\n")
	hash := sha256.Sum256([]byte(canonical))
	day := now.UTC().Format("20060102")
	scope := day + "/" + region + "/s3/aws4_request"
	toSign := "AWS4-HMAC-SHA256\n" + now.UTC().Format("20060102T150405Z") + "\n" + scope + "\n" + hex.EncodeToString(hash[:])
	key := mac([]byte("AWS4"+c.SecretKey), day)
	key = mac(key, region)
	key = mac(key, "s3")
	key = mac(key, "aws4_request")
	signature := hex.EncodeToString(mac(key, toSign))
	req.Header.Set("Authorization", fmt.Sprintf("AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s", c.AccessKey, scope, signed, signature))
}

func mac(key []byte, value string) []byte {
	h := hmac.New(sha256.New, key)
	_, _ = io.Copy(h, bytes.NewBufferString(value))
	return h.Sum(nil)
}
