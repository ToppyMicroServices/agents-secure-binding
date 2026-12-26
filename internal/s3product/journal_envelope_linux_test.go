// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0

package s3product

import (
	"bytes"
	"encoding/json"
	"io"
	"maps"
	"regexp"
	"testing"
)

// Frozen policy for one stopped offline service invocation. Each field must
// occur once as a string. Host and process attributes in invariantFields are
// compared verbatim in memory, never printed. Unknown fields require review.
var invariantFields = map[string]bool{
	"_BOOT_ID": true, "_MACHINE_ID": true, "_HOSTNAME": true, "_RUNTIME_SCOPE": true,
	"_UID": true, "_GID": true, "_COMM": true, "_EXE": true, "_CMDLINE": true,
	"_CAP_EFFECTIVE": true, "_SYSTEMD_CGROUP": true, "_SYSTEMD_SLICE": true,
	"_SELINUX_CONTEXT": true, "_NAMESPACE": true, "SYSLOG_IDENTIFIER": true,
	"PRIORITY": true, "SYSLOG_FACILITY": true, "__SEQNUM_ID": true,
}

var (
	decimalField = regexp.MustCompile(`^[0-9]+$`)
	idField      = regexp.MustCompile(`^[0-9a-f]{32}$`)
	cursorField  = regexp.MustCompile(`^s=[0-9a-f]{32};i=[0-9a-f]+;b=[0-9a-f]{32};m=[0-9a-f]+;t=[0-9a-f]+;x=[0-9a-f]+$`)
)

// A second entry, repeated JSON key, array of multiple values, truncation,
// or absent capture control makes the entire invocation unqualified.
type journalIdentity struct{ invocation, pid, uid, gid string }

const (
	serviceExe    = "/usr/local/bin/asb-s3"
	envelopeLimit = 64 << 10
)

// The unit uses ExecStart directly, without SyslogIdentifier or SyslogLevel
// overrides. systemd defaults to the executable basename and info (6).
func journalEnvelope(raw []byte, identity journalIdentity) (map[string]string, bool) {
	if len(raw) > envelopeLimit || !idField.MatchString(identity.invocation) {
		return nil, false
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	tok, err := d.Token()
	if err != nil || tok != json.Delim('{') {
		return nil, false
	}
	fields := map[string]string{}
	for d.More() {
		key, err := d.Token()
		name, ok := key.(string)
		if err != nil || !ok {
			return nil, false
		}
		if _, exists := fields[name]; exists {
			return nil, false
		}
		var value string
		if err := d.Decode(&value); err != nil || value == "" {
			return nil, false
		}
		switch name {
		case "MESSAGE":
			if !o09EventsMatch([]byte(value+"\n"), "shutdown/draining") {
				return nil, false
			}
			value = "shutdown/draining"
		case "_SYSTEMD_UNIT":
			if value != "asb-s3.service" {
				return nil, false
			}
		case "_TRANSPORT":
			if value != "stdout" {
				return nil, false
			}
		case "_SYSTEMD_INVOCATION_ID":
			if value != identity.invocation {
				return nil, false
			}
			value = "invocation"
		case "_STREAM_ID":
			if !idField.MatchString(value) {
				return nil, false
			}
			value = "stream"
		case "__CURSOR":
			if !cursorField.MatchString(value) {
				return nil, false
			}
			value = "cursor"
		case "_PID":
			if value != identity.pid || !decimalField.MatchString(value) {
				return nil, false
			}
			value = "main-pid"
		case "__MONOTONIC_TIMESTAMP", "__REALTIME_TIMESTAMP", "_SOURCE_REALTIME_TIMESTAMP", "__SEQNUM", "_TID":
			if !decimalField.MatchString(value) {
				return nil, false
			}
			value = "number"
		default:
			if !invariantFields[name] {
				return nil, false
			}
		}
		fields[name] = value
	}
	end, err := d.Token()
	if err != nil || end != json.Delim('}') {
		return nil, false
	}
	if _, err = d.Token(); err != io.EOF {
		return nil, false
	}
	for _, key := range []string{"MESSAGE", "_SYSTEMD_UNIT", "_SYSTEMD_INVOCATION_ID", "_TRANSPORT", "__CURSOR", "__REALTIME_TIMESTAMP", "__MONOTONIC_TIMESTAMP"} {
		if _, ok := fields[key]; !ok {
			return nil, false
		}
	}
	required := map[string]string{"_EXE": serviceExe, "_CMDLINE": serviceExe + " serve --config /etc/asb-s3/config.json", "SYSLOG_IDENTIFIER": "asb-s3", "PRIORITY": "6", "_COMM": "asb-s3", "_PID": "main-pid", "_UID": identity.uid, "_GID": identity.gid}
	for name, want := range required {
		if want == "" || fields[name] != want {
			return nil, false
		}
	}
	return fields, true
}

func TestO09EnvelopeControls(t *testing.T) {
	const id = "0123456789abcdef0123456789abcdef"
	identity := journalIdentity{id, "42", "100", "101"}
	record := map[string]string{"_SYSTEMD_UNIT": "asb-s3.service", "_SYSTEMD_INVOCATION_ID": id, "_TRANSPORT": "stdout", "MESSAGE": `{"time":"2026-01-01T00:00:00Z","stage":"shutdown","code":"draining"}`, "__CURSOR": "s=" + id + ";i=2;b=" + id + ";m=3;t=4;x=5", "__MONOTONIC_TIMESTAMP": "10", "__REALTIME_TIMESTAMP": "20", "PRIORITY": "6", "SYSLOG_IDENTIFIER": "asb-s3", "_EXE": serviceExe, "_CMDLINE": serviceExe + " serve --config /etc/asb-s3/config.json", "_PID": "42", "_UID": "100", "_GID": "101", "_COMM": "asb-s3"}
	encode := func() []byte {
		raw, err := json.Marshal(record)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	left, ok := journalEnvelope(encode(), identity)
	if !ok {
		t.Fatal("missing first capture")
	}
	t.Run("size_boundary", func(t *testing.T) {
		raw := encode()
		atLimit := append(raw, bytes.Repeat([]byte(" "), 65536-len(raw))...)
		fields, ok := journalEnvelope(atLimit, identity)
		if !ok || !maps.Equal(left, fields) {
			t.Fatal("valid 65536-byte envelope must retain the original fields")
		}
		overLimit := append(atLimit, ' ')
		if !json.Valid(overLimit) {
			t.Fatal("oversize control must still be valid JSON")
		}
		if _, ok := journalEnvelope(overLimit, identity); ok {
			t.Fatal("valid 65537-byte envelope exceeded the capture limit")
		}
	})
	second := identity
	second.invocation = "abcdef0123456789abcdef0123456789"
	if differentInvocation(identity.invocation, identity.invocation) || !differentInvocation(identity.invocation, second.invocation) {
		t.Fatal("invocation distinctness")
	}
	if _, ok := journalEnvelope(encode(), second); ok {
		t.Fatal("accepted wrong invocation")
	}
	record["_SYSTEMD_INVOCATION_ID"] = second.invocation
	record["__REALTIME_TIMESTAMP"] = "21"
	right, ok := journalEnvelope(encode(), second)
	if !ok || !maps.Equal(left, right) {
		t.Fatal("missing second control")
	}
	for _, key := range []string{"PRIORITY", "SYSLOG_IDENTIFIER", "_EXE", "_CMDLINE", "_COMM", "_UID", "_GID", "_PID"} {
		original := record[key]
		for _, who := range []journalIdentity{identity, second} {
			record["_SYSTEMD_INVOCATION_ID"] = who.invocation
			record[key] = "incorrect"
			if _, ok := journalEnvelope(encode(), who); ok {
				t.Fatalf("accepted incorrect %s", key)
			}
			delete(record, key)
			if _, ok := journalEnvelope(encode(), who); ok {
				t.Fatalf("accepted absent %s", key)
			}
		}
		record[key] = original
	}
	record["_SYSTEMD_INVOCATION_ID"] = identity.invocation
	raw := encode()
	for _, bad := range [][]byte{nil, raw[:len(raw)-1], bytes.Repeat([]byte(" "), envelopeLimit+1), bytes.Replace(raw, []byte(`"PRIORITY":"6"`), []byte(`"PRIORITY":null`), 1), bytes.Replace(raw, []byte(`"PRIORITY":"6"`), []byte(`"PRIORITY":["6","6"]`), 1), append(bytes.Clone(raw), raw...), append(bytes.Clone(raw[:len(raw)-1]), []byte(`,"_TRANSPORT":"stdout"}`)...), append(bytes.Clone(raw[:len(raw)-1]), []byte(`,"NEW_FIELD":"synthetic"}`)...)} {
		if _, ok := journalEnvelope(bad, identity); ok {
			t.Fatal("accepted invalid capture")
		}
	}
}

func differentInvocation(first, second string) bool {
	return first != second && idField.MatchString(first) && idField.MatchString(second)
}
