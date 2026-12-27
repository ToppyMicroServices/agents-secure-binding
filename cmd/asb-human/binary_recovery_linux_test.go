// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ToppyMicroServices/agents-secure-binding/v2/internal/humanapp"
)

// One local connection, with TLS end to end. Never inspect or retain its
// contents. The peer cannot submit the decision until it receives its challenge.
// Only a committed transition observed on a separate SQL connection permits
// withholding the next bytes read from this server.
func previewDecisionWire(ln *net.TCPListener, addr *net.TCPAddr, db *sql.DB, lose bool) error {
	defer ln.Close()
	deadline := time.Now().Add(10 * time.Second)
	if err := ln.SetDeadline(deadline); err != nil {
		return err
	}
	client, err := ln.AcceptTCP()
	if err != nil {
		return err
	}
	defer client.Close()
	core, err := net.DialTimeout("tcp4", addr.String(), 5*time.Second)
	if err != nil {
		return err
	}
	defer core.Close()
	for _, c := range []net.Conn{client, core} {
		if err := c.SetDeadline(deadline); err != nil {
			return err
		}
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = io.Copy(core, client)
		_ = core.(*net.TCPConn).CloseWrite()
	}()
	defer func() {
		_ = client.CloseRead()
		<-done
	}()
	buf := make([]byte, 32*1024)
	for {
		n, err := core.Read(buf)
		if err != nil || n == 0 {
			return errors.New("no post-commit reply observed")
		}
		var count int
		if err := db.QueryRow("SELECT count(*) FROM decisions").Scan(&count); err != nil {
			return err
		}
		if count == 1 && lose {
			return nil
		}
		if _, err := client.Write(buf[:n]); err != nil {
			return err
		}
		if count == 1 {
			// Keep forwarding until the client has read the full reply.
			_, err = io.Copy(client, core)
			return err
		}
	}
}

const previewBanner = `
ASB local Human approval is ready.
Open this private file in a text editor and copy its current link into a browser on this computer:

  %s

Data directory: %s
Only this application's maintenance_mode setting can change; no system setting is modified.
The server stays open after a decision. Press Ctrl+C to stop it.
The link is valid for one login and expires after five minutes. Reopen the file for a fresh link. Keep its contents private.

`

func previewProcessLog(raw, banner, first, last string, start, end time.Time) bool {
	const layout = "2006/01/02 15:04:05"
	rest, ok := strings.CutPrefix(raw, banner)
	if !ok {
		return false
	}
	var pair strings.Builder
	for range 2 {
		line, tail, found := strings.Cut(rest, "\n")
		if !found || len(line) <= len(layout) || line[len(layout)] != ' ' {
			return false
		}
		stamp := line[:len(layout)]
		when, err := time.Parse(layout, stamp)
		if err != nil || when.Format(layout) != stamp || when.Before(start.Truncate(time.Second)) || when.After(end) {
			return false
		}
		pair.WriteString(line[len(layout)+1:] + "\n")
		rest = tail
	}
	return rest == "" && previewLogMatches(pair.String(), first, last)
}

func TestPreviewBinaryOutputControls(t *testing.T) {
	const (
		startup = "ready\n"
		first   = "127.0.0.1:41001"
		last    = "127.0.0.1:41002"
		a       = "2026/01/02 03:04:05 http: TLS handshake error from 127.0.0.1:41001: tls: client didn't provide a certificate\n"
		b       = "2026/01/02 03:04:06 http: TLS handshake error from 127.0.0.1:41002: tls: client didn't provide a certificate\n"
		good    = startup + a + b
	)
	start := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	check := func(s string) bool { return previewProcessLog(s, startup, first, last, start, start.Add(time.Second)) }
	if !check(good) {
		t.Fatal("valid process output rejected")
	}
	for name, raw := range map[string]string{
		"startup": a + b, "missing": startup + a, "duplicate": good + b, "wrong_peer": startup + b + b,
		"extra": startup + a + "synthetic outcome\n" + b, "field": strings.Replace(good, "TLS", "TLS id=test", 1),
		"time": strings.Replace(good, "03:04:05", "03:04:04", 1), "truncated": good[:len(good)-1],
	} {
		t.Run(name, func(t *testing.T) {
			if check(raw) {
				t.Fatal("invalid process output accepted")
			}
		})
	}
}

func TestPreviewBinaryRecovery(t *testing.T) {
	bin := buildCommand(t)
	seed := filepath.Join(t.TempDir(), "seed")
	previewCheck(t, humanapp.Initialize(seed))
	files, err := os.ReadDir(seed)
	previewCheck(t, err)
	proposal := proposalForTest("o09-local", 0)
	digest, err := humanapp.CommandDigest(proposal)
	previewCheck(t, err)
	for _, kind := range []string{humanapp.KindApprove, humanapp.KindDecline} {
		for _, lose := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/lost=%t", kind, lose), func(t *testing.T) {
				// Only the temporary credentials are copied. Each server
				// initializes its own store, with the same starting value.
				dir := filepath.Join(t.TempDir(), "private")
				previewCheck(t, os.Mkdir(dir, 0o700))
				for _, f := range files {
					data, err := os.ReadFile(filepath.Join(seed, f.Name()))
					previewCheck(t, err)
					previewCheck(t, os.WriteFile(filepath.Join(dir, f.Name()), data, 0o600))
				}
				decision := humanapp.Command{CommandID: "decision-o09", Kind: kind, OperationID: proposal.OperationID, ProposalDigest: digest}
				checkPreviewBinary(t, bin, dir, proposal, decision, lose)
			})
		}
	}
}

func checkPreviewBinary(t *testing.T, bin, dir string, proposal, decision humanapp.Command, lose bool) {
	t.Helper()
	receipt := filepath.Join(dir, "receipts", "proposal-"+proposal.OperationID+".json")
	previewCheck(t, saveReceipt(receipt, proposal))
	ctx, cancel := context.WithTimeout(t.Context(), 40*time.Second)
	defer cancel()
	const bind = "127.0.0.1:0"
	server := exec.CommandContext(ctx, bin, commandServe, "--data-dir", dir, "--core-listen", bind, "--web-listen", bind)
	server.Env = append(os.Environ(), "TZ=UTC")
	var logs bytes.Buffer
	server.Stderr = &logs
	stdout, err := server.StdoutPipe()
	previewCheck(t, err)
	start := time.Now()
	previewCheck(t, server.Start())
	defer func() {
		if server.ProcessState == nil {
			cancel()
			_ = server.Wait()
		}
	}()
	out := bufio.NewReader(stdout)
	line, err := out.ReadString('\n')
	previewCheck(t, err)
	var ready struct {
		Event string `json:"event"`
		Core  string `json:"core_address"`
		Web   string `json:"web_origin"`
		Login string `json:"login_file"`
	}
	if json.Unmarshal([]byte(line), &ready) != nil || ready.Event != "ready" || line != previewJSON(t, ready) {
		t.Fatal("invalid readiness record")
	}
	addr, err := netip.ParseAddrPort(ready.Core)
	previewCheck(t, err)
	web, err := netip.ParseAddrPort(strings.TrimPrefix(ready.Web, "http://"))
	previewCheck(t, err)
	if !addr.Addr().IsLoopback() || !web.Addr().IsLoopback() || ready.Web != "http://"+web.String() || web == addr || addr.Port() == 0 || web.Port() == 0 {
		t.Fatal("invalid local listener addresses")
	}
	paths, err := filepath.Glob(filepath.Join(dir, "browser-login-*", "login.txt"))
	previewCheck(t, err)
	if len(paths) != 1 || ready.Login != paths[0] {
		t.Fatal("unexpected login path")
	}
	pem, err := os.ReadFile(filepath.Join(dir, "ca.pem"))
	previewCheck(t, err)
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		t.Fatal("missing synthetic trust root")
	}
	core := net.TCPAddrFromAddrPort(addr)
	db := observePreview(t, filepath.Join(dir, "human-approval.sqlite"))
	first := previewPeerAt(t, core, roots)
	run := func(name string) string {
		t.Helper()
		child := exec.CommandContext(ctx, bin, name, "--data-dir", dir, "--core-address", ready.Core, "--receipt", receipt)
		var output, stderr bytes.Buffer
		child.Stdout, child.Stderr = &output, &stderr
		if child.Run() != nil || stderr.Len() != 0 {
			t.Fatalf("unexpected %s exit or stderr", name)
		}
		return output.String()
	}
	submitted := run(commandAgent)
	pending := savedResponse(t, db, humanapp.ActorAgent, proposal.CommandID)
	saved := fmt.Sprintf(`{"event":"proposal_saved","receipt":%s,"operation_id":"%s","proposal_digest":"%s"}`,
		strings.TrimSuffix(previewJSON(t, receipt), "\n"), proposal.OperationID, decision.ProposalDigest) + "\n"
	if submitted != saved+pending {
		t.Fatal("unexpected proposal output")
	}

	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	previewCheck(t, err)
	defer ln.Close()
	client, err := humanapp.NewClient(dir, humanapp.ActorGateway, ln.Addr().String())
	previewCheck(t, err)
	observed := make(chan error, 1)
	go func() { observed <- previewDecisionWire(ln, core, db, lose) }()
	raw, err := client.Execute(ctx, decision)
	previewCheck(t, <-observed)
	result := previewLedger(t, db, decision, pending)
	if lose {
		if !errors.Is(err, humanapp.ErrUnavailable) || err.Error() != humanapp.ErrUnavailable.Error()+": response connection closed" || len(raw) != 0 {
			t.Fatal("lost reply exposed a result or was misclassified")
		}
	} else if err != nil || string(raw) != previewJSON(t, result) {
		t.Fatal("delivered reply differs from the committed decision")
	}
	direct, err := humanapp.NewClient(dir, humanapp.ActorGateway, ready.Core)
	previewCheck(t, err)
	retry, err := direct.Execute(ctx, decision)
	previewCheck(t, err)
	if string(retry) != previewJSON(t, result) {
		t.Fatal("exact retry changed the result")
	}
	live := run(commandInspect)
	var status humanapp.Response
	previewCheck(t, json.Unmarshal([]byte(live), &status))
	result.CommandID = status.CommandID
	id, ok := strings.CutPrefix(result.CommandID, "cmd-")
	nonce, err := hex.DecodeString(id)
	if !ok || err != nil || len(nonce) != 16 || result.CommandID == proposal.CommandID || live != previewJSON(t, result) {
		t.Fatal("inspection did not return the original operation")
	}
	last := previewPeerAt(t, core, roots)
	previewCheck(t, server.Process.Signal(os.Interrupt))
	trailing, err := io.ReadAll(out)
	previewCheck(t, err)
	previewCheck(t, server.Wait())
	if len(trailing) != 0 || !previewProcessLog(logs.String(), fmt.Sprintf(previewBanner, ready.Login, dir), first, last, start, time.Now()) {
		t.Fatal("unexpected complete serve output")
	}
	if previewJSON(t, previewLedger(t, db, decision, pending)) != string(retry) {
		t.Fatal("recovery changed the decision")
	}
	t.Logf("post_commit_reply=true lost=%t decisions=1 updates=%d repeated_updates=0 diagnostics=2", lose, result.Setting.Revision)
}
