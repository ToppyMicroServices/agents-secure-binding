// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0

//go:build linux && cocos_vm

package cocos_test

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/ToppyMicroServices/agents-secure-binding/v2/agent"
	"github.com/ToppyMicroServices/agents-secure-binding/v2/agent/auth"
	"github.com/ToppyMicroServices/agents-secure-binding/v2/agent/cvms"
	transport "github.com/ToppyMicroServices/agents-secure-binding/v2/agent/cvms/api/grpc"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	health "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
)

// Each run appends to a ledger outside the results directory.
const program = `#!/bin/sh
set -eu
read -r value < choice
printf '%s' "$value" >results/value
printf '%s\n' "$value" >>ledger
printf 'fixed synthetic notice' >&2
`

type issuer struct {
	ca    *x509.Certificate
	key   ed25519.PrivateKey
	roots *x509.CertPool
}

func newIssuer(t *testing.T, name string) issuer {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	root := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, root, root, pub, priv)
	require.NoError(t, err)
	ca, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	require.NoError(t, os.WriteFile(name+".pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600))
	return issuer{ca, priv, pool}
}

func (i issuer) leaf(t *testing.T, n int64, name string, roles ...x509.ExtKeyUsage) tls.Certificate {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(n), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		NotBefore: i.ca.NotBefore, NotAfter: i.ca.NotAfter, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: roles,
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, i.ca, pub, i.key)
	require.NoError(t, err)
	key, err := x509.MarshalPKCS8PrivateKey(priv)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(name+".pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600))
	require.NoError(t, os.WriteFile(name+".key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}), 0o600))
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
}

type connected struct {
	send transport.SendFunc
	auth credentials.AuthInfo
}
type receiver struct{ opened chan connected }

func (r receiver) Run(ctx context.Context, _ string, send transport.SendFunc, info credentials.AuthInfo) {
	r.opened <- connected{send, info}
	<-ctx.Done()
}

func (r receiver) wait(t *testing.T, cert tls.Certificate) transport.SendFunc {
	t.Helper()
	select {
	case stream := <-r.opened:
		info, ok := stream.auth.(credentials.TLSInfo)
		require.True(t, ok)
		require.NotEmpty(t, info.State.VerifiedChains)
		require.True(t, bytes.Equal(info.State.VerifiedChains[0][0].Raw, cert.Certificate[0]))
		return stream.send
	case <-time.After(15 * time.Second):
		t.Fatal("no authenticated CVMS stream")
		return nil
	}
}

// Tag received messages by their verified peer before the real CVMS service
// places them on its shared queue. The observer does not alter delivery.
type traffic struct {
	sender                       string
	logs, events, control, other int
}
type observer struct {
	grpc.ServerStream
	observed traffic
}

func (o *observer) RecvMsg(dst any) error {
	if err := o.ServerStream.RecvMsg(dst); err != nil {
		return err
	}
	msg, ok := dst.(*cvms.ClientStreamMessage)
	switch {
	case !ok:
		o.observed.other++
	case msg.GetAgentLog() != nil:
		o.observed.logs++
	case msg.GetAgentEvent() != nil:
		o.observed.events++
	case msg.GetRunRes() != nil || msg.GetAgentStateRes() != nil || msg.GetStopComputationRes() != nil:
		o.observed.control++
	default:
		o.observed.other++
	}
	return nil
}

func observe(closed chan traffic) grpc.StreamServerInterceptor {
	return func(svc any, stream grpc.ServerStream, _ *grpc.StreamServerInfo, handle grpc.StreamHandler) error {
		obs := &observer{ServerStream: stream}
		if p, ok := peer.FromContext(stream.Context()); ok {
			if info, ok := p.AuthInfo.(credentials.TLSInfo); ok && len(info.State.VerifiedChains) > 0 {
				obs.observed.sender = info.State.VerifiedChains[0][0].Subject.CommonName
			}
		}
		err := handle(svc, obs)
		closed <- obs.observed
		return err
	}
}

func appEnvironment(addr, workload string) []string {
	return []string{
		"PATH=/bin", "GOMAXPROCS=2", "ASB_ATTESTATION_PLATFORM=none", "AGENT_CVM_ID=" + instance,
		"AGENT_CVM_GRPC_URL=" + addr, "AGENT_CVM_GRPC_SERVER_NAME=cvms.test",
		"AGENT_CVM_GRPC_SERVER_CA_CERTS=root.pem", "AGENT_CVM_GRPC_CLIENT_CERT=" + workload + ".pem",
		"AGENT_CVM_GRPC_CLIENT_KEY=" + workload + ".key",
	}
}

type child struct {
	cmd            *exec.Cmd
	output, stderr bytes.Buffer
	done           chan error
}

func start(t *testing.T, name string, env []string) *child {
	c := &child{cmd: exec.CommandContext(t.Context(), "./"+name), done: make(chan error, 1)}
	c.cmd.Env = env
	c.cmd.Stdout = &c.output
	c.cmd.Stderr = &c.stderr
	require.NoError(t, c.cmd.Start())
	go func() { c.done <- c.cmd.Wait(); close(c.done) }()
	t.Cleanup(func() {
		select {
		case <-c.done:
		default:
			_ = c.cmd.Process.Kill()
			<-c.done
		}
	})
	return c
}

func (c *child) stop(t *testing.T) {
	t.Helper()
	require.NoError(t, c.cmd.Process.Signal(syscall.SIGTERM))
	select {
	case err := <-c.done:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("shutdown timeout")
	}
}

func identity(t *testing.T) ([]byte, ed25519.PrivateKey) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalPKIXPublicKey(pub)
	require.NoError(t, err)
	return der, priv
}

func request(ctx context.Context, id string, key ed25519.PrivateKey, role auth.UserRole, method string) context.Context {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	nonce := rand.Text()
	payload := auth.SignaturePayload(instance, id, role, method, now, nonce)
	return metadata.AppendToOutgoingContext(ctx,
		auth.SignatureMetadataKey, base64.StdEncoding.EncodeToString(ed25519.Sign(key, payload)),
		auth.SignatureTimestampMetadataKey, now, auth.SignatureNonceMetadataKey, nonce)
}

func readResult(ctx context.Context, client agent.AgentServiceClient, id string, key ed25519.PrivateKey) ([]byte, error) {
	stream, err := client.Result(request(ctx, id, key, auth.ConsumerRole, agent.AgentService_Result_FullMethodName), &agent.ResultRequest{})
	if err != nil {
		return nil, err
	}
	var result []byte
	for {
		part, err := stream.Recv()
		if err == io.EOF {
			return result, nil
		}
		if err != nil {
			return result, err
		}
		if len(result)+len(part.File) > 65536 {
			return nil, fmt.Errorf("unexpected result size")
		}
		result = append(result, part.File...)
	}
}

func (c *capture) state(t *testing.T, send transport.SendFunc, id, want string) {
	t.Helper()
	require.NoError(t, send(&cvms.ServerStreamMessage{Message: &cvms.ServerStreamMessage_AgentStateReq{
		AgentStateReq: &cvms.AgentStateReq{Id: id},
	}}))
	c.wait(t, func(m *cvms.ClientStreamMessage) bool {
		if state := m.GetAgentStateRes(); state != nil {
			require.Equal(t, id, state.Id)
			require.Equal(t, want, state.State)
			return true
		}
		return false
	})
}

func TestResultBoundary(t *testing.T) {
	require.Equal(t, 1000, os.Getuid())
	dir, err := os.Getwd()
	require.NoError(t, err)
	require.Equal(t, "/fixture", dir)
	interfaces, err := net.Interfaces()
	require.NoError(t, err)
	require.Len(t, interfaces, 1)
	require.Equal(t, "lo", interfaces[0].Name)
	begin := time.Now()

	ca := newIssuer(t, "root")
	cvmsCert := ca.leaf(t, 2, "cvms.test", x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth)
	forwarderCert := ca.leaf(t, 3, "forwarder", x509.ExtKeyUsageClientAuth)
	agentCert := ca.leaf(t, 6, agentKind, x509.ExtKeyUsageClientAuth)
	ca.leaf(t, 4, "ingress.test", x509.ExtKeyUsageServerAuth)
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	addr := listener.Addr().String()
	closed := make(chan traffic, 8)
	server := grpc.NewServer(grpc.StreamInterceptor(observe(closed)), grpc.Creds(credentials.NewTLS(&tls.Config{
		Certificates: []tls.Certificate{cvmsCert}, MinVersion: tls.VersionTLS13, ClientCAs: ca.roots, ClientAuth: tls.RequireAndVerifyClientCert,
	})))
	r := receiver{make(chan connected, 8)}
	c := capture{limit: 69, input: make(chan *cvms.ClientStreamMessage, 256)}
	cvms.RegisterServiceServer(server, transport.NewServer(c.input, r))
	served := make(chan error, 1)
	go func() { served <- server.Serve(listener) }()
	t.Cleanup(server.Stop)
	env := appEnvironment(addr, "forwarder")
	forwarder := start(t, "log-forwarder", env)
	r.wait(t, forwarderCert)
	runnerEnv := []string{"PATH=/bin", "GOMAXPROCS=2"}
	mode, err := os.ReadFile("mode")
	require.NoError(t, err)
	var ack *ackRelay
	if string(mode) == "ack" || string(mode) == "slow-ack" {
		ack = relay(t, string(mode) == "slow-ack")
		runnerEnv = append(runnerEnv, "LOG_FORWARDER_SOCKET="+relaySocket)
		defer func() {
			fmt.Printf("O09 relay calls=%d replies=%d\n", ack.calls.Load(), ack.replies.Load())
		}()
	}
	runner := start(t, "computation-runner", runnerEnv)
	c.wait(t, func(m *cvms.ClientStreamMessage) bool {
		return m.GetAgentLog().GetMessage() == runnerStart
	})
	application := start(t, "agents-secure-binding-agent", appEnvironment(addr, agentKind))
	send := r.wait(t, agentCert)

	selection, err := os.ReadFile("case")
	require.NoError(t, err)
	require.Contains(t, []string{"A", "B", "AB", "BA", strings.Repeat("AB", waveJobs/2), strings.Repeat("BA", waveJobs/2)}, string(selection))
	n := len(selection)
	c.limit = len(expected(n))
	current := &job{id: runID, server: "ingress.test", root: "root", ca: ca, cert: cvmsCert}
	var ledger []byte
	actual := current.execute(t, &c, send, selection[0], &ledger, nil)
	ids := []string{runID}
	for i := 1; i < n; i++ {
		c.stopRun(t, send, current.id)
		checkMarkers(t, ids...)
		serverName, root, reader := "second.test", "next-root", "second-reader"
		if i > 1 {
			serverName = fmt.Sprintf("job-%d.test", i+1)
			root = fmt.Sprintf("root-%d", i+1)
			reader = fmt.Sprintf("reader-%d", i+1)
		}
		nextCA := newIssuer(t, root)
		nextCA.leaf(t, 2, serverName, x509.ExtKeyUsageServerAuth)
		next := &job{
			id: jobID(i), server: serverName, root: root, ca: nextCA,
			cert: nextCA.leaf(t, 3, reader, x509.ExtKeyUsageClientAuth),
		}
		actual += next.execute(t, &c, send, selection[i], &ledger, current)
		ids = append(ids, next.id)
		current = next
	}
	checkMarkers(t, ids...)
	controls, logs, events, denied := 3+5*(n-1), 24+22*(n-1), 7+8*(n-1), 2+3*(n-1)
	application.stop(t)
	runner.stop(t)
	if ack != nil {
		require.EqualValues(t, len(selection), ack.calls.Load())
		require.EqualValues(t, len(selection), ack.replies.Load())
	}
	forwarder.stop(t)
	server.GracefulStop()
	require.NoError(t, <-served)
	close(c.input)
	for m := range c.input {
		c.records = append(c.records, m)
	}
	require.Len(t, r.opened, 0)
	require.Len(t, closed, 2)
	streams := map[string]traffic{}
	for range 2 {
		n := <-closed
		streams[n.sender] = n
	}
	require.Equal(t, traffic{sender: agentKind, control: controls}, streams[agentKind])
	require.Equal(t, traffic{sender: "forwarder", logs: logs, events: events}, streams["forwarder"])
	checkLedger(t, ledger)
	observed := transcript{
		jobs: n, start: begin, end: time.Now(), records: c.records,
		agentOut: application.output.Bytes(), agentErr: application.stderr.Bytes(),
		runnerOut: runner.output.Bytes(), runnerErr: runner.stderr.Bytes(),
		forwarderOut: forwarder.output.Bytes(), forwarderErr: forwarder.stderr.Bytes(),
	}
	normalized, err := observed.check()
	require.NoError(t, err)
	// Derive the label from the actual readback. The host checks it
	// independently against the requested case.
	require.Equal(t, len(selection), c.ready)
	fmt.Printf("O09 ready=%d max_us=%d\n", c.ready, c.longest.Microseconds())
	fmt.Printf("O09 guest=%s ledger=%d denied=%d read=%d controls=%d logs=%d events=%d ordinary=%x\n", actual, len(selection), denied, len(selection), controls, logs, events, sha256.Sum256(normalized))
}

func checkLedger(t *testing.T, want []byte) {
	t.Helper()
	b, err := os.ReadFile("ledger")
	require.NoError(t, err)
	require.True(t, bytes.Equal(b, want), "worker ledger mismatch")
}

func checkMarkers(t *testing.T, ids ...string) {
	t.Helper()
	const store = "/var/lib/agents-secure-binding/agent"
	markers, err := filepath.Glob(store + "/run-id-*")
	require.NoError(t, err)
	require.Len(t, markers, len(ids))
	for _, id := range ids {
		hash := sha256.Sum256([]byte(fmt.Sprintf("%d:%s%d:%s", len(instance), instance, len(id), id)))
		require.Contains(t, markers, fmt.Sprintf("%s/run-id-%x", store, hash))
	}
}

func (c *capture) stopRun(t *testing.T, send transport.SendFunc, id string) {
	t.Helper()
	require.NoError(t, send(&cvms.ServerStreamMessage{Message: &cvms.ServerStreamMessage_StopComputation{
		StopComputation: &cvms.StopComputation{ComputationId: id},
	}}))
	c.wait(t, func(m *cvms.ClientStreamMessage) bool {
		if res := m.GetStopComputationRes(); res != nil {
			require.Equal(t, id, res.ComputationId)
			require.Empty(t, res.Message)
			return true
		}
		return false
	})
	c.state(t, send, id, "ReceivingManifest")
}

type job struct {
	id, server, root string
	ca               issuer
	cert             tls.Certificate
	consumer         ed25519.PrivateKey
}

func (j *job) connect(t *testing.T, cert tls.Certificate) *grpc.ClientConn {
	t.Helper()
	conn, err := grpc.NewClient("127.0.0.1:7002", grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{
		MinVersion: tls.VersionTLS13, ServerName: j.server, RootCAs: j.ca.roots,
		// Present the chosen identity even if the server requests a different CA.
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return &cert, nil },
	})))
	require.NoError(t, err)
	return conn
}

// Use the new server's root and name on both channels. Only the client
// identity changes. Also check the active channel to exclude a dead listener.
func (j *job) checkRotation(t *testing.T, ctx context.Context, conn *grpc.ClientConn, old tls.Certificate) {
	t.Helper()
	retired := j.connect(t, old)
	defer retired.Close()
	req := &health.HealthCheckRequest{Service: agentKind}
	current := func() {
		res, err := health.NewHealthClient(conn).Check(ctx, req)
		require.NoError(t, err)
		require.Equal(t, health.HealthCheckResponse_SERVING, res.Status)
	}
	current()
	_, err := health.NewHealthClient(retired).Check(ctx, req)
	require.Equal(t, codes.Unavailable, status.Code(err))
	current()
}

func (j *job) execute(t *testing.T, c *capture, send transport.SendFunc, label byte, ledger *[]byte, previous *job) string {
	firstRecord := len(c.records)
	provider, pkey := identity(t)
	consumer, ckey := identity(t)
	digest := agent.AlgorithmCommitment("bin", nil, []byte(program), nil)
	manifest := &cvms.ComputationRunReq{
		Id: j.id, Name: "synthetic",
		Algorithm:       &cvms.Algorithm{AlgoType: "bin", UserKey: provider, Hash: digest[:]},
		ResultConsumers: []*cvms.ResultConsumer{{UserKey: consumer}},
		AgentConfig:     &cvms.AgentConfig{CertFile: j.server + ".pem", KeyFile: j.server + ".key", ClientCaFile: j.root + ".pem"},
	}
	require.NoError(t, send(&cvms.ServerStreamMessage{Message: &cvms.ServerStreamMessage_RunReq{RunReq: manifest}}))
	// Observe both setup diagnostics before providing any result input.
	var accepted, checked, waiting bool
	c.wait(t, func(m *cvms.ClientStreamMessage) bool {
		if res := m.GetRunRes(); res != nil {
			require.Equal(t, j.id, res.ComputationId)
			if res.Error == "failed to start ingress proxy: proxy server already started" {
				t.Fatal("single-use ingress reused")
			}
			require.Empty(t, res.Error)
			accepted = true
		}
		switch m.GetAgentLog().GetMessage() {
		case checkSource:
			checked = true
		case waitForUpload:
			waiting = true
		}
		return accepted && checked && waiting
	})
	marker := []byte(valueA)
	if label == 'B' {
		marker = []byte(valueB)
	}
	choice := append(bytes.Clone(marker), '\n')
	require.NoError(t, os.WriteFile("choice", choice, 0o600))

	conn := j.connect(t, j.cert)
	defer conn.Close()
	client := agent.NewAgentServiceClient(conn)
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Second)
	defer cancel()
	if previous != nil {
		j.checkRotation(t, ctx, conn, previous.cert)
	}
	upload, err := client.Algo(request(ctx, j.id, pkey, auth.AlgorithmProviderRole, agent.AgentService_Algo_FullMethodName))
	require.NoError(t, err)
	require.NoError(t, upload.Send(&agent.AlgoRequest{Algorithm: []byte(program)}))
	_, err = upload.CloseAndRecv()
	require.NoError(t, err)
	*ledger = append(*ledger, choice...)
	if reason := c.waitReady(j.id); reason != "" {
		b, readErr := os.ReadFile("ledger")
		fmt.Printf("O09 ready_failure job=%d reason=%s records=%d ledger_match=%t %s\n",
			c.ready+1, reason, len(c.records), readErr == nil && bytes.Equal(b, *ledger), progress(c.records[firstRecord:], j.id))
		t.Fatal("missing or invalid Ready")
	}
	checkLedger(t, *ledger)
	j.consumer = ckey
	peerKey := j.cert.PrivateKey.(ed25519.PrivateKey)
	require.False(t, peerKey.Equal(ckey) || pkey.Equal(ckey) || peerKey.Equal(pkey))
	denied := []ed25519.PrivateKey{peerKey, pkey}
	if previous != nil {
		denied = append(denied, previous.consumer)
	}
	for _, key := range denied {
		data, err := readResult(ctx, client, j.id, key)
		require.Equal(t, codes.Unauthenticated, status.Code(err))
		require.Zero(t, len(data))
	}
	c.state(t, send, j.id, "ConsumingResults")
	for _, m := range c.records[firstRecord:] {
		require.NotEqual(t, "Complete", m.GetAgentEvent().GetEventType())
		require.NotEqual(t, methodResult, m.GetAgentLog().GetMessage())
	}
	data, err := readResult(ctx, client, j.id, ckey)
	require.NoError(t, err)
	archive, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	require.NoError(t, err)
	require.Len(t, archive.File, 1)
	require.Equal(t, "value", archive.File[0].Name)
	file, err := archive.File[0].Open()
	require.NoError(t, err)
	actual, err := io.ReadAll(io.LimitReader(file, 1024))
	require.NoError(t, err)
	require.NoError(t, file.Close())
	require.True(t, bytes.Equal(actual, marker), "wrong private result")
	c.wait(t, func(m *cvms.ClientStreamMessage) bool { return m.GetAgentEvent().GetEventType() == "Complete" })
	c.state(t, send, j.id, "Complete")
	checkLedger(t, *ledger)
	if string(actual) == valueB {
		return "B"
	}
	return "A"
}
