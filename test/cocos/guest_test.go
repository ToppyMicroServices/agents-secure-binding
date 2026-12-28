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
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
)

// Both cases run this exact program once in separate ephemeral guests.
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
	case msg.GetRunRes() != nil || msg.GetAgentStateRes() != nil:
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

func request(ctx context.Context, key ed25519.PrivateKey, role auth.UserRole, method string) context.Context {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	nonce := rand.Text()
	payload := auth.SignaturePayload(instance, runID, role, method, now, nonce)
	return metadata.AppendToOutgoingContext(ctx,
		auth.SignatureMetadataKey, base64.StdEncoding.EncodeToString(ed25519.Sign(key, payload)),
		auth.SignatureTimestampMetadataKey, now, auth.SignatureNonceMetadataKey, nonce)
}

func readResult(ctx context.Context, client agent.AgentServiceClient, key ed25519.PrivateKey) ([]byte, error) {
	stream, err := client.Result(request(ctx, key, auth.ConsumerRole, agent.AgentService_Result_FullMethodName), &agent.ResultRequest{})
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

type capture struct {
	input   chan *cvms.ClientStreamMessage
	records []*cvms.ClientStreamMessage
}

func (c *capture) wait(t *testing.T, until func(*cvms.ClientStreamMessage) bool) {
	t.Helper()
	timeout := time.After(20 * time.Second)
	for {
		select {
		case msg := <-c.input:
			c.records = append(c.records, msg)
			require.LessOrEqual(t, len(c.records), 34)
			if until(msg) {
				return
			}
		case <-timeout:
			t.Fatal("missing CVMS handoff")
		}
	}
}

func (c *capture) state(t *testing.T, send transport.SendFunc, want string) {
	t.Helper()
	require.NoError(t, send(&cvms.ServerStreamMessage{Message: &cvms.ServerStreamMessage_AgentStateReq{
		AgentStateReq: &cvms.AgentStateReq{Id: runID},
	}}))
	c.wait(t, func(m *cvms.ClientStreamMessage) bool {
		if state := m.GetAgentStateRes(); state != nil {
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
	agentCert := ca.leaf(t, 6, "agent", x509.ExtKeyUsageClientAuth)
	ca.leaf(t, 4, "ingress.test", x509.ExtKeyUsageServerAuth)
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	addr := listener.Addr().String()
	closed := make(chan traffic, 8)
	server := grpc.NewServer(grpc.StreamInterceptor(observe(closed)), grpc.Creds(credentials.NewTLS(&tls.Config{
		Certificates: []tls.Certificate{cvmsCert}, MinVersion: tls.VersionTLS13, ClientCAs: ca.roots, ClientAuth: tls.RequireAndVerifyClientCert,
	})))
	r := receiver{make(chan connected, 8)}
	c := capture{input: make(chan *cvms.ClientStreamMessage, 256)}
	cvms.RegisterServiceServer(server, transport.NewServer(c.input, r))
	served := make(chan error, 1)
	go func() { served <- server.Serve(listener) }()
	t.Cleanup(server.Stop)
	env := appEnvironment(addr, "forwarder")
	forwarder := start(t, "log-forwarder", env)
	r.wait(t, forwarderCert)
	runner := start(t, "computation-runner", []string{"PATH=/bin", "GOMAXPROCS=2"})
	c.wait(t, func(m *cvms.ClientStreamMessage) bool {
		return m.GetAgentLog().GetMessage() == runnerStart
	})
	application := start(t, "agents-secure-binding-agent", appEnvironment(addr, "agent"))
	send := r.wait(t, agentCert)

	provider, pkey := identity(t)
	consumer, ckey := identity(t)
	digest := agent.AlgorithmCommitment("bin", nil, []byte(program), nil)
	manifest := &cvms.ComputationRunReq{
		Id: runID, Name: "synthetic",
		Algorithm:       &cvms.Algorithm{AlgoType: "bin", UserKey: provider, Hash: digest[:]},
		ResultConsumers: []*cvms.ResultConsumer{{UserKey: consumer}},
		AgentConfig:     &cvms.AgentConfig{CertFile: "ingress.test.pem", KeyFile: "ingress.test.key", ClientCaFile: "root.pem"},
	}
	require.NoError(t, send(&cvms.ServerStreamMessage{Message: &cvms.ServerStreamMessage_RunReq{RunReq: manifest}}))
	// Observe both setup diagnostics before providing any result input.
	// The asynchronous action can run before the logger gets the run ID.
	// Preserve that discrepancy as a failure of the full transcript.
	var accepted, checked, waiting bool
	c.wait(t, func(m *cvms.ClientStreamMessage) bool {
		accepted = accepted || m.GetRunRes() != nil
		switch m.GetAgentLog().GetMessage() {
		case checkSource:
			checked = true
		case waitForUpload:
			waiting = true
		}
		return accepted && checked && waiting
	})
	selection, err := os.ReadFile("case")
	require.NoError(t, err)
	require.Contains(t, []string{"A", "B"}, string(selection))
	marker := []byte(valueA)
	if string(selection) == "B" {
		marker = []byte(valueB)
	}
	choice := append(bytes.Clone(marker), '\n')
	require.NoError(t, os.WriteFile("choice", choice, 0o600))

	// One fixture identity operates the selected CVMS peer and connects
	// through ingress. Only the per-RPC proof changes between readers.
	conn, err := grpc.NewClient("127.0.0.1:7002", grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{
		MinVersion: tls.VersionTLS13, ServerName: "ingress.test", RootCAs: ca.roots, Certificates: []tls.Certificate{cvmsCert},
	})))
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	client := agent.NewAgentServiceClient(conn)
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Second)
	defer cancel()
	upload, err := client.Algo(request(ctx, pkey, auth.AlgorithmProviderRole, agent.AgentService_Algo_FullMethodName))
	require.NoError(t, err)
	require.NoError(t, upload.Send(&agent.AlgoRequest{Algorithm: []byte(program)}))
	_, err = upload.CloseAndRecv()
	require.NoError(t, err)
	c.wait(t, func(m *cvms.ClientStreamMessage) bool { return m.GetAgentEvent().GetStatus() == "Ready" })
	checkLedger := func() {
		b, err := os.ReadFile("ledger")
		require.NoError(t, err)
		require.True(t, bytes.Equal(b, choice), "worker ledger mismatch")
	}
	checkLedger()
	peerKey := cvmsCert.PrivateKey.(ed25519.PrivateKey)
	require.False(t, peerKey.Equal(ckey) || pkey.Equal(ckey) || peerKey.Equal(pkey))
	for _, key := range []ed25519.PrivateKey{peerKey, pkey} {
		data, err := readResult(ctx, client, key)
		require.Equal(t, codes.Unauthenticated, status.Code(err))
		require.Zero(t, len(data))
	}
	c.state(t, send, "ConsumingResults")
	for _, m := range c.records {
		require.NotEqual(t, "Complete", m.GetAgentEvent().GetEventType())
		require.NotEqual(t, methodResult, m.GetAgentLog().GetMessage())
	}
	data, err := readResult(ctx, client, ckey)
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
	c.state(t, send, "Complete")
	application.stop(t)
	runner.stop(t)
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
	require.Equal(t, traffic{sender: "agent", control: 3}, streams["agent"])
	require.Equal(t, traffic{sender: "forwarder", logs: 24, events: 7}, streams["forwarder"])
	checkLedger()
	observed := transcript{
		start: begin, end: time.Now(), records: c.records,
		agentOut: application.output.Bytes(), agentErr: application.stderr.Bytes(),
		runnerOut: runner.output.Bytes(), runnerErr: runner.stderr.Bytes(),
		forwarderOut: forwarder.output.Bytes(), forwarderErr: forwarder.stderr.Bytes(),
	}
	normalized, err := observed.check()
	require.NoError(t, err)
	// Derive the label from the actual readback. The host checks it
	// independently against the requested case.
	label := "A"
	if string(actual) == valueB {
		label = "B"
	}
	fmt.Printf("O09 guest=%s ledger=1 denied=2 read=1 controls=3 logs=24 events=7 ordinary=%x\n", label, sha256.Sum256(normalized))
}
