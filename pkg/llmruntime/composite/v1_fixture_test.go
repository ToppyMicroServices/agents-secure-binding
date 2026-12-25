// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0

package composite

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"math/big"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/ToppyMicroServices/agents-secure-binding/v2/pkg/atls/identitypolicy"
	"github.com/ToppyMicroServices/agents-secure-binding/v2/pkg/clients"
	"github.com/ToppyMicroServices/agents-secure-binding/v2/pkg/production"
	"github.com/golang-jwt/jwt/v5"
)

// Each fixture owns a new mutually authenticated connection, signing keys,
// verifier clock and replay store. The signed appraisal is synthetic.
type v1Fixture struct {
	channel                  *Channel
	client, server           *tls.Conn
	state                    tls.ConnectionState
	profile                  production.Profile
	request                  production.VerifyRequest
	grantHash                string
	manager, agent, attester ed25519.PrivateKey

	mu     sync.Mutex
	clock  time.Time
	replay map[string]time.Time
}

func (f *v1Fixture) now() time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.clock
}

func (f *v1Fixture) advance(d time.Duration) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.clock = f.clock.Add(d)
}

func (f *v1Fixture) MarkUsed(key string, expiry time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.replay[key]; ok {
		return identitypolicy.ErrReplayDetected
	}
	f.replay[key] = expiry
	return nil
}

func (f *v1Fixture) commits() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.replay)
}

func (f *v1Fixture) signResult(t *testing.T) {
	t.Helper()
	payload, err := f.request.Attestation.SigningBytes()
	if err != nil {
		t.Fatal(err)
	}
	f.request.Attestation.Signature = ed25519.Sign(f.attester, payload)
}

func fixtureKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, sk, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return sk
}

func fixtureCert(t *testing.T, host string, usage x509.ExtKeyUsage) tls.Certificate {
	t.Helper()
	sk := fixtureKey(t)
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{host},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, sk.Public(), sk)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: sk, Leaf: leaf}
}

func fixtureMTLS(t *testing.T) (*tls.Conn, *Channel) {
	t.Helper()
	const name = "inference.example.test"
	serverCert := fixtureCert(t, name, x509.ExtKeyUsageServerAuth)
	clientCert := fixtureCert(t, "client.example.test", x509.ExtKeyUsageClientAuth)
	servers, clientsCA := x509.NewCertPool(), x509.NewCertPool()
	servers.AddCert(serverCert.Leaf)
	clientsCA.AddCert(clientCert.Leaf)
	left, right := net.Pipe()
	t.Cleanup(func() {
		_ = left.Close()
		_ = right.Close()
	})
	client := tls.Client(left, &tls.Config{
		MinVersion: tls.VersionTLS13, ServerName: name, RootCAs: servers,
		Certificates: []tls.Certificate{clientCert},
	})
	var server *Channel
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		var err error
		server, err = Accept(ctx, right, serverCert, clientsCA)
		done <- err
	}()
	if err := client.HandshakeContext(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	return client, server
}

func fixtureJWT(t *testing.T, key ed25519.PrivateKey, id string, claims jwt.MapClaims) string {
	t.Helper()
	token := jwt.NewWithClaims(jwt.SigningMethodEdDSA, claims)
	token.Header["kid"] = id
	s, err := token.SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

const (
	fixtureManager     = "manager-key"
	fixtureAgent       = "agent-key"
	fixtureAppraiser   = "appraiser-key"
	fixtureAudience    = "https://inference.example.test/generate"
	fixturePolicy      = "asb.composite-attestation.v1"
	fixtureMeasurement = "synthetic-approved-controller"
)

func newV1Fixture(t *testing.T, action []byte, nonce string) *v1Fixture {
	t.Helper()
	client, ch := fixtureMTLS(t)
	server := ch.Conn()
	now := time.Now().UTC().Truncate(time.Second)
	f := &v1Fixture{
		channel: ch, client: client, server: server, state: server.ConnectionState(), clock: now,
		manager: fixtureKey(t), agent: fixtureKey(t),
		replay: make(map[string]time.Time), attester: fixtureKey(t),
	}
	authority := func(issuer, id string, key ed25519.PrivateKey) production.AuthorityPolicy {
		return production.AuthorityPolicy{
			ExpectedIssuer: issuer, ExpectedAudience: fixtureAudience, MaxTokenLifetime: 10 * time.Minute,
			ValidMethods: []string{jwt.SigningMethodEdDSA.Alg()},
			TrustSource: production.StaticTrustSource{Trust: production.TrustSnapshot{
				Keys: []clients.LocalKey{{KeyID: id, Key: key.Public()}},
			}},
		}
	}
	values := identitypolicy.Values{
		Service: "inference", Tenant: "tenant-1", Agent: "agent-1", TaskID: "task-1",
		CapabilityRef: "inference:generate", Scopes: []string{"inference.generate"},
	}
	f.profile = production.Profile{
		GrantAuthority:   authority("https://manager.example.test", fixtureManager, f.manager),
		BindingAuthority: authority("https://agent.example.test", fixtureAgent, f.agent),
		IdentityPolicy: identitypolicy.Policy{
			Mode: identitypolicy.ModeRequired, SetMode: identitypolicy.SetModeExact,
			Require: identitypolicy.Requirements{L3: true, L4: true, L5: true, L6: true}, Expected: values,
		},
		Attestation: production.SignedAttestationPolicy{
			TrustedKeys: map[string]ed25519.PublicKey{fixtureAppraiser: f.attester.Public().(ed25519.PublicKey)},
			PolicyID:    fixturePolicy, AllowedMeasurements: []string{fixtureMeasurement}, MaxAge: 2 * time.Minute,
		},
		ReplayCache: f, Now: f.now,
	}
	f.issue(t, action, nonce)
	return f
}

func (f *v1Fixture) issue(t *testing.T, action []byte, nonce string) {
	t.Helper()
	now := f.now()
	values := f.profile.IdentityPolicy.Expected
	grant := fixtureJWT(t, f.manager, fixtureManager, jwt.MapClaims{
		"iss": f.profile.GrantAuthority.ExpectedIssuer, "aud": fixtureAudience, "sub": values.Agent,
		"jti": "grant-1", "iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(),
		"profile_type": clients.TokenTypeIdentityGrant, "profile_version": clients.ProfileVersion,
		"cnf": map[string]string{"kid": fixtureAgent}, "service": values.Service, "tenant": values.Tenant,
		"agent": values.Agent, "task_id": values.TaskID, "scopes": values.Scopes,
		"capability_ref": values.CapabilityRef,
	})
	f.grantHash = clients.IdentityGrantHash(grant)
	leaf := f.state.PeerCertificates[0]
	peer := f.client.ConnectionState()
	binding, err := production.BindingFromTLS(&peer, leaf, action, nonce)
	if err != nil {
		t.Fatal(err)
	}
	proof := fixtureJWT(t, f.agent, fixtureAgent, jwt.MapClaims{
		"iss": f.profile.BindingAuthority.ExpectedIssuer, "aud": fixtureAudience,
		"jti": "proof-" + nonce, "iat": now.Unix(), "exp": now.Add(2 * time.Minute).Unix(),
		"profile_type": clients.TokenTypeSessionBinding, "profile_version": clients.ProfileVersion,
		"grant_hash": f.grantHash, "nonce": nonce, "leaf_public_key_sha256": binding.LeafPublicKeySHA256,
		"tls_exporter_sha256": binding.TLSExporterSHA256, "request_context_sha256": binding.RequestContextSHA256,
		"attestation_binder_sha256": binding.AttestationBinderSHA256,
	})
	expected, err := production.BindingFromTLS(&f.state, leaf, action, nonce)
	if err != nil {
		t.Fatal(err)
	}
	f.request = production.VerifyRequest{
		GrantJWT: grant, SessionBindingJWT: proof, ExpectedBinding: expected,
		Attestation: production.AttestationResult{
			Version: production.AttestationResultVersion, ResultID: "result-1",
			VerifierKeyID: fixtureAppraiser, PolicyID: fixturePolicy, Measurement: fixtureMeasurement,
			AttestationBinderSHA256: binding.AttestationBinderSHA256,
			IssuedAt:                now, ExpiresAt: now.Add(90 * time.Second),
		},
	}
	f.signResult(t)
}

func TestV1Fixture(t *testing.T) {
	f := newV1Fixture(t, []byte("generate"), "challenge-1")
	if len(f.client.ConnectionState().VerifiedChains) == 0 || len(f.server.ConnectionState().VerifiedChains) == 0 {
		t.Fatal("missing mutual TLS authentication")
	}
	got, err := f.profile.Verify(t.Context(), f.request)
	if err != nil || got.Agent != f.profile.IdentityPolicy.Expected.Agent || got.TaskID != f.profile.IdentityPolicy.Expected.TaskID {
		t.Fatalf("unexpected v1 decision: %+v, %v", got, err)
	}
	f.advance(time.Second)
	if _, err := f.profile.Verify(t.Context(), f.request); !errors.Is(err, identitypolicy.ErrReplayDetected) || f.commits() != 1 {
		t.Fatalf("expected one replay reservation, got %d, %v", f.commits(), err)
	}
	f.issue(t, []byte("generate"), "challenge-2")
	f.request.Attestation.ResultID = "result-2"
	f.signResult(t)
	if _, err := f.profile.Verify(t.Context(), f.request); err != nil || f.commits() != 2 {
		t.Fatalf("fresh attempt: commits=%d, %v", f.commits(), err)
	}
}
