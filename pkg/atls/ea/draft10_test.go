// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0

package ea

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"testing"
)

// SBAIP-10 §15.2 case 10. Keep the certificate and request identical and use
// stateless verification so a replay cache cannot explain the rejection.
func TestDraft10Case10ExportedAuthenticatorConnectionBinding(t *testing.T) {
	cert := selfSignedCert(t)
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	opts := &x509.VerifyOptions{Roots: roots, DNSName: "localhost"}
	req := &AuthenticatorRequest{
		Type:    HandshakeTypeClientCertificateRequest,
		Context: []byte("same-request-context"),
		Extensions: []Extension{
			{Type: SignatureAlgorithmsExtensionType, Data: []byte{0x00, 0x02, 0x04, 0x03}},
		},
	}

	issue := func() (tls.ConnectionState, []byte) {
		t.Helper()
		server, client := tlsPair(t, cert)
		t.Cleanup(func() {
			_ = server.NetConn().Close()
			_ = client.NetConn().Close()
		})
		state := server.ConnectionState()
		auth, err := CreateAuthenticator(&state, RoleServer, req, cert, nil)
		if err != nil {
			t.Fatal(err)
		}
		return client.ConnectionState(), auth
	}
	a, authA := issue()
	b, authB := issue()
	for _, tc := range []struct {
		name    string
		state   *tls.ConnectionState
		auth    []byte
		matches bool
	}{
		{"A_on_A", &a, authA, true},
		{"B_on_B", &b, authB, true},
		{"A_on_B", &b, authA, false},
		{"B_on_A", &a, authB, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ValidateAuthenticator(tc.state, RoleServer, req, tc.auth, opts)
			if !tc.matches {
				if got != nil || !errors.Is(err, ErrSignatureMismatch) {
					t.Fatalf("expected no authenticator and a CertificateVerify mismatch, got result=%t, err=%v", got != nil, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got == nil || got.Empty || len(got.Chain) != 1 || !got.Chain[0].Equal(leaf) || !bytes.Equal(got.Context, req.Context) {
				t.Fatal("expected the original certificate and request context")
			}
		})
	}
}
