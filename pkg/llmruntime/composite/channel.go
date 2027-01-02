// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0

package composite

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"sync/atomic"
	"time"
)

// Channel owns one dedicated inference connection. The application
// transports the request, challenge and production v1 proof using Conn.
// No second invocation can reuse the channel.
type Channel struct{ state *channel }

type channel struct {
	conn     *tls.Conn
	endpoint string
	expires  time.Time
	claimed  atomic.Bool
}

// Accept terminates mTLS inside the measured controller. A single fixed
// certificate prevents dynamic selection of a different server key. Its
// private key and the trust store must remain under guest control.
func Accept(ctx context.Context, raw net.Conn, cert tls.Certificate, clients *x509.CertPool) (*Channel, error) {
	if ctx == nil || raw == nil || clients == nil || len(cert.Certificate) == 0 || cert.PrivateKey == nil {
		return nil, ErrDenied
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return nil, ErrDenied
	}
	until := leaf.NotAfter
	for _, der := range cert.Certificate {
		c, err := x509.ParseCertificate(der)
		if err != nil || time.Now().Before(c.NotBefore) || !time.Now().Before(c.NotAfter) {
			return nil, ErrDenied
		}
		until = earliest(until, c.NotAfter)
	}
	cert.Leaf = leaf
	conn := tls.Server(raw, &tls.Config{
		MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert,
		ClientCAs: clients.Clone(), Certificates: []tls.Certificate{cert},
	})
	if conn.HandshakeContext(ctx) != nil {
		return nil, ErrDenied
	}
	state := conn.ConnectionState()
	if len(state.VerifiedChains) == 0 {
		return nil, ErrDenied
	}
	for _, c := range state.VerifiedChains[0] {
		until = earliest(until, c.NotAfter)
	}
	return &Channel{state: &channel{conn: conn, endpoint: digest(leaf.RawSubjectPublicKeyInfo), expires: until}}, nil
}

// Conn is for application framing before Execute only. The application
// owns cleanup if it abandons the operation before Execute.
func (c *Channel) Conn() *tls.Conn { return c.state.conn }
