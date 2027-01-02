// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0

package agtp

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"math/big"
	"net"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/ToppyMicroServices/agents-secure-binding/v2/pkg/agtp/gatewayroute"
	"github.com/ToppyMicroServices/agents-secure-binding/v2/pkg/atls/identitypolicy"
	"github.com/golang-jwt/jwt/v5"
)

func TestDraft10Case36RoutedProfileAndSeparateActor(t *testing.T) {
	f := newDraft10Route(t)
	for _, tc := range []struct {
		name   string
		change func(*Draft10GatewayOptions)
		want   error
	}{
		{"no routed profile", func(o *Draft10GatewayOptions) { o.Profile = "" }, ErrUnsupportedVersion},
		{"gateway as actor", func(o *Draft10GatewayOptions) {
			o.Expected.TargetAgent = o.Expected.Issuer
			o.Holder.ExpectedIssuer = o.Expected.Issuer
		}, gatewayroute.ErrMismatch},
		{"early data", func(o *Draft10GatewayOptions) { o.EarlyData = true }, gatewayroute.ErrMismatch},
		{"wrong gateway TLS key", func(o *Draft10GatewayOptions) { o.GatewaySPKI[0]++ }, gatewayroute.ErrMismatch},
		{"route outside local policy", func(o *Draft10GatewayOptions) { o.Expected.RouteID = "other" }, gatewayroute.ErrMismatch},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o := f.opts
			tc.change(&o)
			f.reject(t, f.routeJWT, f.operation, f.backend, o, tc.want)
		})
	}
	f.reject(t, "", f.operation, f.backend, f.opts, gatewayroute.ErrMissingObserved)
	f.accept(t)
}

func TestDraft10Case37SignedRouteRequiresChannelAndLinkage(t *testing.T) {
	f := newDraft10Route(t)
	for _, field := range []string{
		gatewayroute.FieldGatewaySessionBindingSHA256, gatewayroute.FieldGrantHash,
		gatewayroute.FieldAgentHOKProofSHA256, gatewayroute.FieldRequestContextSHA256,
		gatewayroute.FieldUpstreamAuthn, gatewayroute.FieldNonce,
	} {
		t.Run(field, func(t *testing.T) {
			original := f.claims[field]
			defer func() { f.claims[field] = original }()
			for _, replacement := range []string{"", draft10SHA256([]byte("unrelated"))} {
				f.claims[field] = replacement
				signed := f.signRoute(t)
				// Establish that the issuer and route JWT signature are accepted.
				if _, err := VerifyGatewayRouteAssertionJWT(signed, f.opts.Route); err != nil {
					t.Fatal(err)
				}
				f.reject(t, signed, f.operation, f.backend, f.opts, nil)
			}
		})
	}
	f.reject(t, f.routeJWT, []byte("orders:settle task-a order-2"), f.backend, f.opts, gatewayroute.ErrMismatch)
	f.reject(t, f.routeJWT, f.operation, nil, f.opts, gatewayroute.ErrMismatch)
	wrongHolder := f.opts
	wrongHolder.HolderNonce = base64.RawURLEncoding.EncodeToString([]byte("other-challenge!"))
	f.reject(t, f.routeJWT, f.operation, f.backend, wrongHolder, gatewayroute.ErrMismatch)
	sharedNonce := f.opts
	sharedNonce.HolderNonce = sharedNonce.RouteNonce
	f.reject(t, f.routeJWT, f.operation, f.backend, sharedNonce, gatewayroute.ErrMismatch)
	f.accept(t)
}

func TestDraft10Case38EarlierConnectionSameGateway(t *testing.T) {
	f := newDraft10Route(t)
	gateway, backend := draft10MTLS(t, f.peer, f.server)
	// Same peer credential, operation, grant, route, nonce and holder proof.
	// No replay reservation exists, so only the channel distinguishes them.
	f.reject(t, f.routeJWT, f.operation, backend, f.opts, gatewayroute.ErrMismatch)
	old := f.claims[gatewayroute.FieldGatewaySessionBindingSHA256]
	f.bind(t, gateway, backend)
	if f.claims[gatewayroute.FieldGatewaySessionBindingSHA256] == old {
		t.Fatal("new connection reused the exporter")
	}
	f.accept(t)
}

func TestDraft10Case42BothReservations(t *testing.T) {
	f := newDraft10Route(t)
	// An isolated successful attempt establishes the actual two store keys.
	var h, r string
	f.opts.ReserveBoth = func(holder, route string, until time.Time) error {
		h, r = holder, route
		return gatewayroute.SequentialReservations(f.cache.MarkUsed)(h, r, until)
	}
	f.accept(t)
	if h == r || h == "" || r == "" {
		t.Fatal("expected distinct reservations")
	}
	for _, mode := range []string{"sequential", "transaction"} {
		for _, hop := range []string{"holder", "route", "neither"} {
			t.Run(mode+"/"+hop, func(t *testing.T) {
				cache := newAGTPReplayCache()
				conflict := map[string]string{"holder": h, "route": r}[hop]
				prior := f.opts.ChallengeExpiresAt.Add(time.Minute)
				if conflict != "" {
					if err := cache.MarkUsed(conflict, prior); err != nil {
						t.Fatal(err)
					}
				}
				opts := f.opts
				opts.ReserveBoth = gatewayroute.SequentialReservations(cache.MarkUsed)
				if mode == "transaction" {
					opts.ReserveBoth = draft10Transaction(cache)
				}
				got, err := VerifyDraft10GatewayRouteJWT(f.grantJWT, f.holderJWT, f.routeJWT, f.operation, f.backend, opts)
				if conflict == "" {
					if err != nil || got.Actor == "" || len(cache.seen) != 2 {
						t.Fatalf("control got %+v, %v, writes %d", got, err, len(cache.seen))
					}
					return
				}
				if !errors.Is(err, gatewayroute.ErrReplayDetected) || got != (Draft10GatewayResult{}) {
					t.Fatalf("conflict got %+v, %v", got, err)
				}
				want := 1
				if mode == "sequential" && conflict == r {
					want = 2
					if !cache.seen[h].Equal(opts.ChallengeExpiresAt) {
						t.Fatal("first reservation shortened or lost")
					}
				}
				if len(cache.seen) != want || !cache.seen[conflict].Equal(prior) {
					t.Fatal("unexpected write or rollback")
				}
			})
		}
	}
	t.Run("confirmation lost", func(t *testing.T) {
		cache := newAGTPReplayCache()
		opts := f.opts
		lost := errors.New("commit confirmation lost")
		opts.ReserveBoth = func(holder, route string, until time.Time) error {
			if err := gatewayroute.SequentialReservations(cache.MarkUsed)(holder, route, until); err != nil {
				return err
			}
			return lost
		}
		got, err := VerifyDraft10GatewayRouteJWT(f.grantJWT, f.holderJWT, f.routeJWT, f.operation, f.backend, opts)
		if !errors.Is(err, lost) || got != (Draft10GatewayResult{}) || len(cache.seen) != 2 {
			t.Fatalf("lost confirmation got %+v, %v, writes %d", got, err, len(cache.seen))
		}
	})
}

func TestDraft10RoutedDeadlineAndRetention(t *testing.T) {
	for _, first := range []string{"proofs", "challenge", "policy TTL"} {
		for _, offset := range []time.Duration{-time.Nanosecond, 0, time.Nanosecond} {
			t.Run(first+"/"+offset.String(), func(t *testing.T) {
				f := newDraft10Route(t)
				o := f.opts
				at := o.Clock()
				deadline, retainUntil := at.Add(time.Minute), o.ChallengeExpiresAt
				switch first {
				case "challenge":
					o.ChallengeExpiresAt = at.Add(30 * time.Second)
					deadline, retainUntil = o.ChallengeExpiresAt, deadline
				case "policy TTL":
					o.MaxTTL = 10 * time.Second
					deadline = at.Add(o.MaxTTL)
				}
				o.Clock = func() time.Time { return at }
				o.ReserveBoth = func(holder, route string, until time.Time) error {
					at = deadline.Add(offset)
					return gatewayroute.SequentialReservations(f.cache.MarkUsed)(holder, route, until)
				}
				got, err := VerifyDraft10GatewayRouteJWT(f.grantJWT, f.holderJWT, f.routeJWT, f.operation, f.backend, o)
				if offset < 0 {
					if err != nil || got.Actor == "" || !got.ExpiresAt.Equal(deadline) {
						t.Fatalf("before deadline got %+v, %v", got, err)
					}
				} else if !errors.Is(err, gatewayroute.ErrExpired) || got != (Draft10GatewayResult{}) {
					t.Fatalf("expired decision got %+v, %v", got, err)
				}
				if len(f.cache.seen) != 2 {
					t.Fatal("missing prior reservations")
				}
				for _, end := range f.cache.seen {
					if !end.Equal(retainUntil) {
						t.Fatalf("reserved until %v, want %v", end, retainUntil)
					}
				}
			})
		}
	}
}

func TestDraft10RoutedFinalStatus(t *testing.T) {
	f := newDraft10Route(t)
	for _, change := range []func(*Draft10GatewayOptions){
		func(o *Draft10GatewayOptions) { o.FinalStatus = nil },
		func(o *Draft10GatewayOptions) { o.MaxStatusAge = 0 },
		func(o *Draft10GatewayOptions) { o.MaxTTL = 0 },
	} {
		o := f.opts
		change(&o)
		f.reject(t, f.routeJWT, f.operation, f.backend, o, gatewayroute.ErrMissingExpected)
	}
	now := f.opts.Clock()
	limit := now.Add(3 * time.Second)
	unavailable := errors.New("status unavailable")
	for _, tc := range []struct {
		name   string
		change func(*Draft10GatewayStatus)
		want   error
	}{
		{"grant revoked", func(s *Draft10GatewayStatus) { s.Grant.RevokedJWTIDs = []string{"grant-1"} }, ErrRevokedJWTID},
		{"authority key disabled", func(s *Draft10GatewayStatus) { s.Grant.Keys[0].Disabled = true }, ErrDisabledKeyID},
		{"holder key disabled", func(s *Draft10GatewayStatus) { s.Holder.Keys[0].Disabled = true }, ErrDisabledKeyID},
		{"route key disabled", func(s *Draft10GatewayStatus) { s.Route.Keys[0].Disabled = true }, ErrDisabledKeyID},
		{"upstream revoked", func(s *Draft10GatewayStatus) { s.Upstream.Current = false }, gatewayroute.ErrMismatch},
		{"gateway revoked", func(s *Draft10GatewayStatus) { s.Gateway.Current = false }, gatewayroute.ErrMismatch},
		{"freshness missing", func(s *Draft10GatewayStatus) { s.Holder.ObservedAt = time.Time{} }, gatewayroute.ErrMismatch},
		{"future observation", func(s *Draft10GatewayStatus) { s.Route.ObservedAt = limit.Add(time.Nanosecond) }, gatewayroute.ErrMismatch},
		{"age over maximum", func(s *Draft10GatewayStatus) { s.Grant.ObservedAt = now.Add(-time.Nanosecond) }, gatewayroute.ErrMismatch},
		{"upstream expiry missing", func(s *Draft10GatewayStatus) { s.Upstream.ExpiresAt = time.Time{} }, gatewayroute.ErrExpired},
		{"credential expires during lookup", func(s *Draft10GatewayStatus) { s.Gateway.ExpiresAt = limit }, gatewayroute.ErrExpired},
		{"read failure", nil, unavailable},
		{"inclusive age and earliest expiry", func(s *Draft10GatewayStatus) { s.Upstream.ExpiresAt = limit.Add(time.Nanosecond) }, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cache := newAGTPReplayCache()
			o := f.opts
			at := now
			o.Clock = func() time.Time { return at }
			o.MaxStatusAge = limit.Sub(now)
			o.ReserveBoth = gatewayroute.SequentialReservations(cache.MarkUsed)
			o.FinalStatus = func(a gatewayroute.Assertion, cert [sha256.Size]byte) (Draft10GatewayStatus, error) {
				if len(cache.seen) != 2 {
					t.Fatal("status read before both reservations")
				}
				s, err := f.opts.FinalStatus(a, cert)
				if err != nil {
					t.Fatal(err)
				}
				at = limit // final source blocks after the other status reads
				if tc.change == nil {
					return s, unavailable
				}
				tc.change(&s)
				return s, nil
			}
			got, err := VerifyDraft10GatewayRouteJWT(f.grantJWT, f.holderJWT, f.routeJWT, f.operation, f.backend, o)
			if !errors.Is(err, tc.want) || len(cache.seen) != 2 {
				t.Fatalf("got %v, want %v with both reservations retained", err, tc.want)
			}
			if tc.want == nil {
				if !got.ExpiresAt.Equal(limit.Add(time.Nanosecond)) {
					t.Fatalf("expiry %v", got.ExpiresAt)
				}
			} else if got != (Draft10GatewayResult{}) {
				t.Fatal("released result despite failed status check")
			}
		})
	}
}

// A local transaction fixture. Check the pair and publish both writes
// together under one lock. A conflict confirms an abort, never a timeout.
func draft10Transaction(cache *agtpReplayCache) gatewayroute.ReserveBoth {
	var mu sync.Mutex
	return func(holder, route string, until time.Time) error {
		mu.Lock()
		defer mu.Unlock()
		if !cache.seen[holder].IsZero() || !cache.seen[route].IsZero() {
			return identitypolicy.ErrReplayDetected
		}
		cache.seen[holder], cache.seen[route] = until, until
		return nil
	}
}

type draft10RouteFixture struct {
	opts                          Draft10GatewayOptions
	grantJWT, holderJWT, routeJWT string
	operation                     []byte
	peer, server                  tls.Certificate
	backend                       *tls.ConnectionState
	cache                         *agtpReplayCache
	claims                        jwt.MapClaims
	signRoute                     func(*testing.T) string
}

func (f *draft10RouteFixture) reject(t *testing.T, token string, op []byte, backend *tls.ConnectionState, o Draft10GatewayOptions, want error) {
	t.Helper()
	got, err := VerifyDraft10GatewayRouteJWT(f.grantJWT, f.holderJWT, token, op, backend, o)
	if err == nil || want != nil && !errors.Is(err, want) || got != (Draft10GatewayResult{}) || len(f.cache.seen) != 0 {
		t.Fatalf("rejected request got %+v, %v, writes %d", got, err, len(f.cache.seen))
	}
}

func (f *draft10RouteFixture) accept(t *testing.T) {
	t.Helper()
	got, err := VerifyDraft10GatewayRouteJWT(f.grantJWT, f.holderJWT, f.routeJWT, f.operation, f.backend, f.opts)
	if err != nil || got.Peer != "gateway-a" || got.Actor != "agent-a" || got.GrantHash != IdentityGrantHash(f.grantJWT) || got.RequestContextSHA256 != draft10SHA256(f.operation) || len(f.cache.seen) != 2 {
		t.Fatalf("valid control got %+v, %v, writes %d", got, err, len(f.cache.seen))
	}
	for _, expiry := range f.cache.seen {
		if !expiry.Equal(f.opts.ChallengeExpiresAt) {
			t.Fatal("wrong replay retention")
		}
	}
	if !got.ExpiresAt.Equal(f.opts.Clock().Add(time.Minute)) {
		t.Fatalf("unexpected JWT deadline %v", got.ExpiresAt)
	}
}

func (f *draft10RouteFixture) bind(t *testing.T, gateway, backend *tls.ConnectionState) {
	t.Helper()
	channel, err := draft10HopBinding(gateway, "gateway-to-verifier", f.grantJWT, f.operation, f.opts.Expected, f.opts.RouteNonce)
	if err != nil {
		t.Fatal(err)
	}
	f.claims[gatewayroute.FieldGatewaySessionBindingSHA256] = channel
	f.routeJWT = f.signRoute(t)
	f.backend = backend
}

func newDraft10Route(t *testing.T) *draft10RouteFixture {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	f := &draft10RouteFixture{
		cache: newAGTPReplayCache(), claims: testGatewayRouteJWTClaims(now),
		peer: draft10Certificate(t), server: draft10Certificate(t),
		operation: []byte("orders:settle task-a order-1"),
	}
	e := testGatewayExpectedRoute()
	e.RequestContextSHA256 = draft10SHA256(f.operation)
	actor := draft10Certificate(t)
	e.TargetAgentKeyThumbprint = draft10SHA256(actor.Leaf.RawSubjectPublicKeyInfo)
	nonce := func() string {
		var n [16]byte
		if _, err := rand.Read(n[:]); err != nil {
			t.Fatal(err)
		}
		return base64.RawURLEncoding.EncodeToString(n[:])
	}
	f.opts = Draft10GatewayOptions{
		Profile: Draft10GatewayProfile, Expected: e, GatewaySPKI: sha256.Sum256(f.peer.Leaf.RawSubjectPublicKeyInfo),
		HolderNonce: nonce(), RouteNonce: nonce(), ChallengeExpiresAt: now.Add(2 * time.Minute), Clock: func() time.Time { return now },
		ReserveBoth: gatewayroute.SequentialReservations(f.cache.MarkUsed),
	}
	signer := func(opts *JWTVerifyOptions, issuer, kid string, key ed25519.PrivateKey, claims jwt.MapClaims) func(*testing.T) string {
		*opts = JWTVerifyOptions{
			ExpectedIssuer: issuer, ExpectedAudience: e.Audience, ValidMethods: []string{"EdDSA"},
			LocalKeys: []LocalKey{{KeyID: kid, Key: key.Public()}}, Now: now,
		}
		return func(t *testing.T) string {
			t.Helper()
			token := jwt.NewWithClaims(jwt.SigningMethodEdDSA, claims)
			token.Header["kid"] = kid
			s, err := token.SignedString(key)
			if err != nil {
				t.Fatal(err)
			}
			return s
		}
	}
	grant := testDefaultGrantClaims(now)
	grant["cnf"] = map[string]string{"kid": e.TargetAgentKeyThumbprint}
	grant["tenant"], grant["workload"], grant["task_id"], grant["scope"] = e.Tenant, e.TargetWorkload, e.TaskID, e.AuthorityScope
	f.grantJWT = signer(&f.opts.Grant, "manager", "manager-key", draft10Certificate(t).PrivateKey.(ed25519.PrivateKey), grant)(t)
	holder := testDefaultBindingClaims(now, IdentityGrantHash(f.grantJWT))
	holder["nonce"], holder["request_context_sha256"] = f.opts.HolderNonce, e.RequestContextSHA256
	holder["leaf_public_key_sha256"] = e.TargetAgentKeyThumbprint
	actorConn, upstream := draft10MTLS(t, actor, f.peer)
	actorBinding, err := draft10HopBinding(actorConn, "actor-to-gateway", f.grantJWT, f.operation, e, f.opts.HolderNonce)
	if err != nil {
		t.Fatal(err)
	}
	holder["tls_exporter_sha256"] = actorBinding
	f.holderJWT = signer(&f.opts.Holder, e.TargetAgent, e.TargetAgentKeyThumbprint, actor.PrivateKey.(ed25519.PrivateKey), holder)(t)
	observed, err := draft10HopBinding(upstream, "actor-to-gateway", f.grantJWT, f.operation, e, f.opts.HolderNonce)
	if err != nil || observed != holder["tls_exporter_sha256"] {
		t.Fatal("gateway cannot confirm holder channel")
	}
	f.claims["upstream_authn"], f.claims["upstream_peer"], f.claims["next_hop"] = "agent-hok-verified", e.TargetAgent, e.Audience
	f.claims["nonce"], f.claims["grant_hash"] = f.opts.RouteNonce, IdentityGrantHash(f.grantJWT)
	f.claims["target_agent_key_thumbprint"], f.claims["request_context_sha256"] = e.TargetAgentKeyThumbprint, e.RequestContextSHA256
	f.claims["agent_hok_proof_sha256"] = draft10SHA256([]byte(f.holderJWT))
	f.signRoute = signer(&f.opts.Route, e.Issuer, "gateway-signing-key", draft10Certificate(t).PrivateKey.(ed25519.PrivateKey), f.claims)
	f.opts.MaxTTL, f.opts.MaxStatusAge = 3*time.Minute, 2*time.Minute
	f.opts.FinalStatus = func(a gatewayroute.Assertion, cert [sha256.Size]byte) (Draft10GatewayStatus, error) {
		if cert != sha256.Sum256(f.peer.Leaf.Raw) || a.AgentHolderOfKeyProofSHA256 != draft10SHA256([]byte(f.holderJWT)) {
			return Draft10GatewayStatus{}, gatewayroute.ErrMismatch
		}
		valid := Draft10GatewayValidity{Current: true, ObservedAt: now, ExpiresAt: now.Add(time.Hour)}
		role := func(opts JWTVerifyOptions) Draft10GatewaySignerStatus {
			return Draft10GatewaySignerStatus{Draft10GatewayValidity: valid, Keys: slices.Clone(opts.LocalKeys)}
		}
		s := Draft10GatewayStatus{
			Grant: role(f.opts.Grant), Holder: role(f.opts.Holder), Route: role(f.opts.Route),
			Upstream: valid, Gateway: valid,
		}
		s.Upstream.ExpiresAt, s.Gateway.ExpiresAt = actor.Leaf.NotAfter, f.peer.Leaf.NotAfter
		return s, nil
	}
	gateway, backend := draft10MTLS(t, f.peer, f.server)
	f.bind(t, gateway, backend)
	return f
}

func draft10Certificate(t *testing.T) tls.Certificate {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"localhost"}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
}

func draft10MTLS(t *testing.T, peer, serverCert tls.Certificate) (*tls.ConnectionState, *tls.ConnectionState) {
	t.Helper()
	roots, clients := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(serverCert.Leaf)
	clients.AddCert(peer.Leaf)
	a, b := net.Pipe()
	t.Cleanup(func() {
		_ = a.Close()
		_ = b.Close()
	})
	for _, conn := range []net.Conn{a, b} {
		if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	client := tls.Client(a, &tls.Config{Certificates: []tls.Certificate{peer}, MinVersion: tls.VersionTLS13, RootCAs: roots, ServerName: "localhost"})
	server := tls.Server(b, &tls.Config{Certificates: []tls.Certificate{serverCert}, MinVersion: tls.VersionTLS13, ClientCAs: clients, ClientAuth: tls.RequireAndVerifyClientCert, SessionTicketsDisabled: true})
	done := make(chan error, 1)
	go func() { done <- server.Handshake() }()
	if err := client.Handshake(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	c, s := client.ConnectionState(), server.ConnectionState()
	return &c, &s
}
