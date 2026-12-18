// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0

package directv1_test

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/ToppyMicroServices/agents-secure-binding/v2/pkg/atls/identitypolicy"
	"github.com/ToppyMicroServices/agents-secure-binding/v2/pkg/clients"
	"github.com/ToppyMicroServices/agents-secure-binding/v2/pkg/production"
)

type vector struct {
	ReplayTTL     map[string]map[string]int    `json:"replay_ttl_seconds"`
	Time          time.Time                    `json:"verification_time"`
	Keys          map[string]ed25519.PublicKey `json:"public_keys"`
	Grant         string                       `json:"grant_jws"`
	GrantHash     string                       `json:"grant_hash"`
	Audience      string                       `json:"audience"`
	Action        string                       `json:"action"`
	Nonce         string                       `json:"nonce"`
	SPKI          string                       `json:"leaf_spki_hex"`
	LeafHash      string                       `json:"leaf_public_key_sha256"`
	Label         string                       `json:"exporter_label"`
	Length        int                          `json:"exporter_length"`
	Reference     construction                 `json:"reference"`
	Production    construction                 `json:"production"`
	SoftwareProof string                       `json:"software_proof_jws"`
	Appraisal     production.AttestationResult `json:"appraisal"`
}

type construction struct {
	Context      string `json:"context_hex"`
	EKM          string `json:"synthetic_ekm_hex"`
	ExporterHash string `json:"tls_exporter_sha256"`
	RequestHash  string `json:"request_context_sha256"`
	Binder       string `json:"attestation_binder_sha256"`
	Proof        string `json:"proof_jws"`
}

func load(t *testing.T) vector {
	t.Helper()
	raw, err := os.ReadFile("binding.json")
	if err != nil {
		t.Fatal(err)
	}
	var v vector
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func rawHex(t *testing.T, value string) []byte {
	t.Helper()
	b, err := hex.DecodeString(value)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func hash(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// The reference framing is deliberately independent of ASB encoders.
func field(name string, data []byte) string {
	b := binary.BigEndian.AppendUint16(nil, uint16(len(name)))
	b = append(b, name...)
	b = binary.BigEndian.AppendUint32(b, uint32(len(data)))
	return string(append(b, data...))
}

func TestD2Bytes(t *testing.T) {
	v := load(t)
	grant := sha256.Sum256([]byte("sbaip.identity-grant.jwt.v1\x00" + v.Grant))
	if v.GrantHash != "sha256:"+hex.EncodeToString(grant[:]) || clients.IdentityGrantHash(v.Grant) != v.GrantHash {
		t.Fatal("wrong digest of exact compact JWS")
	}
	task := field("action", []byte(v.Action)) + field("tenant", []byte("tenant-01"))
	ref := "sbaip-l2-context-v1\x00" + field("role", []byte("client-to-agent")) +
		field("protocol_id", []byte("sbaip-jwt-jws-v1")) + field("aud", []byte(v.Audience)) +
		field("grant_hash", grant[:]) + field("task_context", []byte(task)) +
		field("verifier_nonce_or_attempt_id", []byte(v.Nonce))
	prod := "asb.direct-agent.production.v1\x00" + v.Nonce + "\x00" + v.Action
	spki := rawHex(t, v.SPKI)
	if production.DirectAgentV1ExporterLabel != v.Label || v.Length != 32 || hash(spki) != v.LeafHash {
		t.Fatal("exporter policy or leaf hash drift")
	}
	for _, tc := range []struct {
		name, context, request string
		c                      construction
	}{
		{"reference", ref, ref, v.Reference}, {"production", prod, v.Action, v.Production},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if hex.EncodeToString([]byte(tc.context)) != tc.c.Context {
				t.Fatal("wrong exporter context bytes")
			}
			ekm := rawHex(t, tc.c.EKM)
			if len(ekm) != v.Length || hash(ekm) != tc.c.ExporterHash || hash([]byte(tc.request)) != tc.c.RequestHash {
				t.Fatal("wrong exporter or request digest")
			}
			inner := sha256.Sum256(append(spki, ekm...))
			if hash(inner[:]) != tc.c.Binder {
				t.Fatal("wrong attestation binder")
			}
		})
	}
}

// Observe exactly what a verifier passes to the replay store.
type reservations map[string]time.Time

func (r reservations) MarkUsed(key string, expiry time.Time) error {
	if _, ok := r[key]; ok {
		return identitypolicy.ErrReplayDetected
	}
	r[key] = expiry
	return nil
}

func (v vector) expected(c construction) identitypolicy.Binding {
	return identitypolicy.Binding{
		LeafPublicKeySHA256: v.LeafHash, TLSExporterSHA256: c.ExporterHash,
		RequestContextSHA256: c.RequestHash, AttestationBinderSHA256: c.Binder, Nonce: v.Nonce,
	}
}

func (v vector) verifier(role string) clients.JWTVerifyOptions {
	return clients.JWTVerifyOptions{
		ExpectedIssuer: "urn:test:" + role, ExpectedAudience: v.Audience,
		ValidMethods: []string{"EdDSA"}, LocalKeys: []clients.LocalKey{{KeyID: role, Key: v.Keys[role]}},
	}
}

func policy() identitypolicy.Policy {
	return identitypolicy.Policy{
		Mode: identitypolicy.ModeRequired, SetMode: identitypolicy.SetModeExact,
		Require: identitypolicy.Requirements{L3: true, L4: true, L5: true, L6: true},
		Expected: identitypolicy.Values{
			Service: "protected-change", Agent: "example-agent", TaskID: "change-0001",
			IntentRef: "change:intent:apply", CapabilityRef: "change:capability:write", Scopes: []string{"change.write"},
			Resources: []string{"config://tenant-01/feature-x"}, AuthorizationDetails: []string{"change:set-enabled"},
		},
	}
}

func TestReferenceV1(t *testing.T) {
	v := load(t)
	marks := reservations{}
	opts := clients.SessionIdentityJWTOptions{
		Grant: v.verifier("manager"), SessionBinding: v.verifier("agent"),
		Policy: policy(), ExpectedBinding: v.expected(v.Reference), ReplayCache: marks, Now: v.Time,
	}
	result, err := clients.VerifySessionIdentityJWT(v.Grant, v.Reference.Proof, opts)
	if err != nil {
		t.Fatal(err)
	}
	key := strings.Join([]string{v.GrantHash, v.Audience, v.Reference.ExporterHash, v.Reference.RequestHash, v.Nonce}, "\x00")
	if result.Grant.GrantHash != v.GrantHash || len(marks) != 1 || !marks[key].Equal(v.Time.Add(120*time.Second)) {
		t.Fatal("wrong grant or reference v1 reservation")
	}
	if _, err := clients.VerifySessionIdentityJWT(v.Grant, v.Reference.Proof, opts); !errors.Is(err, identitypolicy.ErrReplayDetected) {
		t.Fatalf("duplicate: %v", err)
	}
	// Exercise missing proof fields after signature validation. This checks
	// the policy layer and does not involve a second, invalid signature.
	for _, tc := range []struct {
		name  string
		clear func(*identitypolicy.Binding)
	}{
		{"missing peer", func(b *identitypolicy.Binding) { b.LeafPublicKeySHA256 = "" }},
		{"missing exporter", func(b *identitypolicy.Binding) { b.TLSExporterSHA256 = "" }},
		{"missing request", func(b *identitypolicy.Binding) { b.RequestContextSHA256 = "" }},
		{"missing required binder", func(b *identitypolicy.Binding) { b.AttestationBinderSHA256 = "" }},
		{"missing nonce", func(b *identitypolicy.Binding) { b.Nonce = "" }},
		{"missing expiry", func(b *identitypolicy.Binding) { b.ExpiresAt = time.Time{} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			proof := result.Statement
			tc.clear(&proof.Binding)
			assertion, err := identitypolicy.NewAssertionFromSessionBinding(result.Grant, proof, v.Time)
			if err == nil {
				err = opts.Policy.ValidateAssertion(assertion, opts.ExpectedBinding, v.Time)
			}
			if !errors.Is(err, identitypolicy.ErrMissingBinding) {
				t.Fatalf("expected a missing binding field, got %v", err)
			}
		})
	}
	for _, tc := range []struct {
		name   string
		change func(*identitypolicy.Binding)
	}{
		{"other TLS exporter", func(b *identitypolicy.Binding) { b.TLSExporterSHA256 = v.Production.ExporterHash }},
		{"other request", func(b *identitypolicy.Binding) { b.RequestContextSHA256 = v.Production.RequestHash }},
		{"other nonce", func(b *identitypolicy.Binding) { b.Nonce = "new-attempt" }},
		{"other peer", func(b *identitypolicy.Binding) { b.LeafPublicKeySHA256 = hash([]byte("other key")) }},
		{"production context", func(b *identitypolicy.Binding) { *b = v.expected(v.Production) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			local := opts
			fresh := reservations{}
			local.ReplayCache = fresh
			tc.change(&local.ExpectedBinding)
			if _, err := clients.VerifySessionIdentityJWT(v.Grant, v.Reference.Proof, local); !errors.Is(err, identitypolicy.ErrMismatch) || len(fresh) != 0 {
				t.Fatalf("expected a mismatch and no reservation, got %v and %d reservations", err, len(fresh))
			}
		})
	}
}

func (v vector) authority(role string) production.AuthorityPolicy {
	opts := v.verifier(role)
	return production.AuthorityPolicy{
		ExpectedIssuer: opts.ExpectedIssuer, ExpectedAudience: v.Audience, ValidMethods: opts.ValidMethods,
		TrustSource:      production.StaticTrustSource{Trust: production.TrustSnapshot{Keys: opts.LocalKeys}},
		MaxTokenLifetime: 10 * time.Minute, ClockSkew: 5 * time.Second,
	}
}

func TestProductionV1(t *testing.T) {
	v := load(t)
	ctx := context.Background()
	marks := reservations{}
	p := production.Profile{
		GrantAuthority: v.authority("manager"), BindingAuthority: v.authority("agent"),
		IdentityPolicy: policy(), ReplayCache: marks, Now: func() time.Time { return v.Time },
		Attestation: production.SignedAttestationPolicy{
			TrustedKeys: map[string]ed25519.PublicKey{"appraiser": v.Keys["appraiser"]},
			PolicyID:    "test-policy", AllowedMeasurements: []string{"sha256:" + strings.Repeat("a", 64)}, MaxAge: time.Minute,
		},
	}
	req := production.VerifyRequest{
		GrantJWT: v.Grant, SessionBindingJWT: v.Production.Proof,
		ExpectedBinding: v.expected(v.Production), Attestation: v.Appraisal,
	}
	s := production.SoftwareOnlyProfile{
		GrantAuthority: p.GrantAuthority, BindingAuthority: p.BindingAuthority,
		IdentityPolicy: p.IdentityPolicy, ReplayCache: marks, Now: p.Now,
	}
	soft := production.SoftwareOnlyVerifyRequest{
		GrantJWT: v.Grant, SessionBindingJWT: v.SoftwareProof, ExpectedBinding: req.ExpectedBinding,
	}
	soft.ExpectedBinding.AttestationBinderSHA256 = ""
	t.Run("require attested proof", func(t *testing.T) {
		wrong := req
		wrong.SessionBindingJWT = soft.SessionBindingJWT
		if _, err := p.Verify(ctx, wrong); err == nil || len(marks) != 0 {
			t.Fatal("software proof accepted or reserved by attested verifier")
		}
	})
	t.Run("require software proof", func(t *testing.T) {
		wrong := soft
		wrong.SessionBindingJWT = req.SessionBindingJWT
		if _, err := s.Verify(ctx, wrong); err == nil || len(marks) != 0 {
			t.Fatal("attested proof accepted or reserved by software verifier")
		}
	})

	// The pinned v1.1.1 release predates the renewable appraisal and skew
	// rules introduced in bf70054a. Select the oracle by the linked package.
	deadlines := v.ReplayTTL[reflect.TypeFor[production.Profile]().PkgPath()]
	for _, tc := range []struct {
		domain string
		verify func() (production.AcceptedIdentity, error)
	}{
		{"asb.production.v1", func() (production.AcceptedIdentity, error) { return p.Verify(ctx, req) }},
		{"asb.production.software-only.v1", func() (production.AcceptedIdentity, error) { return s.Verify(ctx, soft) }},
	} {
		t.Run(tc.domain, func(t *testing.T) {
			id, err := tc.verify()
			if err != nil || id.Agent != "example-agent" || id.TaskID != "change-0001" {
				t.Fatalf("unexpected identity or error: %v", err)
			}
			key := strings.Join([]string{tc.domain, v.GrantHash, v.Audience, v.Production.RequestHash, v.Nonce}, "\x00")
			ttl := time.Duration(deadlines[tc.domain]) * time.Second
			if ttl <= 0 {
				t.Fatal("missing retention expectation for this module and replay domain")
			}
			expiry, ok := marks[key]
			if !ok || !expiry.Equal(v.Time.Add(ttl)) {
				t.Fatalf("reservation present=%t, expiry=%v, want %v", ok, expiry, v.Time.Add(ttl))
			}
			if _, err := tc.verify(); !errors.Is(err, identitypolicy.ErrReplayDetected) {
				t.Fatalf("duplicate: %v", err)
			}
		})
	}
	if len(marks) != 2 {
		t.Fatal("expected exactly one reservation per production domain")
	}
}
