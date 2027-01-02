// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0

package production

import (
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"strings"
	"time"

	"github.com/ToppyMicroServices/agents-secure-binding/v2/pkg/atls/identitypolicy"
	"github.com/ToppyMicroServices/agents-secure-binding/v2/pkg/atls/sbaipv2"
	"github.com/ToppyMicroServices/agents-secure-binding/v2/pkg/clients"
)

const (
	draft10Protocol = "urn:asb:direct:jwt:draft-10"
	draft10Label    = "EXPERIMENTAL ASB Direct JWT draft-10"
)

var (
	ErrDraft10Channel = errors.New("production: draft-10 requires a verified TLS 1.3 peer and completed handshake without early data")
	ErrDraft10Context = errors.New("production: missing or inconsistent draft-10 interaction")
)

// Draft10Request contains the two peer tokens and verifier-owned inputs.
// Never deserialize transport state, nonce, deadlines or expected application
// context from the peer. EarlyData refers to when the request arrived, even
// if the handshake has finished by the time Verify is called.
type Draft10Request struct {
	GrantJWT, ProofJWT         string
	TLS                        *tls.ConnectionState
	EarlyData                  bool
	TaskContext, TargetContext []byte
	RequestedAuthorization     identitypolicy.AuthorizationV2
	Interaction                Draft10Interaction
	VerifierNonce              []byte
	NonceExpiresAt             time.Time
	Freshness                  identitypolicy.FreshnessInputsV2
}

// Draft10Interaction identifies authenticated application state. For a
// continuation the caller restores the same task, target and constraints,
// including the earliest expiry from all previous decisions.
type Draft10Interaction struct {
	Kind, MessageDirection            string
	ParentInvocationID, ParentTaskRef string
	AuthorizedReverseOperation        string
	SessionRef                        string
	PreviousExpiry                    time.Time
}

// NewDraft10Nonce returns a fresh verifier challenge. The issuer keeps
// its deadline and exact bytes in trusted state for this attempt.
func NewDraft10Nonce() []byte {
	nonce := make([]byte, 32)
	rand.Read(nonce)
	return nonce
}

func (i Draft10Interaction) taskContext(task []byte) ([]byte, error) {
	if len(task) == 0 {
		return nil, ErrDraft10Context
	}
	fields := []string{string(task), i.Kind}
	switch i.Kind {
	case "direct":
		if i != (Draft10Interaction{Kind: "direct"}) {
			return nil, ErrDraft10Context
		}
	case "continuation":
		if i.SessionRef == "" || i.PreviousExpiry.IsZero() || i != (Draft10Interaction{Kind: "continuation", SessionRef: i.SessionRef, PreviousExpiry: i.PreviousExpiry}) {
			return nil, ErrDraft10Context
		}
		fields = append(fields, i.SessionRef)
	case "reverse", "checkpoint", "callback":
		if !i.PreviousExpiry.IsZero() || i.SessionRef != "" {
			return nil, ErrDraft10Context
		}
		fields = append(fields, i.MessageDirection, i.ParentInvocationID, i.ParentTaskRef)
		if i.Kind == "reverse" || (i.Kind == "checkpoint" && i.AuthorizedReverseOperation != "") {
			fields = append(fields, i.AuthorizedReverseOperation)
		} else if i.AuthorizedReverseOperation != "" {
			return nil, ErrDraft10Context
		}
	default:
		return nil, ErrDraft10Context
	}
	var result []byte
	for n, v := range fields {
		if n > 0 && (v == "" || strings.TrimSpace(v) != v) || uint64(len(result))+4+uint64(len(v)) > math.MaxUint32 {
			return nil, ErrDraft10Context
		}
		result = binary.BigEndian.AppendUint32(result, uint32(len(v)))
		result = append(result, v...)
	}
	return result, nil
}

func draft10Hash(v [32]byte) string { return "sha256:" + hex.EncodeToString(v[:]) }

// Binding derives the expected fields from the connection carrying this
// request. It does not authenticate the JWTs or make an acceptance decision.
// The transport selects the profile for the peer's actual TLS role.
func (p Draft10Profile) Binding(req Draft10Request) (identitypolicy.BindingV2, error) {
	var empty identitypolicy.BindingV2
	state := req.TLS
	if req.EarlyData || state == nil || !state.HandshakeComplete || state.Version != tls.VersionTLS13 ||
		len(state.PeerCertificates) == 0 || state.PeerCertificates[0] == nil || len(state.VerifiedChains) == 0 ||
		len(state.VerifiedChains[0]) == 0 || state.VerifiedChains[0][0] == nil || !state.PeerCertificates[0].Equal(state.VerifiedChains[0][0]) ||
		(p.EndpointRole != "server-tls-endpoint" && p.EndpointRole != "client-tls-endpoint") {
		return empty, ErrDraft10Channel
	}
	task, err := req.Interaction.taskContext(req.TaskContext)
	if err != nil {
		return empty, err
	}
	return p.bindingForTask(req, task)
}

func (p Draft10Profile) bindingForTask(req Draft10Request, task []byte) (identitypolicy.BindingV2, error) {
	var empty identitypolicy.BindingV2
	state := req.TLS
	// Bind the canonical application operation and the exact requested
	// capabilities independently. JSON uses the fixed AuthorizationV2 field
	// order and preserves list order for this private profile.
	auth, err := json.Marshal(req.RequestedAuthorization)
	if err != nil || len(req.TargetContext) == 0 || uint64(len(req.TargetContext))+uint64(len(auth))+8 > math.MaxUint32 {
		return empty, ErrDraft10Context
	}
	target := binary.BigEndian.AppendUint32(nil, uint32(len(req.TargetContext)))
	target = append(target, req.TargetContext...)
	target = binary.BigEndian.AppendUint32(target, uint32(len(auth)))
	target = append(target, auth...)
	encoded, err := sbaipv2.EncodeContext(sbaipv2.ContextInputs{
		EndpointRole: p.EndpointRole, InteractionType: p.InteractionType, ProtocolID: draft10Protocol,
		Audience: p.Audience, GrantHash: clients.IdentityGrantDigest(req.GrantJWT),
		TaskContext: task, TargetContext: target, VerifierNonce: req.VerifierNonce,
	})
	if err != nil {
		return empty, err
	}
	ekm, err := state.ExportKeyingMaterial(draft10Label, encoded, sbaipv2.ExporterLength)
	if err != nil {
		return empty, err
	}
	hashes, err := sbaipv2.DeriveHashes(encoded, state.PeerCertificates[0].RawSubjectPublicKeyInfo, ekm)
	if err != nil {
		return empty, err
	}
	if draft10Hash(hashes.AcceptedEndpointSPKISHA256) != p.PeerSPKISHA256 {
		return empty, ErrDraft10Channel
	}
	b := identitypolicy.BindingV2{
		EndpointRole: p.EndpointRole, InteractionType: p.InteractionType,
		AcceptedEndpointSPKISHA256: p.PeerSPKISHA256, TLSExporterSHA256: draft10Hash(hashes.TLSExporterSHA256),
		BindingContextSHA256: draft10Hash(hashes.BindingContextSHA256),
		VerifierNonce:        base64.RawURLEncoding.EncodeToString(req.VerifierNonce),
	}
	if p.Attestation != nil {
		b.AttestationBinderSHA256 = draft10Hash(hashes.AttestationBinderSHA256)
	}
	return b, nil
}
