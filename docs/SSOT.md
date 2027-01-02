# Session-Bound Agent Identity Profile

Draft v0.5-review7

Copyright (c) 2026 ToppyMicroServices OÜ

Author: Akira Okutomi

SPDX-License-Identifier: Apache-2.0

## Abstract

This profile binds upper-layer identity and authorization material to an
accepted TLS 1.3 session and to post-handshake platform-attestation facts. It
uses accepted TLS/exported-authenticator results as inputs; it does not verify
TLS 1.3, define a TLS extension, or define attested TLS. It is
application-protocol neutral at D0 through D2 and does not depend on any
application protocol to supply the trust model described here.

This profile is not a TLS extension. It is an application-profile acceptance
gate that consumes TLS 1.3, exported-authenticator, exporter, and attestation
results.

The core rule is simple: a verifier accepts a peer only when the peer's
authenticated identity, session binding, freshness state, and local policy all
refer to the same intended session, platform, service, agent, task, and
authority boundary.

## 1. Status

This is a repository security-hardening profile. It is not an IETF consensus
document and it does not define a new TLS handshake, a TLS extension, a new
attestation evidence format, a new identity provider, or a new application core
protocol.

Within this repository, this Markdown file is the normative source for the
profile. Rendered specifications, notes, reports, and tests are derived from it
unless they explicitly say otherwise.

Direct-Agent v1 has two distinct D2 constructions in this document. Section 11
defines the reference encoding and Section 11.2 specifies the deployed
`pkg/production` encoding. A deployment MUST select one locally before
verification. The same token version does not imply identical exporter inputs
or replay namespaces. Section 16 gives the matching replay rules. The
[draft comparison](ietf-draft-alignment.md) distinguishes public SBAIP-09,
the local SBAIP-10 proposal and ASB's experimental V2 profiles. Sections
11.3, 18.1 and 18.2 are optional ASB extensions. They cover the live GPU
path, channel-scoped KV isolation and a separate reconnect policy.

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT",
"SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and
"OPTIONAL" are to be interpreted as described in BCP 14, RFC 2119 and RFC 8174
when, and only when, they appear in all capitals.

Normative requirements in this file apply to the profile behavior, not to a
particular library layout. Implementation-status sections are descriptive unless
they use the BCP 14 keywords above. Appendix D is non-normative.

The review boundary is intentionally narrow. TLS 1.3, certificate-path
validation, exporter computation, and key-schedule security are trusted
components supplied by the deployment TLS stack. Attestation evidence syntax and
appraisal policy are supplied by a concrete binding profile or deployment
appraisal profile. This profile specifies how the verifier uses the accepted
session, accepted binder values, authenticated grants, replay state, and local
policy before returning a profile-authenticated identity.

## 2. Terms

Session-Bound Agent Identity Profile means an application-profile acceptance
gate over ordinary TLS 1.3, post-handshake platform attestation, session
binding, authenticated identity material, and verifier-local policy. It is not a
TLS extension. Platform attestation does not replace the TLS handshake and does
not authenticate the platform before a TLS channel exists.

The older shorthand `aTLS` is reserved for existing CoCos implementation code
paths, package names, or historical text. It is a legacy implementation name,
not a claim that this profile defines attested TLS or a TLS extension. New
profile text should use "Session-Bound Agent Identity Profile" for the complete
D0-D6 profile and "accepted TLS/exported-authenticator and attestation facts"
for the consumed lower-layer inputs.

Repository artifacts may contain AGTP-named packages, tests, claim aliases, or
historical notes. In this profile, AGTP is an implementation/reference
namespace only. It is not an application-protocol dependency, not an authority
source, and not part of the trust model.

Identity Grant means an authority statement issued by a Manager or another
locally trusted policy authority. It authorizes upper-layer identity, task, and
authorization values.

Session Binding Statement means a holder-of-key proof that binds one verified
Identity Grant to one accepted TLS or exported-authenticator session. It does
not authorize service, tenant, task, scope, resource, or capability values.

Expected values are verifier-local policy inputs. Observed values are values
extracted from authenticated grants, session-bound statements, attestation
claims, trusted manifests, or locally derived request state. Observed values do
not become expected values without a trusted local policy decision.

Acceptance decision means the point at which a verifier returns a peer identity
or authorization result to the application as profile-authenticated. Replay state
that protects one-shot bindings is committed before this decision is returned.

## 3. Scope

This profile covers the checks needed before an application treats an accepted
TLS peer as the intended platform, service, agent, task, or authorized actor.
It focuses on fail-closed binding across three classes of facts:

1. accepted TLS and post-handshake attestation facts;
2. authenticated identity and authorization material;
3. verifier-local expected policy.

Out of scope:

- selecting a specific identity provider;
- standardizing a concrete wire-token format;
- changing attestation evidence formats;
- changing lower-layer TLS or post-handshake attestation wire protocols;
- proving a complete end-to-end authorization model;
- defining generic OAuth, OIDC, JWT, JWS, CWT, or COSE behavior except where
  this profile relies on them for fail-closed acceptance.

A requirement belongs in this profile when omitting it could cause any of these
acceptance failures:

- a binding from the wrong live TLS or attestation session is accepted;
- the right platform is accepted for the wrong service, tenant, agent, task, or
  authority boundary;
- replay, stale state, missing state, or required-mode downgrade is accepted;
- peer-selected metadata becomes verifier policy;
- a security result, authorization decision, or verification result is reused
  outside the session or request for which it was produced.

## 4. Relationship to existing specifications

Most building blocks are already standardized. This profile composes them and
adds repository-specific fail-closed requirements for identity, session binding,
replay, canonical references, local policy comparison, and cache safety.

| Area | Reference | Profile decision |
| --- | --- | --- |
| Normative keywords | BCP 14: RFC 2119 and RFC 8174 | Keywords apply to this repository profile only. |
| OAuth roles and authorization vocabulary | RFC 6749 and RFC 9396 | Manager, Agent, relying party, `scope`, `resource`, and `authorization_details` are mapped by this profile. |
| JWT/JWS syntax and safety | RFC 7519, RFC 7515, and RFC 8725 | The two-token Identity Grant plus Session Binding Statement model, profile token type/version, `grant_hash`, and the mandatory claim set are profile choices. Legacy AGTP adapters may expose compatibility claim names, but those names are not normative profile names. |
| Proof-of-possession pattern | RFC 7800 and RFC 8705 | The Agent confirmation-key rule follows the PoP pattern. The exact Session Binding Statement claims are profile-specific. |
| TLS channel binding and exported authenticators | RFC 9266 and RFC 9261 | The profile consumes accepted lower-layer binding facts. It does not define a new TLS exporter or exported-authenticator format. |
| Remote attestation roles | RFC 9334 | The attestation-binder hash, accepted-evidence policy, and D1/D2 wiring are profile details. |
| CWT/COSE | RFC 8392 and RFC 9052 | CWT/COSE is an alternative encoding for the same semantics, not a different trust model. |
| Wallets, DID, and verifiable credentials | Deployment-specific; related work includes W3C DID and Verifiable Credentials specifications | A wallet can act as the holder-side presenter: store grants or credentials, protect confirmation keys, and create or present session-bound material after verifier challenge. Wallet metadata, display names, card fields, and credential labels are not verifier policy and do not replace Identity Grant, Session Binding Statement, replay, or local-policy checks. |
| Repository implementation references | AGTP drafts/adapters and CoCos legacy `pkg/atls` implementation experience | These remain useful references for implementation, test vectors, and session/attestation wiring. They are not normative application-protocol dependencies for this profile. |
| HTTP response caching | RFC 9111 | The core rule is that security-state objects and verification results are not cacheable acceptance evidence. Detailed response-cache guidance is separated into `docs/http-cache-profile.md`. |
| OIDC | OpenID Connect Core | OIDC is vocabulary only. This profile does not require OIDC. |
| D0-D6, Identity Grant, Session Binding Statement, canonical references | Not standardized as one combined profile | These are local names for fail-closed identity binding. |

## 5. Threat model

The attacker can observe, replay, reorder, or relay network messages. The
attacker can provide malicious application metadata. The attacker can run
another Agent on the same machine or in the same deployment environment.

In the Alice-side example, malware may influence peer-provided metadata or try
to reuse old grants or binding statements. It does not fully control Alice's
verifier process, local policy store, OS sandbox, keychain, or trusted Manager
key configuration.

The lower layers are assumed to implement TLS 1.3 validation,
exported-authenticator validation, and platform-evidence appraisal correctly.
This profile defines the identity and policy material that must be bound to
those lower-layer facts before the application accepts the peer as the intended
Agent.

If the deployment accepts an insecure TLS connection, disables certificate
validation where it is required, or appraises attestation evidence incorrectly,
this profile cannot repair that lower-layer decision. The profile's checks start
from the accepted session and accepted appraisal result.

Out of scope for this threat model:

- a fully compromised verifier process or local policy store;
- a malicious or compromised trusted Manager or policy authority;
- compromise of all local secret storage, OS isolation, or keychain controls;
- denial of service;
- side-channel leakage outside the identity-binding path.

| Threat | Required design consequence |
| --- | --- |
| Network relay or borrowed attestation | Bind the verified grant to the accepted TLS exporter context, one-shot session binding, endpoint-key confirmation, and attestation-binder hash when present. |
| Replay of old grants or bindings | Use `iat`, `exp`, unique IDs, and one-shot nonce or binding state. Required-mode deployments fail closed when replay state is unavailable. |
| Same-machine wrong-Agent | Keep Manager keys and Agent confirmation keys in separate trust domains. Accept only a Session Binding Statement signed by the grant-authorized confirmation key or by a key explicitly authorized by local policy. |
| Peer-provided metadata injection | Build accepted identity only from authenticated grants, session-bound statements, and local expected policy. |
| Service, tenant, deployment, task, or capability diversion | Compare D3 through D6 values against local expected values. Required dimensions fail closed when expected values are missing or ambiguous. |
| Token substitution between grant and binding | Carry a domain-separated `grant_hash` over the exact signed grant bytes. Reject mismatched grant and binding pairs. |
| Key rotation, stale key, or revocation failure | Reject unknown, stale, retired, or revoked Manager keys, Agent binding keys, and grant IDs. Remote key sources need freshness and failure behavior. |
| Cache confusion or cross-authority leakage | Do not reuse identity tokens, binding statements, attestation evidence, authorization decisions, or verification results as acceptance evidence. |
| Gateway route confusion | In gateway-terminated deployments, authenticate the gateway-to-Agent route. Gateway session binding alone proves only the gateway endpoint. |
| Semantic alias or fuzzy-match confusion | Use canonical identifiers for decision-sensitive semantic values. Fuzzy matching, alias repair, or model interpretation is not an acceptance authority. |

If Alice's verifier, local expected-policy source, or trusted key store is fully
compromised, token design alone cannot recover security. Those cases require
host isolation, policy-file integrity, secret isolation, process isolation, and
operational controls outside this profile.

## 6. Dimension model

The dimension model separates lower-layer session and attestation binding from
upper-layer deployment, agent, task, and authorization policy. Other profiles
may collapse, rename, or extend these dimensions if they preserve the same
fail-closed checks.

| Dimension | Verification target | Main failure class |
| --- | --- | --- |
| D0 | Live TLS channel | MITM or session confusion |
| D1 | Attested platform validity | Fake, malformed, or untrusted platform evidence |
| D2 | Attestation-to-channel or authenticator-to-channel binding | Relay, replay, or borrowed evidence |
| D3 | Intended service, tenant, deployment, or environment | Service or tenant diversion |
| D4 | Intended workload, process, or agent | Same-machine wrong-Agent |
| D5 | Intended task, thread, context, or delegation | Cross-task or context diversion |
| D6 | Intended authorization or capability policy | Confused deputy or privilege escalation |

D0 through D2 can be tested with transport, attestation, and implementation
regressions. D3 through D6 require explicit policy inputs before a verifier or
application layer can enforce them consistently.

## 7. Application-protocol boundary

TLS and the TLS/attestation binding portion of the profile are responsible for
D0 through D2:

- authenticating the live TLS channel;
- appraising attested platform or VM evidence;
- binding authenticator or attestation material to the accepted TLS session.

An application profile carries or references the upper-layer identity and
policy material needed for D3 through D6:

- intended service, tenant, deployment, or environment;
- intended workload, process, or Agent;
- intended task, thread, context, or delegation;
- authorization or capability policy.

Relay defense remains a D2 session-binding question. Diversion and wrong-Agent
prevention require D3 and D4 policy comparison. Task and capability checks then
continue at D5 and D6.

Current application-protocol drafts do not by themselves provide all semantic
binding needed for service, tenant, Agent, task, capability, canonical-reference,
replay, and local-policy checks. The application protocol may carry
authenticated policy inputs, such as an Identity Grant, and bind them to the
accepted TLS session through a Session Binding Statement. The verifier still
compares the resulting observed values with local expected values before
accepting the peer.

| Review item | Question | Profile requirement | Negative-test anchor |
| --- | --- | --- | --- |
| SP-01 | Is identity material bound to the accepted TLS and attestation session? | Verify the Session Binding Statement against the request/exporter context, grant hash, audience, nonce, endpoint-key confirmation, attestation binder when present, and replay state. | relay; binder mismatch |
| SP-02 | Which values are local policy and which are peer claims? | Compare service, tenant, deployment, agent, task, scope, resource, and authorization values against local expected policy. | diversion; wrong-Agent; binding confusion |
| SP-03 | Which freshness values are one-shot? | Reject repeated Session Binding Statement IDs, nonces, or task-binding values when one-shot use is required. | replay |
| SP-04 | What happens when grant or binding material is missing, unsupported, substituted, or partly verified? | Required mode fails closed. Neither Identity Grant nor Session Binding Statement is sufficient alone. | downgrade; nested-token substitution |
| SP-05 | Which responses are safe for shared caching? | Treat caller-dependent responses as `private` with adequate partitioning or `no-store`. Do not cache security inputs or verification results as acceptance evidence. | caller-dependent cache leak |
| SP-06 | Are semantic references canonical? | Reject non-canonical, ambiguous, fuzzy-matched, or receiver-repaired decision values. | semantic alias confusion |
| SP-07 | Are Manager and Agent keys separated? | Reject Manager keys used as Agent confirmation keys and Agent keys used as Manager signing keys. | key-role confusion |
| SP-08 | Is gateway routing authenticated? | In gateway mode, bind the gateway endpoint and the gateway-to-Agent route separately. | gateway route confusion |

## 8. Authority and key separation

One implementation profile used in this repository is:

```text
Identity Grant + session-bound profile + OAuth/OIDC-style semantics + JWT/JWS encoding
```

OAuth and OIDC provide claim semantics and review vocabulary. JWT/JWS provides
one signed-token encoding. CWT/COSE provides a compact binary encoding for the
same trust model.

The repository's AGTP adapters are treated as one reference implementation
namespace for this model. The profile does not rely on AGTP to supply security
semantics, routing semantics, policy authority, or replay protection.

The profile keeps three key roles separate:

| Key role | Purpose |
| --- | --- |
| TLS endpoint key | Proves possession for the accepted TLS or exported-authenticator endpoint. |
| Agent binding key | Signs the Session Binding Statement that binds a verified grant to the accepted TLS session. |
| Manager or policy-authority key | Signs Identity Grants that authorize intended deployment, Agent, task, or capability values. |

These keys may be related by deployment policy, but they MUST NOT be treated as
the same key by default. The Manager key is a token-signing or policy-authority
key, not a TLS endpoint key.

Manager signing keys MUST NOT be accepted as Agent confirmation keys. Agent
confirmation keys MUST NOT be accepted as Manager or policy-authority signing
keys. A deployment MAY explicitly authorize an endpoint key for session binding,
but that authorization must come from the verified grant or from local policy;
it must not be inferred from the TLS session alone.

The JWS protected header `kid` is only a key-selection hint. Acceptance also
requires issuer, audience, algorithm allow-list, key status, key use, profile
version, token type, time validity, and local policy checks. The signing-method
allow-list MUST NOT include `none`.

### 8.1 Wallet presentation model

A deployment MAY place the holder-side material in a wallet. In this profile, a
wallet is a presentation and key-protection component, not a new trust root.
Common wallet responsibilities are:

- store Identity Grants, verifiable credentials, DID references, or reference
  tokens issued by a Manager or another locally trusted policy authority;
- protect the Agent confirmation key or another locally authorized binding key;
- receive verifier-provided context, audience, nonce, and TLS/exporter-derived
  binding inputs from the local profile implementation;
- sign or present a Session Binding Statement only after those current-session
  inputs are available;
- perform selective disclosure or user/operator consent flows before presenting
  non-essential D3 through D6 attributes.

A wallet-created presentation is acceptable only if the verifier can still check
the same profile invariant: the verified grant, confirmation key,
Session Binding Statement, accepted TLS/exporter context, attestation binding,
replay state, and local expected policy all refer to the same interaction.

Wallet display metadata, card labels, credential names, DID aliases, QR-code
labels, user-visible account names, and consent-screen text MUST NOT become
verifier expected policy. A wallet-signed value is an authority statement only
when the wallet key is itself configured as a Manager or policy-authority key
for that issuer, audience, key use, and profile version.

Pre-signed wallet presentations that do not include the current verifier
context, current TLS exporter hash, current request-context hash, audience,
nonce, expiry, and grant hash are not session-bound and MUST NOT be accepted as
Session Binding Statements.

DID or Verifiable Credential proofs MAY be used as an encoding or source for an
Identity Grant when local policy trusts the issuer and the proof preserves the
same audience, freshness, canonical-reference, key-use, and revocation rules.
They still need a separate current-session Session Binding Statement unless the
issuer participates in the current TLS/exporter binding and the deployment
explicitly defines that online issuance model.

## 9. Identity Grant

An Identity Grant authorizes the intended upper-layer subject. The initial wire
profile uses JWT/JWS and OAuth/OIDC-style claim names where they fit. Other
encodings, including CWT/COSE or a signed manifest, are acceptable only if they
preserve the same authority, freshness, canonicalization, and session-binding
rules.

An Identity Grant contains the deployment-specific equivalent of:

- profile token type, for example `profile_type=sbaip.identity-grant`;
- profile version, for example `profile_version=1`;
- issuer, `iss`;
- subject, `sub`;
- audience, `aud`;
- unique grant ID, `jti` for JWT/JWS or `cti` for CWT/COSE;
- issued-at time, `iat`;
- expiration time, `exp`;
- Agent confirmation key, `cnf.kid` in the initial JWT/JWS profile;
- optional explicitly authorized endpoint keys;
- service, tenant, deployment, or environment values when D3 is required;
- workload, process, or Agent identity when D4 is required;
- computation, task, thread, or delegation IDs when D5 is required;
- canonical intent, capability, or ontology references when those values are
  decision-sensitive;
- scopes, resources, or authorization details when D6 is required;
- issuer key ID or key version when needed for key rotation.

Repository AGTP JWT/JWS adapters may map `profile_type` and `profile_version`
to legacy claim names `agtp_type` and `agtp_version` for compatibility. Those
names are adapter-level aliases, not normative requirements for non-AGTP
profiles.

The Agent is not the authority for service, tenant, deployment, task, scope,
resource, or capability values. Those values are accepted only when they appear
in a grant verified under a locally trusted Manager or policy-authority key and
then pass local policy comparison.

## 10. Session Binding Statement

A Session Binding Statement proves that the holder of the confirmation key named
in the verified grant bound that exact grant to the accepted TLS or
exported-authenticator session. It does not authorize identity or capability
values.

A generic accepted endpoint key is not sufficient unless the verified grant or
local attestation policy explicitly binds that key to the same Agent identity.

A Session Binding Statement contains the deployment-specific equivalent of:

- profile token type, for example `profile_type=sbaip.session-binding`;
- profile version, for example `profile_version=1`;
- unique binding statement ID, `jti`;
- audience or relying-service ID, `aud`;
- issued-at time, `iat`;
- expiration time, `exp`;
- `grant_hash`;
- `leaf_public_key_sha256`;
- `tls_exporter_sha256`;
- `request_context_sha256`;
- `attestation_binder_sha256` when accepted attestation-to-channel evidence is
  present;
- one-shot nonce or unique binding value.

Repository AGTP JWT/JWS adapters may map these profile fields to legacy claim
names `agtp_type` and `agtp_version` for compatibility. Verifiers MUST NOT use
an AGTP token name as evidence that AGTP supplied the trust model; the trust
model is the profile checks in this document.

Binding means receiver-verifiable linkage to the accepted session and accepted
evidence. The statement does not need to embed a TLS session identifier when the
verifier can deterministically compare endpoint-key, exporter or request
context, attestation-binder, nonce, and replay fields.

The grant hash is computed over an unambiguous byte string. For the initial
encodings:

```text
SHA-256("sbaip.identity-grant.jwt.v1" || NUL || exact-signed-grant-bytes)
SHA-256("sbaip.identity-grant.cwt.v1" || NUL || exact-signed-grant-bytes)
```

For JSON-based formats, the verifier SHOULD hash the exact signed bytes. It
MUST NOT compute `grant_hash` by re-serializing JSON in the acceptance path.
Canonical CBOR/COSE is acceptable when the encoding profile defines the
canonical form.

Legacy AGTP adapters or existing test vectors that already used an
`agtp.identity-grant.*` domain separator MAY keep that separator inside the AGTP
adapter namespace. Verifiers MUST NOT accept `agtp.*` and `sbaip.*` grant-hash
namespaces interchangeably.

When accepted attestation evidence includes an attestation-to-channel binder,
`attestation_binder_sha256` is REQUIRED in the Session Binding Statement and
must match the accepted binder. This core profile does not standardize one
attestation-to-channel binder format. A concrete binding profile or deployment
appraisal profile must define the evidence format, challenge or nonce semantics,
TLS exporter or exported-authenticator inputs, canonical bytes, and freshness
rules used to derive the accepted binder. When no such binder exists in the
accepted session, the field is absent unless deployment policy requires it.

## 11. D2 Binding Construction

This section fixes the reference D2 binding construction for Direct-Agent v1.
For the supported production construction see Section 11.2.
A verifier MUST NOT replace these inputs with peer-selected labels,
inferred context, display names, or reserialized semantic metadata.

> Related references: RFC 8446 for TLS 1.3 exporter behavior, RFC 9261 for
> exported authenticators, RFC 9266 for `tls-exporter` channel binding, RFC
> 9334 for RATS roles, and RFC 8725 for JWT BCP.

Inputs:

- `tls_connection`: the accepted TLS 1.3 connection after the handshake has
  completed;
- `exporter_label`: the ASCII string `Attestation` for this legacy direct-Agent
  v1 construction;
- `context`: the exact Exported Authenticator `certificate_request_context`
  bytes chosen by the verifier or by local application state;
- `leaf_spki`: the DER-encoded SubjectPublicKeyInfo of the accepted leaf
  certificate or exported-authenticator certificate;
- `H`: the TLS 1.3 authenticator hash associated with the negotiated cipher
  suite;
- `role`: the verifier-local role or direction for this authentication
  instance, for example `client-to-agent`;
- `protocol_id`: the upper protocol profile, for example `sbaip-jwt-jws-v1`;
- `aud`: the relying-party audience;
- `grant_hash`: the domain-separated hash of the exact verified Identity Grant;
- `task_context`: verifier-local task, thread, delegation, route, capability,
  method, path, tenant, or resource values that affect local policy.

The accepted `context` bytes are canonical application context bytes. For the
reference JWT/JWS and CWT/COSE construction they are constructed by the
verifier, or by verifier-trusted local application state, before acceptance:

```text
context = sbaip_context_v1(
  role,
  protocol_id,
  aud,
  grant_hash,
  canonical_task_context,
  verifier_nonce_or_attempt_id
)
```

`canonical_task_context` is an ordered, length-delimited list of verifier-local
name/value pairs that affect local policy. Common names include `method`,
`path`, `tenant`, `resource`, `task_id`, `delegation_id`, `capability_ref`, and
`route_id`. Names are ASCII profile identifiers. Values are already-canonical
UTF-8 strings or fixed binary values. Optional absent fields are omitted;
required empty fields fail closed. Peer-provided aliases, display names, natural
language, or receiver-repaired values MUST NOT be used to build this context.

The `sbaip_context_v1` encoding is:

```text
context = "sbaip-l2-context-v1" || NUL ||
          field("role", role) ||
          field("protocol_id", protocol_id) ||
          field("aud", aud) ||
          field("grant_hash", grant_hash) ||
          field("task_context", canonical_task_context) ||
          field("verifier_nonce_or_attempt_id", verifier_nonce_or_attempt_id)

field(name, value) = uint16_be(len(name)) || name ||
                     uint32_be(len(value)) || value
```

The literal `sbaip-l2-context-v1` is retained as a compatibility domain
separator for the D2 context encoding. Changing it would change the bound bytes.

`grant_hash` is the raw hash bytes, not its hexadecimal display form, inside the
context encoding. `canonical_task_context` uses the same `field(name, value)`
encoding for each task-context pair, sorted by bytewise name order unless local
policy fixes another deterministic order before deployment. A profile that uses
a different context encoding or exporter label MUST use a different
`protocol_id`, token type, or profile version.

Construction:

```text
EKM = TLS-Exporter(tls_connection,
                   label = "Attestation",
                   context = context,
                   length = 32)

leaf_public_key_sha256     = SHA-256(leaf_spki)
tls_exporter_sha256        = SHA-256(EKM)
request_context_sha256    = SHA-256(context)

attestation_binding        = H(leaf_spki || EKM)
attestation_binder_sha256 = SHA-256(attestation_binding)
```

`tls_exporter_sha256` is a mandatory Session Binding Statement field in the
direct-Agent profile. It binds the statement to the current TLS exporter secret
without exposing the exporter value itself. `request_context_sha256` is also
mandatory and binds the statement to role, protocol, audience, grant, task,
delegation, capability, tenant, and freshness context.

`attestation_binder_sha256` is the Session Binding Statement's compact
reference to the accepted attestation-channel binding. It ties together four
facts that the verifier has already accepted or will check before acceptance:

- the accepted endpoint key, through `leaf_spki`;
- the current TLS exporter value, through `EKM`;
- the verifier-accepted request context, through the exporter `context` and the
  separately compared `request_context_sha256`;
- fresh attestation evidence or fresh verifier results, only when those
  evidence/results carry or verifiably reference the same `attestation_binding`,
  `report_data`, `nonce`, or challenge identifier.

The field is not a standalone freshness proof. A verifier MUST reject it if the
corresponding evidence or attestation results are stale, missing, untrusted, or
not bound to the same exporter value and request context.

`leaf_public_key_sha256` is endpoint-key confirmation. It is useful for
checking which TLS or exported-authenticator key was accepted, but it is not a
session-unique value and MUST NOT be used by itself as replay protection or as
proof that a Session Binding Statement belongs to this authentication instance.
The primary session binding is the TLS exporter output under the verifier's
accepted `context`, plus the grant hash, audience, one-shot nonce, and replay
state.

The current Go implementation serializes `leaf_public_key_sha256`,
`tls_exporter_sha256`, `request_context_sha256`, and
`attestation_binder_sha256` as lowercase hexadecimal SHA-256 values without a
`sha256:` prefix.

The attestation evidence or attestation results MUST be appraised against the
same `attestation_binding`. For evidence formats that expose a report-data or
nonce field, this repository's lower layer derives:

```text
report_data = SHA-512(attestation_binding)
nonce       = SHA-256(EKM)
```

The exporter label is verifier policy. A verifier MUST NOT accept a
peer-selected exporter label. Unsupported labels fail closed. The exact label
`Attestation` is retained for compatibility with this repository's existing D2
construction; new incompatible profiles SHOULD use a profile-namespaced exporter
label and a new profile version rather than silently changing this one.

The verifier MUST compare `tls_exporter_sha256` and `request_context_sha256`
to locally computed hashes of the EKM and the selected request bytes,
respectively. The reference construction hashes the full context. Section
11.2 hashes the canonical action. The verifier MUST NOT infer either value
from peer-provided metadata.

RFC 9266 `tls-exporter` channel binding identifies the TLS connection. That is
not enough when multiple authentication instances, tasks, Agents, capabilities,
HTTP/2 streams, or pooled requests share one TLS connection. This profile
therefore requires application-specific context binding in addition to the TLS
connection binding.

Reuse rules:

- a Session Binding Statement MUST NOT be replayed across different
  `context` values, tasks, delegations, capabilities, or relying-service
  audiences;
- the replay reservation MUST use the selected key in Section 16;
- HTTP/2 multiplexing and connection pooling MUST use distinct accepted
  `context` values and one-shot nonces for distinct authentication instances;
- TLS resumption creates a new accepted TLS connection and MUST NOT reuse a
  prior Session Binding Statement or attestation binder as acceptance evidence;
- 0-RTT data MUST NOT be accepted as profile-authenticated identity before the
  post-handshake binder and Session Binding Statement are verified;
- QUIC/TLS 1.3 is not automatically equivalent to this direct TLS profile; a
  QUIC profile MUST define its exporter API, context bytes, endpoint-key
  binding, replay rules, and gateway behavior explicitly;
- gateway-terminated deployments bind the client-to-gateway TLS endpoint with
  this construction, but that does not prove the final Agent process. A
  gateway-routed deployment needs the separate Gateway Route Assertion profile.

Negative D2 cases:

| Case | Required result |
| --- | --- |
| Same grant, different TLS exporter | Reject: `tls_exporter_sha256` mismatch. |
| Same TLS connection, different task context | Reject: `request_context_sha256` mismatch. |
| Same endpoint key, different TLS session | Reject unless the exporter hash, context hash, nonce, replay state, and attestation binder all match the accepted instance. |
| Peer-selected exporter label | Reject: exporter label is verifier policy. |
| Missing `tls_exporter_sha256` | Reject in direct-Agent JWT/CWT acceptance. |
| Missing `request_context_sha256` | Reject. |
| Missing `attestation_binder_sha256` when accepted attestation binding exists | Reject. |
| Reused nonce with same grant, audience, exporter hash, and context hash | Reject by replay state. |
| TLS resumption or 0-RTT using an old statement | Reject before profile-authenticated identity is accepted. |

Test vectors for this profile MUST include at least one positive vector and the
negative cases above. A positive vector records the exact signed grant bytes,
`grant_hash`, accepted `context` bytes, `tls_exporter_sha256`,
`request_context_sha256`, `leaf_public_key_sha256`, nonce, and, when attestation
is present, `attestation_binder_sha256`.

### 11.1 Attestation freshness minimum

This section applies when attestation is required or used for acceptance.
The explicitly configured software-only composition in Section 11.2 makes
no attestation claim.

This profile uses the RATS roles as follows: the Attester is the platform or
Agent endpoint that produces evidence; the Verifier appraises evidence or
attestation results against the accepted channel binding; the Relying Party
accepts identity only after verifier output and local policy both succeed.

Hardware evidence can describe a correct measurement and still be too old for
the current session. For that reason, freshness is not satisfied by measurement
matching alone.

Minimum requirements:

- the verifier or relying party MUST generate a fresh per-attempt challenge
  before accepting evidence or attestation results;
- the challenge MUST be bound to the accepted TLS exporter value and canonical
  application context from Section 11;
- the signed or measured attestation evidence MUST carry the derived
  `report_data` or `nonce` value from Section 11, or an equivalent
  verifier-defined value with the same channel and context binding;
- attestation results MUST be signed by a trusted verifier and MUST include or
  verifiably reference the same `attestation_binding`, `report_data`, `nonce`,
  or challenge identifier;
- evidence or results from an older handshake, task, context, challenge, or
  binding attempt MUST NOT be reused as acceptance evidence;
- evidence, attestation results, Session Binding Statement `iat`/`exp`, replay
  TTL, and maximum clock skew MUST be explicit verifier policy; a missing
  policy value fails closed;
- if an evidence format has no trusted timestamp, it is acceptable only for the
  current challenge and current authentication attempt;
- stale, unknown, or expired attestation collateral and TCB appraisal data fail
  closed.

Replay state SHOULD track the evidence nonce, attestation-result identifier,
or verifier challenge when the format exposes one. A renewed result MUST NOT
reopen the primary replay reservation in Section 16.

The implementation API passes the computed `EvidenceBinding` to both evidence
and attestation-result verifiers. A verifier that accepts results without
checking this binding is outside the production profile.

### 11.2 Supported Direct-Agent v1 production binding

The [production profile](production-deployment-profile.md) fixes the local
protocol identifier to `asb.direct-agent.production.v1`. It uses the existing
v1 grant and proof types. The verifier MUST select the exact canonical action
bytes and issue the nonce. The application defines the action serialization.
The two NULs below are single zero bytes, with no trailing delimiter.

```text
context = "asb.direct-agent.production.v1" || NUL || nonce || NUL ||
          canonical_action
EKM = TLS-Exporter(tls_connection, "Attestation", context, 32)
request_context_sha256 = SHA-256(canonical_action)
```

The endpoint-key hash, exporter hash and, when selected, attestation binder
use the formulas in Section 11 with this EKM. The signed proof binds the
grant hash, audience and nonce separately. The verifier MUST compare them to
its verified grant and local expectations. The attested composition requires
the binder. Software-only requires its absence in both expected and signed
values. A verifier MUST NOT try another construction after a mismatch.

The [v1 vectors](../interop/direct-v1/README.md) cover both encodings. The
historical `hwtls-l2-context-v1` fixture exercises legacy hash comparisons
only. It is not a reference encoding or a selectable fallback.

### 11.3 Optional Composite Attestation Profile

**CA-01. Selection.** A Direct-Agent deployment MAY require
`asb.composite-attestation.v1` by local policy before authentication. It
is off by default. It adds an inference gate to required-mode, attested
v1. Both v1 constructions, token and evidence formats, exporter inputs,
replay domains and retention remain unchanged. The peer MUST NOT select
or weaken this policy. If selected, missing support or an inconclusive
check MUST block protected use. The controller MUST NOT fall back to
software-only acceptance, CPU-only inference or another provider.

**CA-02. One authentication attempt.** The verifier MUST bind both
appraisals and the execution path to one immutable request record. It
MUST include the selected construction, live TLS endpoint and channel,
Section 11 binding and request digests, fresh verifier challenge, exact
grant digest, audience, Agent, tenant, task, authorized action and
effective policy revision. Use the accepted Section 11 or 11.2 inputs,
including the attestation binder. Construct the expected record locally.
Each attester MUST authenticate a fresh challenge that verifiably refers
to that record under Section 11.1. The verifier MUST distinguish the CPU
and GPU roles and use unambiguous, domain-separated references. The raw
exporter secret MUST NOT be forwarded. A restart, resumption, reconnect
or retry requires a new attempt.

**CA-03. Platform and path.** The verifier MUST independently validate
both evidence chains or their trusted signed appraisals, including origin,
freshness, endorsements, revocation, collateral, TCB and measurement
policy. It MUST establish all of the following.

- The approved CPU TEE protects the mTLS endpoint, private key operations
  and measured execution controller. The controller MUST derive the binding
  from its own live connection. Quoting caller-supplied bytes is insufficient.
  The trusted guest includes the OS, driver, scheduler, loader and inference
  runtime with access to the workload.
- Each participating NVIDIA GPU is in production confidential computing
  mode (CC-On) with debug and development modes excluded. The controller
  MUST authenticate the device on the active protected CPU-to-GPU channel
  and match that peer to the appraised device using authenticated key or
  device identity. It MUST provide authenticated evidence of this association
  to the verifier. Two valid reports containing the same nonce do not
  establish the association. For example, a trusted driver might bind
  the attested device key to the peer it authenticated using SPDM.
- The observed target MUST satisfy independent local policy. The controller
  MUST bind the exact devices, protected channels and their generations,
  serving backend, live execution contexts, runtime and effective model
  state (including adapters and configuration) to the request. The verifier
  MUST check every participating device and transfer path, including any
  inter-GPU fabric, for confidentiality, integrity and replay protection.
  A device ordinal, reported UUID, model filename or ready flag alone
  is insufficient.

**CA-04. Decision.** The verifier MUST authenticate the complete association
of request, CPU and GPU appraisals and observed target. A signed result MAY
refer to a unique immutable authenticated record, which the relying party
MUST resolve and check in full. A v1 binder, policy name or measurement
alone cannot convey the association. After Section 12 succeeds, including
confirmed replay reservation and applicable refresh, the controller MUST
recheck the live association and issue at most one local execution permit
for that attempt. A failure or cancellation MUST NOT release or shorten
the replay reservation.

**CA-05. Use.** Before releasing protected inference inputs or keys, at
actual submission and before releasing each output, the controller MUST
check the current request and independently observe the live path and
execution context. Each check and use MUST serialize with invalidation
and match the permitted target exactly. The controller MUST consume the
permit once, pin the target throughout the operation (including queued
and batched work) and return only authenticated output of that invocation
to its authorized requester on the original channel. A scheduler decision
alone is insufficient. When Section 18.1 is also selected, the controller
MUST bind cache use to this same target and enforce both gates.

**CA-06. Lifetime.** Use MUST stop at or before the earliest expiry of
the assertion, either appraisal, collateral, channel, target allocation
or local policy. Uncertain time, loss of path assurance, session end,
observed revocation, reset, reassignment, restart or change of any bound
state MUST fence affected work immediately. The controller MUST prevent
further transfers and late output, cancel or drain in-flight work and
retire affected permissions and key access before reuse. It MUST NOT
reopen a fenced generation, even if the same device and model return.
Recovery requires fresh validation and a new generation. Keep device
identifiers, evidence and channel bindings out of routine diagnostics
and routing hints (Sections 19 and 23).

This contract assumes honest measured guest enforcement, authentic device
and channel observations and an effective fence at each use. It makes no
claim of physical proximity, correct computation or protection from a
compromised controller. GPU attestation alone does not measure a model
or prove execution. The optional [single-GPU controller](composite-attestation.md)
checks signed appraisals. Deployments must supply the platform verifiers,
protected path monitoring and device fencing. Hardware qualification remains open.

#### 11.3.1 Single-request llama.cpp on NVIDIA

The following requirements apply when the deployment selects the
llama.cpp implementation of Section 11.3. They add a cleanup condition
to CA-05 even when cross-request caching is disabled.

**LC-01. Target.** Before accepting input for inference, the controller
MUST bind the backend and its launch policy, server executable digest,
GGUF manifest including any adapter, and device to the authorized
operation. It MUST check the private server process, CUDA context and
allocation generation against the live protected path under CA-03.
Only approved public weights and adapters MAY load before appraisal.
An ordinary server, missing integration or unverified device MUST stop
the request before the server receives the prompt.

**LC-02. Transfer and execution.** One attempt MUST own one private
server, one GPU and one slot. The measured runtime MUST check the
current device and context at tensor transfer and graph submission.
The controller MUST authorize these uses under the same live lease.
The platform MUST protect the transfers and fence the device under
CA-06, including queued work. A launch flag or an HTTP response alone
cannot establish GPU use. CPU fallback and automatic redispatch are
forbidden.

**LC-03. Cleanup and release.** Before returning text on the original
channel, the controller MUST observe transfer and execution on that
target, confirm synchronized KV cleanup on the same context, verify
the erase receipt and zero readback in Section 25.1, and recheck
CA-05. On cancellation or failure it MUST suppress output and continue
cleanup. Unconfirmed cleanup MUST keep the allocation isolated.
The controller MUST retire the server after one attempt. This condition
does not establish destruction of all copies. A deployment selecting
Section 18.1 MUST independently satisfy KV-01 through KV-06.

## 12. Verification model

The verifier performs a single acceptance transaction. The final accepted
assertion is built only from verified material.

1. Verify the Identity Grant under a trusted Manager or policy-authority key.
2. Check grant issuer, audience, profile version, token type, algorithm, key
   status, expiration, issued-at time, grant ID, and required scope or resource
   fields. If optional `nbf` or equivalent not-before metadata is present, check
   it under the same clock-skew policy.
3. Verify the Session Binding Statement signature.
4. Check that the statement signer is the grant confirmation key or another
   endpoint key explicitly authorized by the verified grant or local policy.
5. Verify that `grant_hash` matches the exact verified Identity Grant bytes.
6. Verify that the statement audience matches the relying service or client.
7. Reject arbitrary accepted endpoint keys that are not explicitly bound to the
   same Agent identity by the verified grant or local attestation policy.
8. Derive the expected endpoint-key hash, TLS exporter hash, request-context
   hash, and attestation-binder hash from the accepted session and local context.
9. Compare the statement binding fields with those expected session-binding
   values. Missing required fields, hexadecimal decoding errors, or non-canonical
   encodings fail closed.
10. Construct the internal assertion only from the verified grant, the verified
    binding statement, accepted attestation results, and verifier-local state.
11. Set the assertion expiration to the earliest relevant expiry, including the
    Identity Grant, Session Binding Statement, accepted attestation result or
    collateral, and any local policy TTL.
12. Compare the assertion with local expected policy for every required dimension.
13. Atomically commit the replay key before returning a successful acceptance
    decision. If the replay insert fails because the key already exists, or if
    the replay store is unavailable in required mode, reject the attempt.
14. In the production composition, recheck the role-specific trust sources,
    applicable appraisal and freshness after confirmation. Return an identity
    only if those checks still succeed. Apply Section 17 on failure.

`identitypolicy.ValidateAssertion` remains a comparator and binding freshness
checker. It does not parse wire tokens, verify signatures, select keys, rotate
keys, check revocation, or own replay storage. Those checks belong to the
component that authenticates external identity material before it returns an
observed assertion.

## 13. Policy model

Expected values and observed values stay separate.

- Expected values come from local policy, operator configuration, a trusted
  registry, a Manager, computation state, or a policy engine.
- Observed values come from a session-bound assertion built from authenticated
  grants, Session Binding Statements, attestation evidence, CoRIM metadata, EAT
  claims, agent manifests, authenticated request metadata, or authorization
  tokens.
- Verification compares observed values against expected values.
- Required dimensions fail closed when an expected value is missing, ambiguous, or
  only peer supplied.

A minimal policy object can be shaped as follows:

```yaml
identity_policy:
  mode: "disabled"        # disabled | required
  set_mode: "exact"       # exact | contains_all

  require:
    l3: false
    l4: false
    l5: false
    l6: false

  expected:
    service: ""
    tenant: ""
    deployment: ""
    environment: ""
    workload: ""
    agent: ""
    agent_public_key: ""
    computation_id: ""
    task_id: ""
    thread_id: ""
    delegation_id: ""
    intent_ref: ""
    capability_ref: ""
    ontology_id: ""
    scopes: []
    resources: []
    authorization_details: []
```

The current Go API keeps the `l3` through `l6` configuration keys and exported
`LayerL3` through `LayerL6` constant names for compatibility. In profile text,
these correspond to D3 through D6 dimensions.

After external identity material has been authenticated, the verifier can build
an internal assertion:

```yaml
identity_assertion:
  issuer: "manager-or-policy-engine"

  values:
    service: "payment-agent"
    tenant: "tenant-a"
    deployment: "prod"
    environment: "asia-northeast1"
    workload: "settlement-worker"
    agent: "agent-a"
    agent_public_key: "sha256:..."
    computation_id: "cmp-..."
    task_id: "task-..."
    thread_id: "thread-..."
    delegation_id: "delegation-..."
    intent_ref: "intent:monthly-settlement"
    capability_ref: "capability:orders-read"
    ontology_id: "ontology:payments:v1"
    scopes:
      - "orders:read"
    resources:
      - "orders"
    authorization_details:
      - "purpose:monthly-settlement"

  binding:
    leaf_public_key_sha256: "..."
    tls_exporter_sha256: "..."
    request_context_sha256: "..."
    attestation_binder_sha256: "..."
    nonce: "..."
    issued_at: "..."
    expires_at: "..."
```

This assertion is not a wire format. It is a local representation used after
the caller has authenticated external identity material. `Assertion.Issuer` is
informational unless the observed-identity implementation has already verified
the corresponding issuer and trust anchor.

## 14. D3 through D6 policy fields

| Dimension | Required question | Common expected values |
| --- | --- | --- |
| D3 | Is this the intended service, tenant, deployment, or environment? | service, tenant, deployment, environment, region, CoRIM or EAT deployment claims |
| D4 | Is this the intended workload, process, or Agent? | workload ID, Agent ID, process or binary hash, config or policy hash, Agent public key, routing target |
| D5 | Is this the intended task, thread, context, or delegation? | computation ID, task ID, thread ID, request context, delegation ID, callback binding, one-shot task state |
| D6 | Is the action authorized for this peer and context? | scope, resource, authorization details, capability token, policy decision, user consent, tool policy |

OIDC and OAuth-style names are useful analogies:

| Dimension | OAuth/OIDC-style analogue |
| --- | --- |
| D3 | issuer, audience, tenant, hosted domain, deployment claim, environment claim |
| D4 | subject, client ID, workload identity, actor claim, confirmation key |
| D5 | nonce, state, transaction ID, request object, delegation token |
| D6 | scope, resource indicator, authorization details, policy decision, consent |

These analogies are not normative requirements. A deployment can source the
same expected values from configuration, a registry, CoRIM metadata, an EAT
claim, an agent manifest, or an application policy engine.

## 15. Canonical semantic references

Some D5 and D6 inputs are semantic references rather than raw labels:

- `ontologyId`: stable identifier for the vocabulary or policy namespace;
- `intentRef`: stable identifier for the intended task, intent, or action
  family;
- `capabilityRef`: stable identifier for an authorization capability or
  resource-action class.

These values are profile reference identifiers. They are not natural-language
prompts, display names, or peer-selected aliases.

Decision-sensitive semantic values MUST be canonical before they appear in an
Identity Grant, Session Binding Statement, local expected policy, or
authorization decision. The relying client, Manager, or local policy authority
resolves aliases before issuance or local policy comparison.

Receivers MUST validate canonical identifiers deterministically against
receiver-side policy, task state, trusted registry data, signed profile data, or
the underlying interaction/security protocol.

Profiles that use `ontologyId`, `intentRef`, `capabilityRef`, or equivalent
semantic references MUST define the registry namespace and registry version that
give those identifiers their meaning. The registry version may be carried
directly in the identifier, in `ontologyId`, in the Identity Grant, or in
verifier-local policy. It MUST be unambiguous before the final acceptance
comparison.

An identifier from one registry or registry version MUST NOT be treated as
equivalent to the same string from another registry or version unless a trusted
registry migration rule explicitly defines that equivalence. Registry lookup,
version pinning, migration rules, and deprecation status are verifier policy and
MUST fail closed when unavailable or unsupported.

Receivers MUST NOT normalize peer-provided decision-sensitive values during the
final acceptance path. They MUST NOT turn a peer-provided alias, display label,
natural-language phrase, case variant, URI variant, or model interpretation into
an accepted canonical identifier.

Alias handling is part of local policy:

- an alias resolves to exactly one normalized reference at the relevant registry
  or policy version;
- a missing alias, unsupported registry version, or ambiguous alias fails
  closed;
- case folding, Unicode normalization, URI normalization, or prefix expansion is
  allowed only when the referenced identifier scheme defines it;
- otherwise, normalized references are compared as exact strings;
- set-like fields, such as scopes, resources, and authorization details, use the
  configured set mode after normalization.

Free-form natural-language intent, context, or capability text MAY be carried
as descriptive metadata. It MUST NOT be decision-authoritative profile data.

## 16. Production profile

The transport supports disabled and required identity policy modes.
Both supported `pkg/production` verifiers require enabled identity policy.

In disabled mode, the transport does not enforce D3 through D6 identity policy.
D0 through D2 lower-layer checks still apply according to the configured TLS and
attestation profile.

In required mode, the client fails closed when any required policy input is
missing, untrusted, expired, replayed, non-canonical, unsupported, revoked, or
inconsistent with the accepted TLS session. Peer-provided metadata is never
used as expected policy.

| Area | Required-mode behavior |
| --- | --- |
| Manager trust | Manager or policy-authority verification keys are configured locally by issuer, audience, `kid`, algorithm, key type, key use, key status, and public-key thumbprint, or loaded through an equivalent fail-closed key source. |
| Algorithm safety | The token `alg` must match local key policy. `none` is forbidden. Algorithm confusion is a hard failure. |
| JWT/JWS parsing safety | JWT/JWS verifiers reject duplicate decision-sensitive claim names, malformed base64url, unsupported `crit` headers, unprotected verification-affecting headers, unexpected token nesting, and token-type confusion. |
| Audience handling | A token audience must match verifier-local expected audience exactly. Multi-audience grants are accepted only when local policy explicitly allows them for the same authority boundary. |
| Key separation | Manager signing keys and Agent confirmation keys are separate trust domains and MUST NOT be accepted interchangeably. |
| Grant lifetime | Identity Grants are short-lived and carry `iat`, `exp`, and a unique `jti` or `cti`. |
| Grant revocation | Deployments that require early invalidation reject revoked grant IDs and disabled Manager-key IDs before expiration. |
| Unknown keys | Unknown, disabled, retired, stale, wrong-use, or mismatched key IDs fail closed. |
| Session-binding signer | Session Binding Statements are signed by the confirmation key named in the verified grant, or by another key explicitly authorized by that grant or local policy. |
| Session-binding fields | Session Binding Statements carry accepted endpoint-key hash, TLS exporter hash, request-context hash, one-shot nonce, and attestation-binder hash when attestation binding is present. |
| Replay | JWT/CWT identity acceptance requires replay protection for binding nonces or one-shot IDs. A missing replay cache is a hard failure for one-shot acceptance APIs. Multi-instance production deployments use shared atomic insert-with-expiry semantics, such as `SET NX EX`, and the successful insert happens before acceptance is returned. |
| Local policy | Required D3 through D6 values are compared against local expected policy. Missing expected values fail closed. D6 set-valued authorization fields default to exact set matching. |
| Error handling | Failure to check keys, revocation, session binding, replay, canonicalization, or local identity policy is an authentication failure, not a warning. |

The initial mandatory JWT/JWS claim set is:

| Token | Mandatory claims |
| --- | --- |
| Identity Grant | `profile_type`, `profile_version`, `iss`, `aud`, `sub`, `jti`, `iat`, `exp`, `cnf.kid` |
| Session Binding Statement | `profile_type`, `profile_version`, `aud`, `jti`, `iat`, `exp`, `grant_hash`, `leaf_public_key_sha256`, `tls_exporter_sha256`, `request_context_sha256`, `nonce`; also `attestation_binder_sha256` when attestation binding is present |

Legacy AGTP JWT/JWS adapters may expose `profile_type` and `profile_version` as
`agtp_type` and `agtp_version`. That compatibility mapping does not make AGTP a
profile dependency.

When identity is accepted from JWT/JWS material, the Session Binding Statement
JWT is REQUIRED. The Identity Grant JWT authenticates authority and semantics;
it does not prove that the authorized Agent key is present on the current TLS or
exported-authenticator session. The verifier accepts identity only after the
Session Binding Statement JWT is verified, linked to the exact signed Identity
Grant JWT, compared with the accepted session binding, checked for freshness and
replay, and compared with local expected policy. The accepted assertion expiry is
not allowed to outlive the earliest applicable expiry among the grant, binding
statement, attestation result, collateral appraisal, replay TTL, and local policy
TTL.

CWT/COSE is a compact binary encoding for the same model. The grant issuer must
be trusted locally, the confirmation key must be named by the verified grant,
the COSE `kid` used for key lookup must be protected, and the binding statement
must bind the exact grant to the accepted session.

Replay mode is explicit:

| Replay mode | Valid use |
| --- | --- |
| `disabled` | Only when this identity profile is disabled or when a low-level helper is composing validation without making an acceptance decision. It is not valid for required-mode identity acceptance. |
| `local` | Single-process or test deployments where one in-process replay cache covers all accepted bindings. |
| `distributed_required` | Multi-process or multi-node deployments use a shared atomic insert with expiry under the selected key below. Store unavailability fails closed. |

The verifier MUST use the replay domain for its selected entry point. The v1
keys below join the listed **text** values in order with a single NUL between
values. The grant digest here includes the `sha256:` prefix. These are logical
keys before any storage adapter hashing.

- Reference v1 (`MarkSessionBindingUsed`) uses `grant_hash`, `aud`,
  `tls_exporter_sha256`, `request_context_sha256` and `nonce`. It supplies the
  signed binding expiry to the cache.
- Production v1 uses domain, `grant_hash`, `aud`, `request_context_sha256`
  and `nonce`. The domain is `asb.production.v1` for attested verification
  or `asb.production.software-only.v1` for software-only. The exporter is
  still verified in the proof. The retention deadline is the earlier of
  grant expiry plus Manager skew and proof expiry plus Agent skew. Renewing
  an attestation cannot shorten this interval. The Redis adapter rounds a
  positive remaining TTL up to whole milliseconds.

These v1 keys enforce one use of the selected tuple. They do not promise
nonce-only uniqueness across distinct tuples. The experimental V2 profile
reserves an audience and verifier nonce in its own length-framed namespace.
Its prepared assertion retains that reservation through the later of proof
and challenge expiry. The assertion lifetime and the replay retention
deadline serve different purposes.

The low-level `identitypolicy.MarkSessionBindingUsed` helper accepts a nil
cache so callers can validate first and mark replay state only after local
policy succeeds. Public one-shot acceptance helpers, such as
`VerifySessionIdentityJWT`, `VerifySessionIdentityJWTEnvelope`, and
`VerifySessionIdentityCWT`, require a replay cache.

## 17. Freshness, replay, key rotation, and revocation

JWT/JWS and CWT/COSE adapters verify signatures against caller-provided key
lookup policy. They do not define how Manager keys are rotated, how old keys are
retired, how grants are revoked before expiration, or where replay state is
stored. Deployments own those decisions.

Deployments using this profile define:

- a trusted issuer namespace for Manager or policy-authority keys;
- key identifiers, key-use rules, key-version rules, and key namespace rules;
- overlap windows for key rotation;
- revocation sources for grants, Manager keys, or Agent binding keys when early
  invalidation is required;
- maximum grant and session-binding lifetimes;
- clock-skew tolerance;
- replay-cache key shape;
- replay-cache retention throughout the acceptance window of the selected
  tuple, including any applicable clock skew (Section 16).

Revocation has three separate targets:

- grant revocation rejects a specific Identity Grant by JWT `jti` or CWT `cti`;
- Manager-key revocation rejects grants signed by a disabled issuer key or
  `kid`;
- Agent binding-key revocation rejects Session Binding Statements signed by a
  compromised or retired confirmation key.

Unknown, revoked, stale, wrong-use, or ambiguous keys fail closed. A deployment
that relies on JWKS or another remote key set must define freshness, cache
lifetime, pinning or trust anchors, and failure behavior for that key source.

The JWT or COSE `kid` value is never a global key name. It is a protected-header
selection hint inside a verifier-controlled namespace. Key lookup and key-cache
entries MUST be scoped by the equivalent of:

```text
profile_version || token_type || issuer || audience ||
key_use || alg || kty || kid || key_status || public_key_thumbprint
```

`key_use` distinguishes at least Manager or policy-authority signing keys,
Agent confirmation keys, and explicitly authorized endpoint keys. Two issuers
that publish the same `kid` do not identify the same key. A Manager signing key
and an Agent confirmation key with the same `kid` do not identify the same key.
The Identity Grant `cnf.kid` is a grant-scoped reference to the Agent
confirmation namespace; it is not a Manager-key lookup and not an authority by
itself.

Implementations that use callback-style key lookup receive only the bare
protected-header `kid` from the token parser. Those callbacks MUST apply the
same namespace using the verifier's expected issuer, audience, token type, key
use, algorithm allow-list, key type, key status, and public-key thumbprint. JWKS
or registry caches MUST NOT be keyed only by `kid`.

Replay state is committed only after signature validation, session-binding
comparison, freshness checks, and local policy comparison succeed, but before a
successful acceptance decision is returned. The commit operation MUST be atomic
with respect to the replay key. For the one-shot acceptance paths:

| Observation | Identity | Replay state |
| --- | --- | --- |
| Validation fails before insertion | Withhold | No new mark. A separate rate limit can apply. |
| Store reports a duplicate | Withhold | Preserve the existing reservation. |
| Insertion or required replication is unconfirmed, including lost or short replies | Withhold | A mark may exist. Never assume rollback or remove it on error. |
| Insertion confirmed, then trust, appraisal or freshness fails | Withhold | Keep the mark through its retention deadline. |
| Insertion confirmed and all required checks pass | Return | Keep the mark through its retention deadline. |

After an uncertain commit, a fresh verifier challenge may be needed. The
application must reconcile unknown operation outcomes independently. A
successful authentication does not establish that an external effect occurred.
Confirmation depends on the selected storage topology. A replica acknowledgement
alone cannot guarantee retention under an arbitrary failover.

## 18. Core cache-safety rules

Response caching and security-state caching are different things.

Response caching stores endpoint results for reuse. Replay caches store one-shot
freshness state. Verified Identity Grants, Session Binding Statements,
attestation evidence, authorization decisions, and prior verification results
MUST NOT be cached as acceptance evidence for a later session or request.

The default for profile-sensitive endpoints is `no-store`. A shared response
cache MAY store a response only when the response is invariant across Agent ID,
principal, tenant, authority scope, policy grant, mTLS certificate identity,
attestation result, session binding, task state, and other verifier-local policy
inputs. A `Vary` header over ordinary request headers is not sufficient when the
response also depends on non-header security state, local policy, attestation
results, replay state, or token verification results.

Private or partitioned cache hits do not bypass current security checks. A
verifier still authenticates the current Identity Grant, verifies the current
Session Binding Statement, checks replay state, and compares local policy before
using a cached response. Cache hit is a performance result, not an authorization
result.

The broader RFC 9111 response-cache profile is non-normative for core identity
binding and is kept in `docs/http-cache-profile.md`.

### 18.1 Optional session-bound inference KV cache

This repository extension governs a model's attention keys and values
(KV) retained between generation requests. It covers implicit prefix caches,
replicas and offloaded copies. Conversation history, response caching and
one-shot replay reservations have separate lifetimes. The application
controls admission and the inference backend controls the tensor storage.

**KV-01. Selection and capability.** A Direct-Agent deployment MAY select
`asb.session-kv.v1` by trusted local policy before dispatch. It is off by
default. Selection adds no claims, headers, exporter inputs, replay keys
or changes to v1 acceptance. A peer MUST NOT select or weaken the policy.
When selected, the application MUST establish that every participating
backend enforces the following controls before sending any input. Unknown
capability, an unsupported version or an uncontrolled cache MUST stop
dispatch. An opaque provider's routing key, retention option, reported hit
or HTTP `no-store` alone cannot establish these guarantees.

For each backend version and configuration, this check MUST establish
that the application can issue a targeted KV erase command or equivalent
operation and verify completion under KV-05. If either capability is
missing or unverified, the application MUST NOT send the input. See
Section 25.1 for the llama.cpp example.

**KV-02. Isolation.** The verifier MUST assign a fresh, non-transferable
local session identifier to each accepted live channel, including each
resumption or reconnect. It MUST derive the cache partition from that
identifier and all of the following trusted inputs.

- The verification profile, verifier, issuer, audience, exact grant digest,
  authenticated principal, Agent and confirmation key, tenant and service.
- The authorized task or thread, delegation, effective permissions,
  applicable attestation and local policy revision.
- The serving backend and approved runtime, effective model weights,
  adapter, tokenizer, template, inference configuration and approval
  generation. An old approval MUST NOT revive when a digest recurs.

Each entry MUST have a fresh generation and bind the exact reusable token
prefix, positions and other model inputs that affect that prefix, including
system, tool and multimodal context. Use unambiguous, domain-separated
representations and verify equality before use. Missing or ambiguous
bindings MUST fail closed. A different partition or prefix MUST NOT read,
extend or observe a hit on this entry. A separately authorized miss MAY
allocate a fresh generation. A connection alone, a caller's handle or a
per-request exporter digest cannot identify the partition. A deployment
that constrains model state MUST establish the approved state for this
invocation, including runtime updates. A file digest alone is insufficient.

**KV-03. Admission and reuse.** Each fill or reuse MUST follow a fresh
successful Section 12 decision for the exact current request, including
its own proof, policy checks and confirmed replay reservation. A retry
requires a new decision. Before writing any copy, the controller MUST
durably track its location and generation for recovery. The backend MUST
check the live partition, generation, prefix and deadlines at the point
of access and again before publishing a fill or releasing any derived
output. These operations MUST serialize with invalidation across workers.
Two different authorized requests may reuse the same prefix on one
session. Neither a cache handle nor a prior acceptance grants authority.
KV operations MUST NOT release or shorten a replay reservation.

**KV-04. Retention.** Before a fill, the controller MUST set a finite
absolute use deadline no later than the earliest of the creating
assertion's effective expiry, the session and policy deadlines and the
allocation time plus a finite local retention limit. Each access MUST
also respect the current assertion's expiry and any tighter limit.
At equality the corresponding permission expires. Hits, retries and
refreshes MUST NOT extend the entry deadline. Uncertain time or rollback
MUST prevent use.

**KV-05. Invalidation and destruction.** At the entry deadline, session
end, observed revocation, loss of trusted state, change of a bound
authority or model, restart, eviction or explicit purge, the controller
MUST immediately fence the affected generation. It MUST refuse further
reads, late writes and output release, cancel or drain outstanding work,
and initiate destruction of every copy. Recovery MUST start closed and
reconcile outstanding cleanup before reassigning storage. A fenced
generation MUST never reopen, even if trust returns.

The application MUST support an explicit purge by an authorized local
controller. It MUST resolve the target from trusted state and check the
caller's authority over that session before acting. A remote request,
if supported, MUST pass Section 12 for the exact purge request. A handle
alone conveys no authority. A session purge MUST close cache admission
for that session even when the inventory is unavailable. This cutoff MUST
serialize with admission and registration of new copies. The purge MUST
cover every generation with outstanding state, including fills in
progress and earlier cleanup still pending. An authorized retry MUST
preserve the original target and return pending until destruction of every
outstanding generation is confirmed. A purge MUST remain pending while
its inventory is unavailable, incomplete or unverified. Only a verified
complete inventory can establish that no generation requires confirmation.
Automatic cleanup MUST proceed even after the session ends.

For each outstanding copy, the controller MUST select the erase
operation and its target from trusted configuration and the recorded
location and generation. It MUST NOT forward a caller-supplied command
or slot number to the backend. A purge MUST NOT erase another session's
state, even if the backend offers only a global reset.

For example, if an erase command identifies only a reusable slot, the
controller must keep the slot exclusive while that command can still
take effect. Otherwise a late erase could clear the next owner's data.

The controller MUST keep a durable pending record until all workers have
quiesced and authenticated completion evidence matches the recorded
cleanup operation, identifies the backend, session, partition and
generation, and covers every copy of that generation.
The deployment MUST specify the destruction method and evidence required
for each storage tier. Releasing a handle or clearing a lookup table is
insufficient. Only after confirmation MAY the controller report
destruction and release the allocation. On failure, timeout or lost
acknowledgement it MUST keep the allocation inaccessible, retry
idempotently and escalate at a finite local cleanup deadline. A stale
acknowledgement, request for deletion, or passage of time MUST NOT count
as completion. Logical denial is immediate at the local boundary.
Physical erasure depends on the backend and its evidence contract.

**KV-06. Disclosure.** Only authorized operators MAY receive diagnostic
cache outcomes. Operator diagnostics MUST limit these outcomes to coarse
states such as denied, cleanup pending or destruction confirmed.
Diagnostics and provider routing hints MUST NOT carry prompts, tensors,
credentials, binding material, partition identifiers or stable prefix
digests. The application MUST NOT expose other partitions' cache status
to callers.

### 18.2 Optional KV handoff on reconnect

A long-running task may outlive its TLS channel. A deployment can avoid
recomputing an immutable prefix once after a transport interruption by
accepting a short period of inaccessible retention. The controller moves
exclusive use of the same allocation to a fresh generation on the same
backend. There is no transfer of the old proof or permission to export
tensors.

**KH-01. Selection.** Before the original fill, trusted local policy MAY
select `asb.session-kv-handoff.v1` for a particular logical application
session. It is off by default and mutually exclusive with
`asb.session-kv.v1` for that entry. Strict entries MUST NOT be upgraded.
KV-01 through KV-06 apply with exactly two exceptions for this profile.
KH-02 permits deferred destruction on the first eligible transport loss
only. KH-04 permits one atomic change of partition and generation while
the allocation is inaccessible. All channels still have distinct local
identifiers. No Direct-Agent wire, exporter, replay or Section 12 rule
changes. Every participant MUST support exclusive fencing, atomic
reassignment and durable cleanup tracking before dispatch. The
single-request llama.cpp profile in Section 11.3.1 MUST NOT select
handoff. LC-02 and LC-03 require one attempt and cleanup of its slot.

**KH-02. Interruption.** The verifier MUST establish a non-recycled
logical session identity, its expiry and a finite reconnect
interval before the fill. The controller MUST distinguish a lost channel from
logout, explicit close, revocation and loss of trusted state. If the
distinction is uncertain, it MUST fence and start destruction. On
observing transport loss it MUST immediately and permanently fence the
old generation, suppress late output and writes, and cancel or drain
workers. Only an already published immutable prefix with complete,
verified inventory and a still-live logical session MAY enter a hold.
No reads, extensions, hits or output are allowed in the hold. The
controller MUST keep all copies isolated and tracked. In-flight fills,
loss of a prepared or committed destination and any other KV-05
event require cleanup. Repeated notices of the same loss are idempotent.

**KH-03. Eligibility.** A trusted local controller MUST authorize one
specific successor. Its single-use permit MUST bind the logical session,
source channel, partition and generation, fresh destination channel and
generation, exact prefix and inputs, authorized scope, decision identifier and absolute
expiry. The destination MUST pass a fresh Section 12 decision on that
channel for this exact handoff, including confirmed replay protection.
The controller MUST independently compare every KV-02 input except
the replaced channel identifier and generation. This includes the exact
grant, Agent and key, tenant, task, delegation, policy and model approval
generation. When policy requires attestation, the verifier MUST validate
fresh evidence bound to the new channel and compare the approved
execution context established by each appraisal. When Section 11.3 applies, both gates
MUST cover the same approved target. The controller MUST retire old
execution permits and key access and require a new attempt under CA-01
through CA-06. The successor MUST NOT release output from the old
invocation. A handle, session label, TLS resumption or past acceptance
alone MUST NOT authorize the move.
Changing Agent, task, logical session or backend requires a separate
authorized fill. Remote bearer permits and copying between hosts are
outside this profile.

**KH-04. Commit.** Preparing a permit gives no access. After all source
workers have drained, the controller MUST recheck KH-03, live authority,
time, inventory and destination at the commit point. It MUST atomically
consume the permit, record the outcome and replace exclusive ownership
of all copies with a new generation. The old generation stays fenced.
The durable inventory MUST preserve the cleanup obligation and link
both channels to the same logical session and allocation. The operation
MUST serialize with competing claims, copy registration, use and
invalidation. At most one successor may commit per original allocation.
A duplicate or lost reply can only lead to an authorized status lookup
or a fresh attempt while still eligible. A retry MUST NOT repeat a
commit, retarget a permit or confer a read. Ambiguous ownership MUST
close access and trigger reconciliation and cleanup. Each subsequent
inference MUST pass a separate fresh KV-03 decision on the new channel.

**KH-05. Deadlines.** Let D be the original KV-04 absolute deadline,
further limited by logical session expiry. The controller MUST close
the claim window at the earlier of D and the first observed loss time
plus the configured interval. A prepared claim also expires at its
permit or destination decision expiry, whichever comes first. At any
such cutoff before commit, the controller MUST start destruction.
After commit the use deadline MUST be no later than the minimum of D,
permit expiry, destination decision expiry and all tighter applicable
limits. The reconnect interval bounds the wait for commit only.
Equality means expired. Retries, hits, reconnections and clock uncertainty
MUST NOT extend any deadline. KV-04 applies at access and output release.

**KH-06. Terminal events.** A purge MUST resolve through the logical
session or the source channel throughout the handoff, and additionally
through the destination once committed. Logical session end, an
authorized purge and other KV-05 terminal events MUST immediately fence
the entire affected lineage, cancel prepared permits, suppress late results and
initiate destruction across every storage tier. This applies before,
during and after commit, including recovery after restart. No transition
may reopen a fenced generation. If purge wins the race, commit MUST
fail. If commit wins, purge MUST cover the successor. KV-05 confirmation
requires evidence for the actual cleanup operation and current generation
of every outstanding copy. Old receipts, ownership changes, timeouts and
handle deletion MUST NOT count as destruction. Pending cleanup retains
the allocation and its aliases until confirmed. KV-06 limits disclosure.

## 19. Privacy and correlation controls

Identity-binding data can become a correlation surface. Tenant IDs, deployment
names, task IDs, capability references, key fingerprints, grant IDs, route IDs,
and attestation-related identifiers can link sessions even when the cryptography
is correct.

Deployments SHOULD minimize stable cross-context identifiers. In particular:

- partition audiences so a grant or binding issued for one relying service is
  not useful or linkable at another relying service;
- prefer pairwise or audience-scoped Agent, task, grant, and key identifiers
  when global identifiers are not required for safety;
- keep grants and Session Binding Statements short-lived, but do not rely on
  short lifetime alone as the privacy control;
- avoid logging full grants, binding statements, key fingerprints, attestation
  evidence, task IDs, tenant IDs, and capability references unless needed for
  security audit;
- redact, hash with an audit-only salt, or separately protect correlation
  fields in logs;
- disclose only the D3 through D6 fields needed by the receiver's local policy;
- use selective disclosure or reference tokens when a deployment needs to prove
  one attribute without revealing unrelated tenant, task, capability, or
  deployment values.

## 20. Deployment topologies

### 20.1 Direct-Agent mode

In direct-Agent mode, the Agent terminates the TLS session and performs the
profile binding checks. The Agent signs the Session Binding Statement with the
confirmation key named by the verified Identity Grant, or with an endpoint key
explicitly authorized by the grant or local policy.

### 20.2 Gateway-routed mode

Gateway-routed mode is a separate profile from direct-Agent mode. Gateway
session binding proves the gateway endpoint, not the final Agent process. The
relying party treats the final Agent as accepted only after a Gateway Route
Assertion is checked against verifier-local route policy, freshness, replay
state, and, when required, a final-Agent holder-of-key proof.

The Gateway Route Assertion binds at least the gateway identity, relying-party
audience, grant hash, gateway session-binding hash, route ID, tenant or
authority partition, policy ID, target Agent, request-context hash, nonce, and
expiry. When final-Agent process identity is required, the assertion also binds
an Agent holder-of-key proof hash or target Agent key thumbprint. Missing,
stale, replayed, wrong-route, wrong-tenant, wrong-policy, wrong-task, or
wrong-Agent assertions fail closed.

The claim map and failure semantics are kept in
`docs/gateway-routed-profile.md`. Local route-assertion validation lives in
`pkg/agtp/gatewayroute`; `pkg/agtp` also includes a local HTTP route-assertion
network harness for route diversion and replay. Runtime client/server gateway
wiring remains separate work.

## 21. Implementation hooks

The production client hook is:

- `atls.ClientConfig.IdentityPolicy` for local expected values;
- `atls.ClientConfig.ObservedIdentity` for a session-bound observed assertion
  extracted from a trusted source.

The hook runs after exported-authenticator and attestation validation, but
before the accepted TLS connection is returned to the caller.

The client computes expected session binding from the accepted exported
authenticator and attestation result: the leaf public key, TLS exporter digest,
certificate request context, and attestation binder when attestation is present.
The observed assertion must carry matching binding values and a non-expired
`expires_at` value before its identity fields are compared with local policy.

The profile gives the client two defenses:

- relay defense: the observed assertion is tied to this accepted TLS session at
  D2;
- diversion defense: the session-bound observed identity matches locally
  expected deployment, Agent, task, and authorization values at D3 through D6.

## 22. Validation algorithm

Validation is split into one authentication phase and one policy-comparison
phase.

Authentication phase:

1. Authenticate external identity material and construct one internal assertion.
2. Reject if the assertion is not bound to the accepted TLS session.
3. Reject if the assertion is expired, not yet valid, stale, or missing required
   freshness metadata.
4. Reject if replay protection cannot be enforced for a one-shot acceptance API.

Policy-comparison phase, for each dimension required by policy:

1. Load the local expected value.
2. Reject if the expected value is missing, ambiguous, non-canonical, or only
   peer supplied.
3. Extract the observed value for the required dimension from the authenticated
   internal assertion.
4. Reject if the observed value is missing or non-canonical.
5. Compare the observed value with the expected value.
6. Reject on mismatch.
7. Continue to the next required dimension.

The replay key is atomically committed after policy comparison succeeds and
before the verifier returns an accepted identity.

For set-like D6 values such as scopes, resources, or authorization details, the
observed set must satisfy local policy. The default `exact` mode rejects both
missing and extra observed values. `contains_all` is allowed only when local
policy or a policy engine explicitly permits surplus observed authorization
values for that endpoint, task, Agent, and resource. A peer-provided scope list
is not enough by itself.

Sender-constraining and replay checks prove possession and freshness. They do
not authorize surplus scopes, resources, capabilities, or authorization details.
D6 authorization semantics remain a separate local-policy decision.

## 23. Error handling and diagnostics

Validation failures preserve the dimension, field, and error class. The current
Go API names this diagnostic field `Layer` for compatibility. Callers can
distinguish local policy configuration errors from missing peer claims,
mismatched values, stale keys, replay, unsupported profile versions, and binding
mismatches.

Aggregated validation errors remain inspectable by dimension and field so callers
can fail closed while still reporting actionable diagnostics.

The validator rejects unsafe identity-policy values, including invalid UTF-8 and
ASCII control characters `U+0000` through `U+001F` and `U+007F`, including CRLF.
For repository policy values that are never intended to carry URI query text or
human display markup, the validator also rejects HTML delimiter characters
`<`, `>`, `&`, `"`, and `'`. It limits individual values to 1024 bytes and
set-like fields to 128 values. Validation errors report only dimension, field, and
error class; they do not echo raw peer values. These restrictions are input
validation and log-safety controls. HTTP or HTML presentation layers still need
normal output escaping and CSRF protections.

## 24. Minimal implementation path

A small implementation can be staged without changing the lower-layer TLS or
post-handshake attestation wire protocol:

1. Define a local policy input structure for D3 through D6 expected values.
2. Define extraction points for observed values.
3. Authenticate the observed identity material before constructing an internal
   assertion.
4. Add fail-closed validators for exact-match string fields.
5. Add set-containment or exact-set validation for scopes, resources, and
   authorization details.
6. Add replay-cache support for one-shot binding nonces or IDs.
7. Wire validation before treating an accepted peer as the intended deployment,
   Agent, task, or authorized actor.

The lower-layer verifier can remain focused on D0 through D2. D3 through D6
enforcement belongs at the component that has deployment policy, Agent metadata,
computation state, and authorization decisions.

## 25. Implementation status

Sections 18.1 and 18.2 are targets for application and backend implementations.
The [formal models](../formal/MODEL_MAP.md#session-bound-inference-kv-cache)
check selected properties. The Go verifier and model launchers do not
implement either extension or certify any provider's cache lifecycle.

The managed llama.cpp launcher supports the narrower slot cleanup
described in Section 25.1. It never reuses a KV prefix across requests.

The reusable validator lives in `pkg/atls/identitypolicy`. It implements the
expected-versus-observed comparison model and session-bound assertion validation
described in this profile. The client transport calls it when
`atls.ClientConfig.IdentityPolicy` is enabled.

The same package provides `identitypolicy.NewAssertionFromSessionBinding` for
the post-authentication step. It builds an internal `Assertion` from an already
authenticated Identity Grant and an already-verified Session Binding Statement.
It does not parse wire tokens or verify signatures. Before policy comparison,
the statement must be tied to the grant, audience, allowed confirmation key, and
minimum session-binding fields. `identitypolicy.SessionBindingOptions` can
attach a replay cache for one-shot binding nonces.

The client config supports two integration styles. Callers can provide a custom
`ObservedIdentity` callback, or they can pass a verified Identity Grant, a
verified Session Binding Statement, and an optional replay cache directly on
`atls.ClientConfig`. In both cases, the transport validates the resulting
assertion against the accepted TLS session before returning the connection. For
the direct grant/statement path, replay-cache marking happens only after
session-binding and local policy comparison succeed.

`pkg/agtp` is a historical package name for experimental repository reference
adapters. It is not the Direct-Agent runtime verifier dependency; the runtime
client path uses `pkg/clients` plus `pkg/atls/identitypolicy`. `pkg/agtp`
provides concrete JWT/JWS and CWT/COSE wire-token adapters for compatibility
and cross-checking. The JWT/JWS adapter verifies Identity Grants and Session
Binding Statements using
locally configured issuer, audience, signing methods, and key lookup policy. It
does not choose trusted Manager keys, rotate keys, perform revocation, define
deployment policy, or own distributed replay storage.

`pkg/agtp/gatewayroute` validates already-verified Gateway Route Assertions
against verifier-local route policy and optional final-Agent holder-of-key
proofs. It checks route, tenant, authority scope, policy, target Agent, request
context, task or context, audit hash, freshness, and replay state. `pkg/agtp`
adds JWT/JWS and CWT/COSE route-assertion adapters that verify protected `kid`,
issuer, audience, expiry, nonce, grant hash, gateway session-binding hash,
holder-of-key proof hash, replay state, and local route policy before
acceptance. These adapters are descriptive implementation references; they do not
make AGTP a normative dependency and they do not replace runtime client/server
wiring. The current HTTP route-assertion harness covers route-token policy
checks across a request boundary, not a full gateway runtime.

The initial JWT/JWS adapter treats grant `cnf.kid` as the authorized
session-binding signer key. The Session Binding Statement signer is taken from
the protected JWS `kid` header and later checked by `identitypolicy` against the
verified grant. Thumbprint-based confirmation, such as `cnf.jkt`, can be added
when a deployment defines how key thumbprints map to local verification keys.

For reference-adapter callers that want one fail-closed acceptance gate, the
legacy-named `pkg/agtp` adapter exposes `VerifySessionIdentityJWT`. That helper
verifies the Manager-signed Identity Grant, verifies the Session Binding
Statement, checks binding-signer authorization, compares the resulting assertion
with local expected `identitypolicy.Policy` values and the accepted TLS session
binding, and only then marks the binding nonce in the replay cache.

The Direct-Agent v1 verification path covers:

- trusted Manager or policy-authority key lookup for Identity Grants through
  `JWTVerifyOptions`;
- issuer, audience, signing-method, `kid`, expiration, issued-at, token type,
  profile version, and `jti` checks;
- confirmation-key binding through Identity Grant `cnf.kid`;
- Session Binding Statement signer authorization against the verified grant;
- comparison with the accepted TLS endpoint key, TLS exporter hash, request
  context, and optional attestation binder;
- local `identitypolicy.Policy` comparison for required D3 through D6 values;
- replay-cache enforcement before the observed identity is accepted.

Separate experimental adapters and evaluation harnesses cover:

- local Gateway Route Assertion validation for gateway-routed deployments,
  including policy-bound diversion and required final-Agent holder-of-key proof
  checks;
- local HTTP route-assertion harness coverage for route diversion and replay;
- local QUIC/TLS early-data authentication gating coverage for pre-binding
  rejection.

The [supported API](API_COMPATIBILITY.md) includes both `pkg/production`
compositions. Both check role-separated trust and revocation snapshots.
The attested composition also requires authenticated attestation results.
Software-only omits appraisal and forbids an attestation binder.

Each deployment supplies its own trusted keys, expected policy values,
revocation data and shared replay service. The repository provides a
TLS-protected Redis/Valkey adapter. Only attested deployments supply
attestation verifier output. All policy inputs must come from trusted
configuration or an equivalent fail-closed source. See the
[deployment profile](production-deployment-profile.md) for the consumer
boundary.

### 25.1 Managed llama.cpp slot erasure

The [managed GGUF launcher](llm-model-bundles.md#managed-llamacpp-slot-cleanup)
starts a private llama.cpp server with `--parallel 1`, `--slots` and a
private `--slot-save-path` to enable slot actions. It never requests
save or restore. It disables the secondary prompt cache and context
checkpoints with `--cache-ram 0` and `--ctx-checkpoints 0`.

At startup, before sending a prompt, the launcher runs these
[slot checks](../pkg/llmruntime/llama_slot.go) over a private Unix
socket. Cleanup after a completed generation uses the same sequence.

1. `GET /slots` must report exactly one idle slot with `id` zero.
   Read its `n_prompt_tokens` count.
2. Send `POST /slots/0?action=erase` with no body. Require HTTP 200
   and a JSON receipt with exactly two fields. Check that `id_slot`
   is zero and `n_erased` equals the previous count.
3. Repeat `GET /slots`. Require the same idle slot with
   `n_prompt_tokens` zero.

At startup or before the current session uses the slot, the launcher
treats the absence of both the count and `id_task` as zero. After use
or a positive pre-erase count, the readback must explicitly report zero.

`ManagedGGUF.Generate` withholds the result until cleanup succeeds.
For [explicit control](../pkg/llmruntime/kv_session.go), a trusted local
owner calls `BeginKVSession` after authorization. `KVSession.Generate`
permits one generation and returns a successful result before cleanup.
The owner calls `Purge` for manual erasure or `Close` to end the session.
Cancellation starts cleanup. Call `Close` to wait for confirmation.

An unconfirmed erase blocks reassignment. If only the readback failed,
the owner can retry `Purge` on the same session. Ambiguous delivery of
a generation or erase request requires retiring the server.

This check confirms logical removal from one slot. It establishes
neither physical memory erasure nor destruction of all copies under
KV-05. The launcher sends no slot commands to Transformers or external
endpoints. Direct-Agent v1 exposes no remote slot command.

### 25.2 Protected llama.cpp inference

Select `composite.BeginLlama` with an approved local GGUF bundle,
the [guarded build](../integrations/llama/README.md) and the
[platform integration](composite-attestation.md) for signed appraisals,
protected transfer and device isolation. Ordinary slot cleanup alone
cannot enable this mode.

The guarded server checks CUDA transfers and graph submission. During
`llama_memory_clear` with data clearing enabled, it requires a synchronized
zero-fill of a nonempty CUDA buffer. The controller withholds text until
native cleanup, the Section 25.1 slot checks and final path validation
succeed. These observations do not verify every byte of device memory.
Hardware qualification is still required. This path excludes streaming,
multiple GPUs, confidential weight preload and KV reuse.

## 26. Evaluation boundary

Negative test vectors, unit tests, and dependency-free live-style harnesses are
necessary, but they are not formal proof and are not sufficient evidence for a
broad deployment security claim. The profile's central implementation claim is
receiver-verifiable linkage: the verified grant, Session Binding Statement,
accepted session, attestation result, replay state, and local expected policy
all describe the same intended interaction.

An implementation that claims this profile should evaluate at least:

- relay attacks with real network endpoints and an active relay;
- borrowed hardware attestation across sessions;
- token substitution and cross-JWT or cross-envelope confusion;
- multiple tasks over one TLS connection;
- HTTP/2 or gRPC connection reuse;
- TLS resumption and 0-RTT behavior;
- distributed replay-cache races under multi-node storage;
- gateway route confusion when gateway-routed mode is enabled;
- fuzzing of JWT claims, Unicode values, duplicate JSON keys, malformed
  protected headers, malformed base64url, and malformed JWS structure;
- a small model or property test for the invariant that a grant is accepted
  only with the intended binding, session, and local expected policy.

`docs/live-red-team-report.md` records which of these are covered by the current
repository and which remain future evaluation work.

Current repository coverage includes local loopback relay checks, HTTP/2
connection-reuse checks, local gRPC reuse checks, malformed JWT/CWT corpus
checks, deterministic acceptance-invariant coverage for the JWT gate, local
gateway route-assertion red-team tests for policy-bound diversion and
holder-of-key proof requirements, a local HTTP route-assertion harness,
JWT/JWS plus CWT/COSE route-assertion adapters, local TLS-resumption coverage,
QUIC/TLS early-data authentication gating, and a 60-second JWT/JWS fuzz pass.
Remaining work includes end-to-end application 0-RTT payload behavior,
broader deployment gRPC connection pooling, runtime gateway wiring, longer
randomized property or fuzz campaigns, and hardware-backed confidential-VM
attestation replay.

## 27. Conformance checklist

A direct-Agent implementation conforms to this profile only when all of the
following are true for required-mode identity acceptance:

- the deployment names its D2 construction and replay domain, verifies only
  that construction and documents its retention and confirmation assumptions;
- the Manager or policy-authority signature on the Identity Grant is verified
  under a locally trusted key namespace;
- the Session Binding Statement signature is verified under the confirmation key
  authorized by the verified grant or by verifier-local policy;
- the Session Binding Statement names the exact Identity Grant through the
  domain-separated `grant_hash` over the exact signed grant bytes;
- endpoint-key hash, TLS exporter hash, request-context hash, and required
  attestation-binder hash match the accepted session and local context;
- assertion expiry is the earliest applicable expiry across grant, binding,
  attestation, collateral, replay TTL, and local policy;
- replay protection uses an atomic one-shot insert before acceptance is returned;
- all required D3 through D6 values are compared with verifier-local expected
  policy and not with peer-selected metadata;
- decision-sensitive semantic references are canonical under a known registry
  namespace and version;
- JWT/JWS or CWT/COSE parser behavior rejects token-type, key-use, algorithm,
  audience, and duplicate-claim confusion;
- gateway-routed deployments additionally validate a Gateway Route Assertion and
  do not treat gateway TLS binding as final-Agent proof.

A deployment claiming Section 18.1 MUST additionally demonstrate KV-01
through KV-06 for every selected backend, including concurrent invalidation,
recovery and evidence of destruction. Core v1 conformance alone makes no
claim about inference state.

A deployment claiming Section 18.2 MUST demonstrate KH-01 through KH-06
and the inherited KV requirements, including the two race orders,
single ownership, deadline enforcement and cleanup through prior identities.

A deployment claiming Section 11.3 MUST additionally demonstrate CA-01
through CA-06 with independent observations of the protected channel
peer, actual execution target and output destination, including changes
between appraisal and use. For llama.cpp, demonstrate LC-01 through
LC-03 as well. Core v1 conformance alone makes no GPU claim.

## Appendix A. Identity Grant JWT claim map

The initial JWT/JWS profile uses two signed JWTs for different authority
questions:

- Identity Grant JWT: a Manager or policy authority signs upper-layer identity,
  task, and authorization values that the peer is allowed to claim.
- Session Binding Statement JWT: the Agent confirmation key signs a
  holder-of-key statement binding the verified grant to the accepted TLS
  session.

The Session Binding Statement JWT does not authorize service, tenant, task,
scope, resource, or capability values. Those semantic values belong in the
Identity Grant JWT and are accepted only after local policy comparison.

This appendix uses generic profile claim names. The repository's legacy AGTP
adapters may expose the first two fields as `agtp_type` and `agtp_version`.

| Identity Grant JWT field | Source or form | Purpose | Dimension |
| --- | --- | --- | --- |
| JWS protected header `kid` | Manager or policy-authority signing key ID | Select the local verification key for the signed grant. The value is only a key-selection hint. | prerequisite |
| JWS protected header `alg` | locally allowed signing method | Prevent algorithm confusion. `none` is forbidden. | prerequisite |
| `profile_type` | `sbaip.identity-grant` | Distinguish the grant token from other repository profile tokens. | profile guard |
| `profile_version` | `1` | Reject unsupported wire-profile versions before interpreting claims. | profile guard |
| `iss` | trusted Manager or policy authority | Identify the authority that issued the grant. | prerequisite |
| `aud` | relying service or application profile audience | Ensure the grant was issued for this verifier or application profile. | prerequisite |
| `sub` | upper-layer subject, usually the Agent when `agent` is absent | Provide the subject authorized by the grant. | D4 |
| `jti` | unique grant ID | Support grant uniqueness, revocation, diagnostics, and replay-sensitive handling. | freshness |
| `iat` | issued-at time | Detect future-issued or malformed grants and support freshness decisions. | freshness |
| `exp` | expiration time | Bound the lifetime of the authority statement. | freshness |
| `cnf.kid` | Agent confirmation key ID | Name the key allowed to sign the Session Binding Statement for this grant. | D4 / D2 prerequisite |
| endpoint keys | optional endpoint key IDs | Claim: `authorized_endpoint_keys`. Allow explicitly named endpoint keys when the deployment uses that binding model. | D4 / D2 prerequisite |
| `service` | application service name or ID | Bind the grant to the intended service. | D3 |
| `tenant` | tenant or account ID | Bind the grant to the intended tenant. | D3 |
| `deployment` | deployment, region, cluster, or environment slice | Bind the grant to the intended deployment target. | D3 |
| `environment` | production, staging, development, or similar | Bind the grant to the intended environment class. | D3 |
| `workload` | workload, process, or component ID | Bind the grant to the intended workload. | D4 |
| `agent` | Agent identity | Bind the grant to the intended Agent rather than any peer on the same platform. | D4 |
| `agent_public_key` | stable Agent public-key reference or fingerprint | Bind the Agent identity to a specific key when required by policy. | D4 |
| `computation_id` | computation or job ID | Bind the grant to a computation instance. | D5 |
| `task_id` | task ID | Bind the grant to the intended task. | D5 |
| `thread_id` | thread, conversation, or workflow ID | Bind the grant to the intended thread or workflow context. | D5 |
| `delegation_id` | delegation token or delegation record ID | Bind the grant to a specific delegation chain or authorization handoff. | D5 |
| `intent_ref` | stable intent reference | Bind the grant to a canonical task or intent family. | D5 |
| `capability_ref` | stable capability reference | Bind the grant to a canonical capability or resource-action class. | D6 |
| `ontology_id` | stable policy vocabulary or namespace ID | Identify the vocabulary used to interpret semantic references. | D6 |
| `scope` / `scopes` | OAuth-style scope values | State coarse authorization strings for local policy comparison. | D6 |
| `resource` / `resources` | resource indicators or resource URIs | State the resources the grant may be used against. | D6 |
| `authorization_details` | profile-specific authorization detail strings | Carry fine-grained authorization constraints. | D6 |

## Appendix B. Session Binding Statement JWT claim map

The Session Binding Statement JWT carries session facts, not semantic authority.
A verifier that accepts JWT/JWS identity material MUST verify this JWT under the
Agent confirmation key authorized by the verified Identity Grant and MUST reject
missing, mismatched, expired, replayed, non-canonical, or unsupported binding
material.

This appendix uses generic profile claim names. The repository's legacy AGTP
adapters may expose the first two fields as `agtp_type` and `agtp_version`.

| Session Binding Statement JWT field | Source or form | Purpose | Dimension |
| --- | --- | --- | --- |
| JWS protected header `kid` | Agent confirmation or explicitly authorized endpoint key ID | Select the candidate binding-signature key. The key is accepted only if authorized by the verified grant or local policy. | D2/D4 prerequisite |
| JWS protected header `alg` | locally allowed signing method | Prevent algorithm confusion. `none` is forbidden. | prerequisite |
| `profile_type` | `sbaip.session-binding` | Distinguish the binding token from grants, envelopes, or unrelated JWTs. | profile guard |
| `profile_version` | `1` | Reject unsupported wire-profile versions before interpreting binding fields. | profile guard |
| `aud` | relying service or application profile audience | Ensure the statement was issued for this verifier or profile. | D2 prerequisite |
| `jti` | unique binding statement ID | Support diagnostics and one-shot replay handling. | freshness |
| `iat` | issued-at time | Detect future-issued or malformed binding statements. | freshness |
| `exp` | expiration time | Bound the lifetime of the session proof. It should not exceed the grant lifetime. | freshness |
| `grant_hash` | domain-separated hash of exact signed Identity Grant bytes | Bind the statement to the exact Manager-signed grant that was verified. | D2 |
| `leaf_public_key_sha256` | hash of accepted TLS or exported-authenticator endpoint public key | Confirm the accepted endpoint key. This is auxiliary and is not session-unique by itself. | D2 |
| `tls_exporter_sha256` | SHA-256 of the accepted TLS exporter output for label `Attestation` and the accepted context bytes | Bind the statement to the current TLS exporter value without exposing the exporter value. | D2 |
| `request_context_sha256` | SHA-256 of the exact canonical application context accepted for the Exported Authenticator `certificate_request_context` bytes | Bind the statement to the application-specific authentication instance. | D2 |
| `attestation_binder_sha256` | SHA-256 of `attestation_binding = H(leaf_spki || EKM)`, when present | Bind the statement to the accepted endpoint key, TLS exporter value, verifier request context, and fresh evidence or verifier results that reference the same binding. | D2 |
| `nonce` | one-shot nonce or unique binding value | Prevent replay of an otherwise valid binding statement. | freshness |

The receiver compares these fields as strict, already-canonical values. It does
not repair aliases, reserialize JSON to compute `grant_hash`, infer missing
binding fields from peer metadata, or treat a valid Identity Grant JWT as
session-bound without the Session Binding Statement JWT.

## Appendix C. Authority separation and envelope packaging

A deployment may package the Manager-signed Identity Grant inside, or alongside,
the Agent-signed Session Binding Statement so an implementation passes around
one envelope. Packaging does not merge authorities. The verifier still validates
the Manager or policy-authority signature on the grant, validates the Agent
confirmation-key signature on the session binding, checks that the binding names
the exact verified grant, and compares the resulting assertion with local
policy.

Moving semantic grant fields directly into an Agent-signed Session Binding
Statement would make the Agent the authority for service, tenant, task, scope,
resource, and capability claims. That changes the trust model and is unsafe for
profiles that need Manager- or policy-authority-issued authorization.

A single Manager-signed JWT that also includes session-binding values is
possible only when the Manager participates in, or is given trustworthy evidence
of, the per-connection TLS binding. That design adds an online authority
dependency and moves replay and freshness responsibilities to the Manager path.

The two-JWT design adds one additional JWS verification plus a domain-separated
hash over the exact compact Identity Grant JWT bytes. This is usually small
compared with TLS setup and attestation verification. Verifiers MUST NOT cache a
verified Identity Grant as acceptance evidence across sessions. Internal
optimization must still re-check signature, expiration, revocation state,
profile version, issuer, audience, grant hash, fresh Session Binding Statement,
replay state, and local policy for each accepted session.

The reusable legacy-named `pkg/agtp` JWT/JWS adapter also supports a single-envelope
verification path. In that profile, the outer envelope is signed by the Agent
binding key and carries the exact inner Manager-signed Identity Grant JWT plus
the session-binding fields. The verifier still authenticates the inner Manager
grant, authenticates the outer Agent binding statement, compares the outer
`grant_hash` with the exact inner grant bytes, enforces replay and freshness,
and compares the resulting assertion with local policy. Agent-signed semantic
claims in the outer envelope are not Manager authorization. The current runtime
client configuration remains wired to the two-token JWT/JWS profile unless a
caller explicitly uses the envelope verifier.

## Appendix D. Non-normative trust-flow example

```mermaid
sequenceDiagram
  participant M as Bob Manager
  participant B as Bob Agent
  participant A as Alice
  participant X as Malware Agent on Alice machine

  M->>B: Identity Grant signed by Manager key
  Note over M,B: Grant authorizes Bob Agent key

  A->>B: Start TLS session and profile binding
  B->>A: Identity Grant
  B->>A: Session Binding Statement signed by Bob Agent key

  X-->>A: Injects peer-provided identity metadata
  X-->>A: Replays another grant or binding statement

  A->>A: Verify grant with trusted Bob Manager public key
  A->>A: Verify session binding with Bob Agent key from grant
  A->>A: Check expected service, Agent, task, and capability
  A->>A: Reject metadata not signed or not bound to this session
```

Bob Manager issues an authorization grant for Bob Agent. Bob Agent communicates
with Alice and binds the Manager grant to the current accepted TLS session.
Malware on Alice's machine can try to inject peer-provided metadata or reuse an
old grant or binding statement, but it cannot create a valid Manager-signed
grant or Bob-Agent-key-signed session binding for the current accepted session.

Alice accepts only the Manager-signed grant and the Agent-signed session binding
after local expected service, Agent, task, and capability checks pass. This does
not protect a fully compromised Alice process or local policy store.
