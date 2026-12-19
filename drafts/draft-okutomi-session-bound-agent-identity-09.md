# A Verifier-Side Acceptance Profile for Channel-Bound Agent Identity, Authorization, and Human Coordination

Internet-Draft: draft-okutomi-session-bound-agent-identity-09

Intended status: Informational

Author: Akira Okutomi

Date: 8 December 2026

This review copy is generated from the RFCXML source. The TXT and HTML editions include the standard Internet-Draft boilerplate.

## Abstract

This profile defines how a receiver decides whether an Agent may perform an operation on the current connection. It binds the authority grant, authenticated Actor, task, target, and request to the same interaction and checks them against local policy. Optional profiles add independently verified minimum authority and Human participation in task protocols. On acceptance, the receiver returns an assertion scoped to the interaction. The profile also defines delegation, admission, and recovery rules.

<a id="introduction"></a>

## 1. Introduction

Agent operations cross several trust boundaries. A receiver needs to establish that the authenticated Actor, authority grant, task, target, and requested effect belong to the same interaction. Verifying each artifact separately does not establish that relationship.

This profile defines that receiving-side decision. The verifier binds the grant and request to the current secure channel, compares authenticated inputs with trusted local expectations, and returns a scoped accepted assertion. [Section 15](#verification-procedure) gives the verification procedure.

The optional profiles for verified minimum authority and Human coordination extend this decision to execution. The coordination rules integrate [AHI-01](#AHI-01), preserving responsibility, delegation, response history, and execution state across administrative domains. [Section 9.1](#aims-relationship) describes the relationship to AIMS.

<a id="terminology"></a>

## 2. Terminology

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 [RFC2119](#RFC2119) [RFC8174](#RFC8174) when, and only when, they appear in all capitals, as shown here.

**Core profile**

The rules in this document for accepting an interaction.

**Binding profile**

A specification of how a particular protocol carries the inputs and implements the checks defined here.

**Deployment profile**

The local policy for a deployment, including which issuers and binding profiles its verifiers accept.

**SBAIP**

The short identifier for this profile, used in domain-separation strings.

**Channel instance**

One accepted TLS connection or equivalent secure transport instance.

**Application session**

A logical agent-protocol session that can span multiple channel instances.

**Task binding**

Security state scoped to one task, invocation, or delegated operation.

**Peer endpoint**

The endpoint authenticated on the current channel instance.

**Actor**

The authenticated sender exercising authority in an operation. An Actor may act for a different Participant.

**Target**

The resource or operation on which the actor seeks to act.

**Agent**

An automated software component.

**Verifier**

The party that evaluates the evidence against local policy and returns the acceptance decision.

**Policy authority**

A locally trusted issuer of authority statements.

**Authority grant**

A statement of what an actor may do, signed by a policy authority or protected by a message authentication code (MAC) under its key.

**Session proof**

A proof of key possession that binds a particular grant to the current channel instance. [Section 15](#verification-procedure) specifies which signing keys the verifier accepts.

**Expected value**

A verifier-local policy input.

**Observed value**

A value obtained from authenticated material or derived from local request state for comparison with an expected value.

**Context diversion**

Acceptance of valid evidence from one interaction as authority for another.

**Intermediary**

A gateway, broker, proxy, or mediator between an actor and a target.

**ASB**

Agents Secure Binding, the implementation and profile family. SBAIP remains the identifier used in the existing cryptographic constructions.

**Human**

A natural person who can accept responsibility for a Task.

**Participant**

A responsibility role held by a Human or Agent in a Task.

**Assignment**

A record linking a Participant to a Task with a scope, state, conditions, and revision.

**Action**

An execution under an accepted Assignment.

**Interaction Event**

An immutable record of a question, response, correction, withdrawal, or another interaction defined by the binding.

**Operation**

A logical request with a stable identifier and canonical digest, distinct from each attempt to authenticate it.

**Mandate**

Prior authority for a specified Actor, task, and operation, with its validity and execution conditions.

<a id="scope-non-goals-and-document-structure"></a>

## 3. Scope and Deployment Assumptions

Use this profile where a verifier combines evidence from several mechanisms to make one acceptance decision. Acceptance covers one channel instance and the accepted task binding. [Section 16](#freshness-replay-rotation-and-revocation) specifies how to continue a task across transport changes.

The core applies to every accepted interaction. Human coordination and verified minimum authority apply when selected by the binding profile or deployment policy. Human participation covers responsibility and communication as well as approval; it does not make every Agent operation depend on a Human.

A binding profile that uses an application correlation value in task_context defines its authenticated source, scope, parent-child semantics, and comparison rules. Discovery can locate a candidate endpoint. To use discovery data as expected policy, the deployment fixes its trusted source, authentication, namespace, version, and canonical form.

<a id="internet-applicability-and-deployment-assumptions"></a>

### 3.1. Trust Boundaries

Each verifier needs a local trust path to every authority it relies on, including an issuer or an attestation-result signer. If that path is missing, verification fails.

Intermediaries are not trusted by default. A component that terminates transport security is a separate relying party and sees only the disclosed claims and payloads. A verifier MUST NOT treat an intermediary-authenticated endpoint as the final Agent unless a gateway-routed binding profile and local policy authorize that interpretation.

Each receiving verifier makes its own acceptance decision, including when an upstream verifier has already authenticated the parent task.

The runtime MUST enforce authorization outside model execution. It MUST protect trusted policy inputs and signing credentials from model-controlled writes or reads that would bypass that enforcement. Model output and peer discovery metadata MUST NOT create trust roots or replace verifier-local expectations.

<a id="core-invariant"></a>

## 4. Core Invariant

Before returning a profile-authenticated actor identity or authorization result, the verifier MUST establish that the grant and proof of possession apply to the intended interaction on the accepted channel. For that interaction, it MUST verify the grant and the proof, check freshness and replay state, validate any required attestation result, and match the evidence against local policy.

The verifier obtains expected values from trusted local policy or authenticated application state. It compares observations from the peer with those values.

Before admitting an effect, the receiver MUST also satisfy the selected operation, delegation, minimum-authority, and coordination requirements. Required Human decisions must be applicable to the operation under current policy. Admission commits the relevant use and operation state as specified in [Section 25.1](#operation-admission-and-recovery).

<a id="conformance"></a>

## 5. Conformance

This Informational profile specifies requirements for verifiers that use a binding and deployment profile, and for authors of binding profiles ([Section 10](#binding-profile-requirements)).

A conformance claim MUST identify the binding profile.

A verifier MUST fail closed and MUST NOT return profile-authenticated identity or authorization until every applicable check in [Section 15](#verification-procedure) succeeds.

For each optional feature, a binding profile MUST specify the checks that apply when the feature is absent and when it is required, along with the additional negative acceptance cases. Any stricter checks the profile adds MUST preserve the core requirements for failing closed.

A conformance claim MUST identify supported operations, optional profiles, topology, canonical encodings, evidence classes, and the consistency boundary. An unsupported required profile or operation MUST be rejected. [Appendix C](#implementation-status) records the reference implementation separately.

A binding profile's positive test vectors SHOULD specify the accepted assertion, where it may be used, and which claims remain unaccepted.

The acceptance cases in [Appendix B](#minimal-negative-acceptance-cases) cover the core and selected optional profiles. A binding supplies positive and negative vectors for its concrete encoding.

<a id="acceptance-model"></a>

## 6. Acceptance Model

The dimensions D0 through D7 identify the checks in an acceptance decision. D1 applies when attestation is selected. The binding profile and local policy determine the required D3 through D7 values.

| Dimension | Acceptance property |
| --- | --- |
| D0 | Accepted current channel and endpoint role |
| D1 | Accepted platform appraisal, when required |
| D2 | Proof bound to the current channel, exact grant, and context |
| D3 | Intended service, tenant, and deployment |
| D4 | Intended Actor mapped from authenticated key evidence |
| D5 | Intended task, session, invocation, and delegation |
| D6 | Intended target resource and operation |
| D7 | Effective authority under the grant, request, and local policy |

When attestation is not selected, the verifier omits D1 and the attestation part of D2. Grant verification, channel binding, freshness, replay, and local policy checks still apply. [Section 10](#binding-profile-requirements) specifies the comparison rules a binding profile must define.

When a context identifier separates users, tasks, or sessions, the verifier MUST compare an authenticated observed value with a nonempty expected value from trusted local policy or authenticated application state. Missing identifiers MUST fail the comparison. Empty values MUST NOT bypass it. The binding profile defines the identifier's scope and canonical comparison.

<a id="accepted-assertion-output"></a>

## 7. Accepted Assertion Output

After verification, the verifier gives the application one assertion containing the values it accepted for this interaction.

The binding profile MUST identify the sub-results required for each interaction type. The verifier MUST reject an interaction when a required sub-result is absent.

When the verifier consumes an external verification result, the binding profile MUST identify its producer, required prerequisites, and compatible evaluation context. Failed or unresolved required prerequisites, or incompatible policy, profile, interaction, or freshness values, MUST prevent acceptance of any sub-result that depends on it.

The assertion MUST contain scope, accepted_profile, accepted_channel, accepted_actor, accepted_authority, accepted_interaction, replay_commit, effective_authorization, and expiry. The scope field confines every sub-result to the accepted audience and binding context. accepted_channel includes the accepted endpoint role and endpoint public key identifier and the channel-instance binding. The assertion MUST contain accepted_delegation and accepted_target when those dimensions are required for the interaction. It contains attestation_result only when attestation was selected by the binding profile or local policy and accepted.

Each sub-result retains its canonical value. The assertion has one expiry, calculated as specified in [Section 16](#freshness-replay-rotation-and-revocation). The verifier can keep supporting evidence in a separate audit record. An application MUST NOT infer a missing claim from another sub-result, peer metadata, or a shared identifier.

The accepted assertion MAY be represented as an internal data structure, a local handle, or a binding-profile-defined token. Whatever the representation, applications MUST NOT recover profile-authenticated identity or authorization from raw peer-provided claims once the acceptance decision has been made.

When an optional profile is selected, the assertion MUST retain the accepted coordination state, applicable decision, or verified minimum-authority result required by that profile. The binding defines these sub-results and their references to the operation, model, material, and state revisions. They share the assertion's scope and expiry.

<a id="threat-model"></a>

## 8. Threat Model

The attacker can observe, replay, reorder, relay, or substitute messages, supply malicious metadata, and run another Agent on the same host. The attacker can combine individually valid inputs across context boundaries, including borrowed attestation and gateway route assertions. Peer metadata presented as expected policy and acceptance before replay commit are verifier failures within this model.

An intermediary can provision a downstream actor and keep access to its signing key. [Section 11](#grant-and-authority-material) specifies the evidence a verifier needs when policy requires the signing key to be inaccessible to the creator or intermediary.

The attacker may race requests and sibling delegations, replay stale Human decisions, or exploit a crash between admission and an external effect. The admission and recovery rules preserve authority and operation identity across these failures.

The verifier, its policy authorities, and the enforcement boundary are trusted. Cryptographic validation and evidence appraisal are assumed to work as specified. Compromise of those components, denial of service, and side channels outside the identity-binding path are outside this model.

<a id="relationship-to-wimse-oauth-rats-and-http-message-signatures"></a>

## 9. Relationship to Existing Mechanisms

A binding profile can use the following mechanisms as inputs to the decision in [Section 4](#core-invariant).

| Mechanism | Relationship to this profile |
| --- | --- |
| Authority introduction | [I-D.schrock-ep-authority-introduction](#I-D.schrock-ep-authority-introduction) describes how a relying party evaluates introduced authorities. Local policy determines which issuer keys the verifier trusts and for which uses. |
| Security principal binding | [I-D.bu-agentproto-security-principal-binding](#I-D.bu-agentproto-security-principal-binding) describes a claim registry and rules for combining verification results. |
| Agent protocol dimensions | [I-D.foroughi-agent-protocol-dimensions](#I-D.foroughi-agent-protocol-dimensions) uses D1 through D7 to describe properties of an exchange. Here the labels identify checks at the verifier. |
| WIMSE | Its architecture [I-D.ietf-wimse-arch](#I-D.ietf-wimse-arch), credentials [I-D.ietf-wimse-workload-creds](#I-D.ietf-wimse-workload-creds), mutual TLS [I-D.ietf-wimse-mutual-tls](#I-D.ietf-wimse-mutual-tls), proof tokens [I-D.ietf-wimse-wpt](#I-D.ietf-wimse-wpt), identifiers [I-D.ietf-wimse-identifier](#I-D.ietf-wimse-identifier), and HTTP signatures [I-D.ietf-wimse-http-signature](#I-D.ietf-wimse-http-signature) can supply workload identity and proof of possession. |
| ID-JAG and DPoP | A binding profile can use verified ID-JAG [I-D.ietf-oauth-identity-assertion-authz-grant](#I-D.ietf-oauth-identity-assertion-authz-grant) for delegated cross-domain authority. Its key binding and DPoP [RFC9449](#RFC9449) supply proof-of-possession inputs. The verifier also checks the session proof. For the required claim mappings, see [Section 10](#binding-profile-requirements). |
| HTTP Message Signatures | Signs selected HTTP components [RFC9421](#RFC9421). A binding profile specifies which signed request material participates in acceptance. |
| RATS and EAT | Supply evidence appraisal and attestation claims [RFC9334](#RFC9334) [RFC9711](#RFC9711). Accepted evidence or results must bind to the channel and task. |

<a id="aims-relationship"></a>

### 9.1. Relationship to AIMS

[AIMS-01](#AIMS-01) describes how workload identity, OAuth authorization, transaction tokens, policy evaluation, and operational controls can be combined for agents. ASB specifies the checks a receiver performs before accepting an operation. The two specifications can be used together.

ASB provides more precise, testable requirements in three areas:

- Context binding: the receiver checks the authenticated channel, holder, exact grant, task, target, and effective authority against locally established expectations. It accepts these results as one assertion with a common scope and lifetime.
- Verified minimum authority: the policy authority verifies that a proposed permission set has minimum total cost in a trusted finite model, including implied permissions. It binds the result to a prior mandate and the exact action. The executor checks current policy and enforces single-use admission.
- Human coordination: responsibility, authentication, and approval have distinct meanings. Assignments and interaction history let a receiver determine whether a Human response still applies to the operation being admitted.

AIMS already requires context preservation, constrained delegation, revocation handling, and verifiable authorization following Human confirmation. Its Section 10.8 identifies further work on confirmation during execution. The coordination profile supplies receiver requirements for that case, including corrections, withdrawals, and changes to the reviewed material.

<a id="binding-profile-requirements"></a>

## 10. Binding Profile Requirements

A binding profile fixes wire representation, canonicalization, and holder-side presentation. It MUST define the following values.

| Required item | Prevents |
| --- | --- |
| profile identifier and version | cross-profile confusion |
| protocol_id and application-protocol scope | cross-protocol replay or substitution |
| accepted endpoint_role, interaction_type, and proof-signer role | endpoint-role and interaction-type confusion |
| source of leaf_spki for each accepted endpoint role | wrong certificate or authenticator binding |
| TLS exporter label selection and context construction | peer-selected, request-selected, ad hoc, or colliding channel bindings |
| canonical aud form and audience-comparison rules | audience confusion |
| exact bytes used for grant_hash | parse-and-reserialize substitution |
| authority-grant token type, alg allow-list, and protected-header rules | algorithm, type, and key-use confusion |
| session-proof encoding and protected-header rules | algorithm, type, and key-use confusion |
| extension, unknown-field, and critical-field processing rules | unsupported extension acceptance |
| construction of the binding context, task_context and target_context, including which task inputs are hashed or disclosed, when a task binding may be reused, and how canonical target, resource and operation values are compared | wrong-task or wrong-target acceptance |
| operation identifier, canonical request digest, result-access policy, and distinction between operation retries and authentication attempts, when retry or result recovery is supported | duplicate execution or disclosure of a prior result to an unauthorized caller |
| verifier_nonce generation, entropy, lifetime, single-use rule, and peer-nonce handling | proof precomputation and replay |
| attempt_id generation, uniqueness, collision handling, local-state lookup, replay-key construction, and replay-cache consistency requirement | attempt confusion and cross-task reuse |
| TLS resumption and 0-RTT handling | stale proof reuse and early-data acceptance |
| attestation requirement, evidence mapping, appraisal source, freshness, audience, and channel-binding rule | borrowed or replayed evidence |
| confirmation-key-to-evidence binding and creator-isolation claim, when creator isolation is required | creator-accessible downstream key accepted as isolated |
| verifier-local sources and comparison rules for applicable D3 through D7 values. For D3, specify the canonical form of expected service and deployment context, including tenant and environment where used. For D4, specify the canonical actor identifier and how to distinguish it from other identities in the exchange. | peer-selected policy |
| D7 capability-set comparison, including how to handle requested capabilities, apply deny overrides, and ignore or reject surplus capabilities | granting a capability the request did not ask for |
| string encoding, normalization, and comparison rules for non-ASCII decision-sensitive values, when allowed | alias, display-name, and confusable-string confusion |
| delegated, exchanged, or derived authority-grant constraints, when used | authority expansion across delegation |
| Human-approval evidence, scope, freshness, and operation binding, when required | actor authentication mistaken for Human approval |
| intermediary and gateway-route assertion rules, when gateways are used | gateway identity accepted as final-Agent identity |
| diagnostic error classes and disclosure limits | leakage of attacker-controlled values |

A binding profile that uses ID-JAG as its authority-grant input MUST:

- require a cnf claim containing jkt and require the session-proof signer to prove possession of that same key;
- treat client_id as an observed OAuth client identifier and MUST NOT automatically map it to the D4 actor; the profile defines a separate authenticated D4 actor mapping, including processing rules for act when used;
- map resource to observed D6 target input and map scope and authorization_details to observed D7 authorization input, without treating any of those claims as verifier-local expected policy; and
- treat a validated DPoP proof as an inherited proof-of-possession input only and MUST NOT accept it in place of the session proof defined by this document.

A binding profile that requires Human approval MUST define evidence of approval separate from actor authentication and bind it to the operation. An accepted association, consent, or standing grant MUST NOT, by itself, be reported as approval of that operation. If approval is optional and absent, omit the approval claim.

A binding profile MUST define its extension-processing model. Unknown critical extensions, protected-header parameters, or binding-profile-required fields fail closed. Unknown non-critical fields are ignored or rejected according to the binding profile, but they MUST NOT change the meaning of accepted claims, the replay key, verifier-local expected values, or effective authorization. Ignored fields within a grant remain in its exact-byte hash input, so grant_hash and the binding context can change.

A change to a decision-sensitive input, canonicalization rule, exporter-label selection rule, replay-key construction, endpoint-role rule, interaction-type rule, or D3 through D7 comparison rule creates a new binding-profile version. The verifier accepts only versions selected by local policy.

An HTTP binding profile SHOULD reuse the HTTP Message Signatures component model in [RFC9421](#RFC9421) and Digest Fields in [RFC9530](#RFC9530) to select request components and content digests. Structured Field Values [RFC9651](#RFC9651) and Problem Details [RFC9457](#RFC9457) can be reused for field encoding and error representation. Tokenized attestation claims can use EAT [RFC9711](#RFC9711) within the RATS model [RFC9334](#RFC9334).

<a id="grant-and-authority-material"></a>

## 11. Grant and Authority Material

The grant identifies the Agent confirmation key using the method selected by the binding profile, such as the JWT method in [RFC7800](#RFC7800) or its CWT counterpart in [RFC8747](#RFC8747).

A grant carries the deployment-specific equivalents of profile type and version, issuer, subject, audience, grant identifier, issue and expiration times, and confirmation key. It also carries the D3 through D7 values required by policy for this interaction.

The verifier accepts a grant addressed to multiple audiences only if local policy explicitly permits that exact set of audiences and the resulting authority boundary.

When a binding profile supports delegated, exchanged, or derived grants, it MUST define how the verifier identifies and verifies the parent authority and uses it to constrain the derived grant. A derived grant MUST NOT expand the effective D3 through D7 authority beyond the parent grant and verifier-local policy. Deployment profiles that issue such grants SHOULD enforce the same limit at issuance.

A derived grant MUST retain inherited authority conditions, including after a task transfer or a change of session name. Replacing a condition requires separate authorization from an authority permitted to change it. The verifier checks that authorization under local policy.

When accepting a derived grant, the verifier MUST verify that it identifies the downstream confirmation key and constrains the audience and all D3 through D7 values required by local policy. Even when the parent task reference or application correlation value matches, the verified grant supplies the evidence of delegation. The verifier MUST NOT accept possession of an upstream actor's long-term private credential as evidence of downstream authority.

When local policy requires the downstream confirmation key to be unavailable to its creator or intermediary, the verifier MUST require accepted evidence or an attestation result binding that key-protection property to the downstream actor key and accepted channel. Without that evidence, the accepted assertion MUST NOT claim creator isolation.

A grant that authorizes endpoint-key signing MUST specify the endpoint role and permitted key use, or rely on verifier-local policy that specifies both.

<a id="authority-and-key-separation"></a>

### 11.1. Authority and Key Separation

The TLS endpoint key authenticates the endpoint. Its leaf_spki and the exporter contribute to D0 and D2. The policy authority signs or MACs the grant. The Agent binding key signs the session proof and identifies an actor for D4 only when the verified grant or local policy maps the key to that actor.

The verifier MUST NOT accept a policy-authority signing key as an Agent confirmation key or an Agent confirmation key as a policy-authority signing key.

Endpoint-key use requires explicit authorization by the verified grant or local policy and a valid endpoint credential or local key lifetime. The protected-header kid is only a key-selection hint. The binding profile defines token validation, key use, time validity, revocation, profile, and local-policy checks.

The endpoint and Agent binding keys can be equal only when the binding profile and local policy permit the role combination. Otherwise, a verifier MUST preserve the separate key-role checks even if the key material is equal.

<a id="session-proof-material"></a>

## 12. Session Proof Material

A session proof can bind the verified grant to an exported authenticator accepted for the current channel instance ([Section 13.3](#exported-authenticator-binding)).

The proof contains at least the abstract profile fields below. A binding profile fixes the exact JWT claim names, CWT claim labels, COSE/JWS protected-header requirements, canonical encoding rules, and collision-avoidance rules used on the wire.

- profile type and profile version;
- audience (aud), proof identifier (jti for JWT-based encodings or cti for CWT/COSE-based encodings), issued-at time (iat), and expiration time (exp);
- grant_hash over the exact verified grant bytes;
- accepted endpoint_role and interaction_type;
- accepted_endpoint_spki_sha256;
- tls_exporter_sha256;
- binding_context_sha256;
- verifier_nonce;
- attempt_id when the binding profile uses one; and
- attestation_binder_sha256 when the binding profile or local policy requires attestation, or when accepted attestation-to-channel evidence is used.

For binding profiles that use compact JWS grants or COSE_Sign1/COSE_Mac0 grants, this document fixes the grant_hash input to avoid parser-dependent acceptance behavior:

```text
grant_hash = SHA-256("sbaip.identity-grant.jwt.v1" || NUL ||
                     exact-compact-jws-grant-bytes)

grant_hash = SHA-256("sbaip.identity-grant.cwt.v1" || NUL ||
                     exact-cose-sign1-or-mac0-grant-bytes)
```

exact-compact-jws-grant-bytes is the exact ASCII byte sequence of the compact JWS as received and successfully verified, including protected header, payload, and signature segments.

exact-cose-sign1-or-mac0-grant-bytes is the exact byte sequence of the COSE_Sign1 or MAC-protected COSE_Mac0 object as received and successfully verified. A binding profile using JWS JSON Serialization MUST define the exact grant_hash input for that serialization.

A verifier MUST NOT compute grant_hash by parsing claims and reserializing JSON, CBOR, or COSE in the acceptance path. Deterministic CBOR/COSE is acceptable only when the binding profile normatively fixes the deterministic encoding rules [RFC8392](#RFC8392) [RFC8949](#RFC8949) [RFC9052](#RFC9052).

Domain-separation strings beginning with sbaip or SBAIP are fixed for each construction version.

<a id="direct-session-binding-construction"></a>

## 13. Direct Channel-Binding Construction

To bind a proof to a Direct-Agent channel (D2), the verifier MUST use only the inputs specified below, obtaining each from its specified source.

<a id="endpoint-roles-and-leaf-spki"></a>

### 13.1. Endpoint Roles and leaf_spki

The field leaf_spki is the DER SubjectPublicKeyInfo of the accepted endpoint public key [RFC5280](#RFC5280).

A Direct-Agent binding profile MUST identify the accepted endpoint_role and define the exact source of leaf_spki for each supported role, distinguishing TLS server, TLS client, and exported-authenticator certificate keys.

| Endpoint role | leaf_spki source | Typical verifier view |
| --- | --- | --- |
| client-tls-endpoint | The accepted TLS client certificate public key | The verifier is a server using mTLS. |
| server-tls-endpoint | The accepted TLS server certificate public key | The verifier is a client accepting a server-side Agent. |
| exported-authenticator-endpoint | The accepted exported-authenticator certificate public key | The verifier accepts a post-handshake authenticator for the TLS connection. |

The endpoint_role field included in the context MUST distinguish the authenticated endpoint role. A binding profile SHOULD use stable, collision-resistant profile-scoped ASCII tokens.

The interaction_type field distinguishes application-to-Agent, Agent-to-Agent, Agent-to-tool, Agent-to-mediator, mediator-to-tool, or other profile-defined interactions that can share the same endpoint role. It is selected from verifier-local policy or an authenticated binding-profile field. Unauthenticated peer metadata MUST NOT select it.

Direct-Agent mode requires access to the exporter for the Agent-to-verifier channel. Where TLS termination prevents that access, the deployment needs a gateway-routed binding profile ([Section 23.2](#gateway-routed-mode)).

accepted_endpoint_spki_sha256 identifies the endpoint key. The context-specific exporter and replay state bind the proof to one channel. Mapping the endpoint role or key to D3 through D7 requires explicit binding-profile and verifier-local policy.

<a id="context-and-exporter-construction"></a>

### 13.2. Context and Exporter Construction

Inputs:

- tls_connection: the accepted TLS 1.3 connection;
- exporter_label: a TLS exporter label selected by the binding profile, or by verifier-local policy from a set explicitly allowed by that binding profile;
- leaf_spki: DER SubjectPublicKeyInfo of the accepted endpoint public key;
- endpoint_role, interaction_type, protocol_id, aud, grant_hash, task_context, and target_context from authenticated inputs and verifier-local state;
- verifier_nonce: a verifier-generated unpredictable single-use value; and
- attempt_id: an optional verifier-local attempt identifier whose semantics are fixed by the binding profile.

A verifier MUST NOT accept a peer-selected, request-selected, or otherwise ad hoc exporter label. Local experiments can use private-use labels, such as labels beginning with EXPERIMENTAL, as described by [RFC5705](#RFC5705). A generally applicable label can be defined later by another specification and registered according to the TLS Exporter Labels registry procedures updated by [RFC9847](#RFC9847).

The context bytes are sbaip_context_v2:

```text
field(name, value) = u16be(len(name)) || name ||
                     u32be(len(value)) || value

context = "SBAIP-CONTEXT-v2" || NUL ||
          field("endpoint_role", endpoint_role) ||
          field("interaction_type", interaction_type) ||
          field("protocol_id", protocol_id) ||
          field("aud", aud) ||
          field("grant_hash", raw_32_byte_grant_hash) ||
          field("task_context", task_context) ||
          field("target_context", target_context) ||
          field("verifier_nonce", verifier_nonce) ||
          field("attempt_id", attempt_id)
```

Field names are ASCII. Lengths are unsigned big-endian integers. The field sequence and field names are fixed. Encode grant_hash as the raw 32-byte digest. Use length delimiters for task_context and target_context when they contain multiple values. Include attempt_id with length zero when unused.

Construction:

```text
EKM = TLS-Exporter(tls_connection,
                   label = exporter_label,
                   context = context,
                   length = 32)

attestation_binding_input =
    "SBAIP-ATTESTATION-BINDING-v1" || NUL ||
    field("leaf_spki", leaf_spki) ||
    field("ekm", EKM)

accepted_endpoint_spki_sha256 = SHA-256(leaf_spki)
tls_exporter_sha256 = SHA-256(EKM)
binding_context_sha256 = SHA-256(context)
attestation_binder_sha256 = SHA-256(attestation_binding_input)
```

The session proof carries the SHA-256 values [RFC6234](#RFC6234) in the representation fixed by the encoding profile. One common representation is lowercase hexadecimal without a sha256: prefix.

The construction derives a profile-specific channel binding with the TLS exporter interface [RFC9846](#RFC9846) and the channel-binding property described in [RFC5056](#RFC5056). Use the exporter label and context specified above for this construction.

<a id="exported-authenticator-binding"></a>

### 13.3. Exported Authenticator Binding

When an exported authenticator is used, the verifier MUST validate the exported authenticator according to [RFC9261](#RFC9261) and local certificate, key-use, algorithm, and endpoint-role policy before treating it as an accepted endpoint identity.

The accepted underlying TLS connection supplies the exporter. Use the exported-authenticator certificate public key as the accepted endpoint public key only for a binding-profile role that specifies this source.

A binding profile that uses exported authenticators MUST define:

- which exported-authenticator object is accepted when multiple authenticators are presented;
- which certificate or public key supplies leaf_spki;
- which party is authorized to sign the session proof;
- how exported-authenticator freshness, certificate validity, and replay protection interact with the session proof;
- whether an exported-authenticator object hash is included in task_context or in a binding-profile extension; and
- how TLS resumption affects exported-authenticator validation and proof reuse.

A verifier MUST NOT accept a session proof that binds to a TLS exporter from one connection and an exported authenticator accepted for another connection.

<a id="attestation-appraisal-and-session-binding"></a>

## 14. Attestation Appraisal and Channel Binding

The verifier uses local policy to select the evidence appraiser or attestation-result verifier and the appraisal policy.

When the binding profile or local policy requires attestation, the verifier MUST compare attestation_binder_sha256 in the session proof with the value it computes for the accepted channel. A missing or mismatched binder is an authentication failure. The verifier MUST also obtain a successful appraisal of evidence bound to that channel or verify a trusted attestation result bound to it, as required by the applicable policy.

Any attestation evidence used directly for acceptance MUST be appraised under local policy against the same attestation_binding_input, or against a binding-profile-defined transformation of that input. Any attestation result used for acceptance MUST be verified under a trusted attestation-result signer and local policy, and it MUST carry or cryptographically bind a result-to-channel value derived from that input.

If local policy uses attestation to establish creator isolation for an Agent confirmation key distinct from the endpoint key represented by leaf_spki, the binding profile MUST bind the confirmation key itself into the evidence, appraisal input, or an authenticated extension.

A binding profile can present attestation post-handshake, out of band, or through exported authenticators. It MUST specify how the binding input maps to evidence-specific fields and how the resulting evidence is appraised.

A deployment profile that accepts attestation results from a separate attestation verifier MUST define the attestation-result signer, audience, freshness, nonce or challenge, appraisal policy identifier, and result-to-channel binding. A verifier MUST reject an attestation result whose audience, freshness, appraisal policy, or channel binding is missing or inconsistent with local policy.

A verifier compares tls_exporter_sha256 and binding_context_sha256 with its own accepted values. Missing or mismatched mandatory fields fail closed.

<a id="verification-procedure"></a>

## 15. Verification Procedure

Acceptance has an authentication phase, a policy phase, and a replay-commit step.

Authentication phase:

1. Verify the authority grant under a trusted policy-authority key.
2. Check issuer, audience, profile identifier and version, algorithm, key status, iat, exp, grant ID, token type, and required authorization fields.
3. Select the binding profile, endpoint_role, and interaction_type from verifier-local policy and authenticated profile fields.
4. Verify the session proof under the Agent confirmation key or an explicitly authorized endpoint key. Check its type, profile identifier and version, protected headers, required claims, and time validity under the binding profile's rules.
5. Check that the binding signer is authorized by the verified grant or by local policy for the selected endpoint_role.
6. Check endpoint credential or endpoint-key validity under local TLS, PKIX, exported-authenticator, and key-status policy.
7. Recompute grant_hash from the exact verified grant bytes as specified in [Section 12](#session-proof-material). Reject the proof if its grant_hash differs from the recomputed value.
8. Recompute the accepted binding context and exporter-derived values.
9. Compare aud, endpoint_role, interaction_type, endpoint-key hash, TLS exporter hash, binding-context hash, attestation binder when required or present, verifier_nonce, and attempt_id when used.
10. Appraise required attestation evidence or verify a trusted attestation result, and verify result-to-channel binding.
11. Build an internal observed assertion only from verified material.

Policy phase:

1. Load verifier-local expected values for required dimensions.
2. Reject missing, ambiguous, non-canonical, or peer-supplied expected values.
3. Compare each observed D3 through D7 value with local expected policy using binding-profile comparison rules.
4. Compare D6 target identity separately from D7 authorization and enforce D7 set semantics.

The effective authorization is the intersection of capabilities authorized by the verified grant, capabilities allowed by verifier-local policy, and capabilities requested for the current task context. A requested capability absent from any of those sets is rejected. Surplus observed capabilities are ignored or rejected according to local policy, but they MUST NOT expand the effective authorization.

Where an evaluator uses Permit, Deny, Indeterminate, and NotApplicable, a required check succeeds only on Permit. Indeterminate reports missing information or an evaluation failure. A binding profile that combines policy results MUST define how they combine and ensure accepted results concern the same actor, request, and context.

A binding profile that permits a reverse request or an authorization checkpoint on an existing channel MUST bind request_kind, message_direction, parent_invocation_id, parent_task_ref, and authorized_reverse_operation into task_context.

A callback on a new transport association opens a new channel instance. The verifier MUST make a fresh acceptance decision for that channel and MUST bind the callback to the locally expected parent invocation and task.

Replay commit:

- before returning the acceptance decision, atomically insert the replay key with an expiry;
- if the insert fails because the key already exists, reject; and
- failed authentication or policy attempts do not consume a one-shot value unless deployment policy deliberately chooses that anti-probing behavior.

The application consumes only the typed accepted assertion defined in [Section 7](#accepted-assertion-output).

<a id="freshness-replay-rotation-and-revocation"></a>

## 16. Freshness, Replay, Rotation, and Revocation

The accepted assertion expiry is the earliest applicable expiry among:

- grant exp;
- session proof exp;
- TLS endpoint credential or endpoint-key lifetime;
- exported-authenticator certificate and validation lifetime;
- attestation-result exp;
- evidence challenge lifetime;
- attestation collateral or TCB lifetime; and
- local policy maximum TTL.

The verifier MUST check the expiry again after any blocking replay commit and before returning the accepted assertion. If expiry is reached after replay was committed, the nonce remains consumed and no accepted assertion is returned.

Replay state for an accepted verifier nonce MUST remain protected until no proof using that nonce can be accepted. Retain the reservation at least until the latest of the assertion expiry, session-proof expiry, and verifier challenge or nonce expiry. If the store cannot retain it that long, acceptance fails.

A missing required freshness policy value fails closed. Evidence without a trusted timestamp is acceptable only for the current challenge and current authentication attempt.

TLS resumption, reconnection, and transport replacement create a new channel instance. The verifier MUST require a new channel binding and MUST NOT reuse the previous session proof or acceptance decision. Profile-authenticated identity MUST NOT be returned for TLS 0-RTT data.

After a path or address migration that preserves the transport connection, the verifier makes a fresh acceptance decision using a new verifier_nonce and a new session proof bound to the retained channel instance. A binding profile supporting migration MUST define how the verifier detects the event and completes reacceptance before using an accepted assertion again. Existing nonce reservations remain effective for their full retention period.

A continuation profile MUST authenticate the logical application-session state and bind it to the replacement channel instance before the application consumes a continued accepted result.

Continuation requires a fresh acceptance decision under current grant validity, key status, and verifier-local policy. The original expiry applies even when task or application-session state is retained. On credential renewal, the task state and its constraints carry forward. A change to the task, target, or delegation requires its own authorization.

The verifier generates verifier_nonce. A binding profile MUST define at least 128 bits of unpredictability, single-use handling, and a bounded lifetime. If the replay cache cannot enforce single use, acceptance fails closed.

For local-state lookup and diagnostics, the verifier can generate an attempt_id in addition to verifier_nonce. The binding profile fixes its uniqueness scope and collision handling. A collision fails closed.

When multiple tasks share one channel instance, each accepted task binding MUST include a task-specific task_context, target_context, verifier_nonce, and attempt_id when used. Reusing the same context and verifier nonce across tasks fails closed.

A successful acceptance atomically reserves verifier_nonce within the binding profile's verifier or audience namespace. Changing a binding-statement ID, task, target, channel, attempt ID, or attestation-result ID MUST NOT make the same nonce acceptable again. A binding profile can also store a composite digest for audit or request correlation.

Key lookup and key caches MUST be scoped by the equivalent of:

```text
profile_version || token_type || issuer || audience || key_use ||
alg || kty || kid || key_status || public_key_thumbprint
```

kid is never a global key name. Unknown, revoked, retired, stale, wrong-use, or ambiguous keys fail closed. Deployments that need early invalidation need grant revocation, policy-authority-key revocation, Agent-binding-key revocation, and endpoint-key revocation separately.

Revocation of an application correlation value and revocation of a grant or key are independent operations. A binding profile that couples them MUST define the authenticated revocation event, scope, propagation rule, and failure behavior.

<a id="canonical-policy-values"></a>

## 17. Canonical Values and String Comparison

The verifier interprets values in the final acceptance path only as specified by the binding profile and local policy.

Receivers MUST NOT repair peer-provided aliases, display labels, natural language phrases, case variants, URI variants, or model interpretations during the final acceptance path. Alias resolution belongs to the policy authority, trusted registry, or local policy engine before issuance or comparison.

An alias is acceptable only when it resolves to exactly one canonical reference under a pinned registry namespace and version. Missing, ambiguous, deprecated, or unsupported registry data fails closed.

When an Agent uses natural language or model-generated plans, the verifier MUST NOT use those strings as D3 through D7 expected values unless a binding profile and local policy define a deterministic canonicalization and approval path.

Profile constants, field names, and the domain-separation strings defined by this document are ASCII. Decision-sensitive values are compared only in the canonical form defined by the binding profile and local policy.

Binding profiles SHOULD prefer opaque identifiers, URIs, or other canonical references for D3 through D7 values. If a binding profile permits non-ASCII decision-sensitive strings, it MUST define the character encoding, normalization form, comparison rules, case handling, and treatment of visually confusable strings. Display strings and natural-language text MUST NOT be used as policy keys unless that deterministic comparison profile is defined.

<a id="exact-operation-binding"></a>

## 18. Exact Operation Binding

The binding profile MUST define a canonical operation descriptor that covers every input affecting authorization, the requested effect, the recipient, returned information, or coordination state. It includes the profile, realm, audience, stable operation identifier, target, operation, arguments, and relevant state revisions. Task, Assignment, parent, and decision references are included when used. The verifier derives the Actor from authenticated evidence and trusted state.

The binding profile MUST specify field types, size limits, integer units and bounds, ordering, absent and null values, duplicate and unknown fields, and comparison rules. It MUST define either exact-byte binding or a deterministic encoding, with a separate digest domain for each descriptor type. The accepted request binding MUST commit to that descriptor.

The executor MUST use the same immutable descriptor that the verifier accepted. If target resolution or another transformation changes its authorization meaning, the actual operation MUST be authorized again. The enforcement boundary MUST recheck conditions that can change between acceptance and dispatch. Binding profiles MUST provide schemas and interoperability vectors covering these rules.

<a id="delegation-and-cumulative-authority"></a>

## 19. Delegation and Cumulative Authority

For each derived grant, the verifier MUST resolve and verify the parent authority and the delegator's permission to delegate. The child's audience and effective authority MUST remain within the delegation authorized by the parent and local policy. Inherited conditions remain in force under [Section 11](#grant-and-authority-material). The verifier MUST reject cycles, ambiguous parent references, excessive depth, and constraints whose required subset relation it cannot establish.

Child validity MUST fit within the applicable validity intervals of its ancestors. A change of Actor, task name, or application session does not reset those intervals or remove inherited conditions.

<a id="cumulative-limits"></a>

### 19.1. Cumulative Limits

When a parent authorizes a cumulative count, rate, or spend limit, the verifier MUST enforce that limit across all child delegations in the same scope and accounting period. The deployment MUST use either disjoint reserved allocations or a shared serializable ledger. For each ancestor, outstanding reservations plus committed consumption MUST remain within its limit.

The binding profile MUST define units, currency where relevant, scope, accounting periods, and how an allocation becomes consumption. Admission MUST reserve or charge authority atomically under the stable operation identifier and request digest. Unavailable authoritative accounting state prevents a new admission that depends on it.

An unresolved external outcome retains its reservation until authorized reconciliation establishes how much authority was consumed. Release requires evidence appropriate to the operation. Reissuing a grant, renewing credentials, or moving a task MUST NOT reset consumed authority.

<a id="verified-minimum-authority"></a>

## 20. Verified Minimum Authority

This optional profile minimizes the cost of effective permissions that satisfy trusted task requirements within a finite authorization model. It includes permissions implied by selected grants. The verifier independently checks feasibility and optimality before the policy authority issues an execution capability.

<a id="minimum-authority-model"></a>

### 20.1. Authorization Model

The policy authority MUST define the candidate grants, required permissions, allowed permissions, positive implication rules, forbidden combinations, and positive integer permission costs. The requester MUST NOT alter this model or its version. The binding profile MUST specify its canonical encoding and authenticated digest.

An implication adds its consequent permissions when every antecedent permission is present; an empty antecedent is unconditional. Rules add permissions and are applied until no further permission is added.

For a selected subset S of candidate grants, E(S) is the least fixed point of their combined permissions under the implication rules. A selection is feasible when it contains every required permission, stays within the allowed set, and contains no forbidden combination. The objective counts each effective permission once:

```text
Required <= E(S) <= Allowed
F is not a subset of E(S), for every forbidden combination F

cost(S) = sum(permission_cost(p) for p in E(S))

Select a feasible S for which no feasible T has cost(T) < cost(S).
```

In this notation, <= denotes set inclusion. Equal-cost optima are valid. The minimum is relative to the trusted model and cost function; minimizing the number of selected grants is a different objective.

<a id="minimum-authority-verification"></a>

### 20.2. Independent Verification

An Agent or other untrusted optimizer may propose a selection. The authority MUST independently verify its implication closure, feasibility, exact cost, and optimality. It MAY verify an optimality certificate that covers every candidate selection. Unknown references, arithmetic overflow, incomplete coverage, or an exhausted verification budget MUST cause rejection.

A verified-minimum claim MUST identify the model digest, selected grants, effective permissions, cost, and verification result. A result whose optimality has not been verified MUST NOT carry that claim.

<a id="minimum-authority-enforcement"></a>

### 20.3. Mandate and Enforcement

A trusted prior mandate MUST authorize the Actor, task, exact operation digest, model digest, validity interval, and permitted mode of execution. If automatic execution is not expressly permitted, the authority MUST NOT issue an automatic execution capability under that mandate. It MUST refer the operation for Human handling.

The authority MUST bind the verified result and mandate to a short-lived capability for the exact operation. Its expiry MUST respect the mandate and local policy, with time validity checked again after verification. The executor MUST validate the capability against a fresh accepted ASB assertion and current mandate state.

Single-use enforcement MUST consume the stable mandate or designated use identity atomically with admission. A reissued capability or rotated signing key MUST NOT permit another admission under a consumed use. A changed or revoked mandate invalidates capabilities that depend on its previous state.

The resource boundary MUST enforce the verified effective authority. Credentials reachable by the executor, including fallback credentials, MUST remain within that authority. A provider adapter MUST define how its enforcement semantics map to the model. If that mapping or boundary cannot be enforced, the operation MUST be rejected under this profile.

<a id="human-coordination"></a>

## 21. Human Coordination

This optional profile integrates the coordination model in [AHI-01](#AHI-01). It supports Human participation throughout a Task, including assignment, consultation, response, correction, withdrawal, and delegation. A binding selects an existing Task protocol and, when needed, an Action protocol. Those protocols retain their wire formats and state machines.

<a id="human-roles"></a>

### 21.1. Participants, Actors, and Assignments

A Participant is a responsibility role held by a Human or Agent. A Human is a natural person; an Agent is an automated entity capable of continuing responsibility. A Tool is a callable function or resource and cannot hold an Assignment. An LLM may be a Tool or part of an Agent. An Assignment links a Participant to a Task; an Action executes under an accepted Assignment.

The Actor is the authenticated sender of an operation and may differ from the Participant. The receiver MUST obtain Participant kind and status from a trusted registry and Actor identity from accepted authentication evidence. It MUST bind both identities to the requested operation. Replacing a gateway or renewing its credentials does not transfer the Participant's responsibility.

A binding defines Task, Assignment, Participant, and Actor namespaces and the authenticated parent references used across domains. The receiver checks these references and current authority under its own policy. A correlation identifier alone does not establish continuity or delegation.

<a id="human-responsibility"></a>

### 21.2. Responsibility and Execution

Assignment roles describe responsibility; they do not grant execution permission. The Assignment states are OFFERED, ACCEPTED, DECLINED, RELEASED, REVOKED, and FULFILLED. A binding defines authorized transitions and revision checks. Authorized Interaction Events may be appended after a terminal Assignment state without changing its snapshot or revision.

Execution state belongs to the selected Task or Action protocol. Action success does not fulfill an Assignment, and Assignment release or revocation does not cancel an Action. A delayed Human response alone changes neither lifecycle.

WAITING records a known resume condition, INDETERMINATE an unknown external effect, and ORPHANED a lost executor. The receiver MUST retain a wait condition across restarts. A timer or probe permits another evaluation; it does not satisfy the condition. PAUSED requires confirmation that execution stopped. RESUME and TAKEOVER require fresh authorization and a new lease generation, which the effect boundary MUST use to reject older executors. Recovery after executor loss during cancellation continues cancellation or reconciliation.

Task deadlines and wait conditions remain separate from credential validity, channel lifetime, and executor leases. Reconnection requires a fresh authenticated binding and current authorization for the retained Task and Assignment. It does not reset a deadline or remove a condition. A timeout that may conceal an external effect requires reconciliation before retry; lease expiry does not establish cancellation.

<a id="human-delegation"></a>

### 21.3. Assignment Delegation

Delegation from an ACCEPTED Assignment creates an OFFERED child and leaves the parent ACCEPTED. The receiver MUST commit the parent event, child offer, and immutable delegation record together in its authoritative local store. The binding defines delivery, acceptance, and retry across domains.

The receiver MUST verify that the delegator may delegate and that the child's authority is within the parent's. It MUST match that decision to both authority digests. A later change to the parent's responsibility requires a separately authorized transition. Delegation does not create a Task dependency.

<a id="human-interactions"></a>

### 21.4. Interaction History

Interaction Events are immutable. Each event identifies its Task, Assignment, Participant, and Actor. `content_ref` locates the content and `content_digest` identifies its bytes. Appending an event does not change an Assignment or Action.

Multiple RESPONSE events may refer to one QUESTION through `in_reply_to`. CORRECTION and WITHDRAWAL use `supersedes` to identify the same author's earlier RESPONSE or CORRECTION. The receiver MUST preserve the earlier event and validate this lineage. A RESPONSE or CORRECTION may be INTERIM or FINAL. FINAL records the author's intent; it does not close the interaction or complete an Assignment or Action.

<a id="human-applicability"></a>

### 21.5. Response Applicability

A response used to support a later operation MUST identify its question, Task, Assignment, and author; bind the reviewed materials to their versions and integrity values; and record its scope, conditions, and validity period. The binding designates the authority that assesses applicability.

Before relying on a response, the receiver records whether it is applicable, not applicable, or unresolved for the proposed operation and current materials. A relevant change requires reassessment. A new material version alone does not invalidate the response. Missing required clarification or domain assessment leaves the result unresolved.

The assessment MUST identify the selected event, current material references and digests, assessed conditions, and history revision. A withdrawn or superseded event MUST NOT be selected. Corrections and withdrawals preserve history without reactivating earlier responses. Competing corrections with no resolved successor leave applicability unresolved. The receiver MUST recheck this history at the dependent operation's admission boundary. The binding defines concurrency and cross-domain freshness rules for that check.

Only an applicable response can support the dependent operation. Recording the event, assessing its applicability, authorizing the operation, and confirming execution are distinct outcomes.

<a id="human-operation-binding"></a>

### 21.6. Exact Operation Binding

The receiver MUST bind the Participant, Actor, and every decision-relevant field to the canonical request digest and accepted channel instance. Trusted Actor identity, Participant kind and status, channel facts, store revisions, and replay results come from receiver-side sources. Reverse-proxy headers cannot replace trusted TLS termination.

The policy outcomes in [Section 15](#verification-procedure) remain separate from Human responses, response applicability, and execution results. [Section 22](#human-decisions) specifies the accepted Human evidence.

Before committing a new mutation, the receiver MUST check expiry, revocation, replay, revision, and duplicate event IDs. Pause, resume, cancel, takeover, and execution-changing corrections are new operations, each with a new event ID, exact request digest, and fresh authentication. The result distinguishes verification acceptance, a committed coordination change, and execution outcome.

<a id="human-recovery"></a>

### 21.7. Retry and Result Recovery

The logical event identifier is the operation identifier for retry and recovery. A retry retains that identifier and the canonical request digest and uses a fresh proof and nonce. [Section 25.1](#operation-admission-and-recovery) specifies result lookup, authorization, and safe retry. The coordination result distinguishes committed, absent, and unresolved state.

Expired credentials cannot authorize a new mutation. Their expiry does not alter an Assignment or establish that an Action stopped.

<a id="human-reachability"></a>

### 21.8. Discovery, Reachability, and Privacy

Human matching is optional. Humans MUST NOT appear in Agent discovery results. Peer input MUST NOT reclassify a Human as an Agent. Matching requires opt-in consent scoped to the Human-requester pair, purpose, capability, channel, and period.

Results contain a pairwise opaque candidate identifier, capability and channel metadata, a contact-request reference, and expiry. They MUST NOT disclose the Participant identifier, consent proof, or direct contact. Separate Human approval permits issuance of a purpose-limited HTTPS relay reference.

The relay MUST check current consent, grant validity, and Participant status on use. Consent and reachability grants are revocable. Direct contacts remain under the relay's access and retention controls and outside normal coordination logs. Public contact information does not grant permission for indexing or automated contact.

Participant, interaction, dependency, and contact records reveal relationships and availability. Deployments MUST limit their disclosure and retention to the authorized purpose. Relay delivery acknowledgments report transport status; they do not establish a Human response or change an Assignment.

<a id="human-dependencies"></a>

### 21.9. Dependency Safety

A Task dependency waits for another Task. A binding may adopt ALL, ANY, or QUORUM conditions from its workflow protocol. For a dependency crossing domains, it MUST identify the authority allowed to report satisfaction and the evidence the receiver verifies. Unknown targets or possible external progress prevent a local lack of progress from establishing global deadlock. A peer's satisfaction flag alone is insufficient.

<a id="human-binding-contract"></a>

### 21.10. Protocol Binding Requirements

A coordination binding fixes supported operations and encodings; identifier namespaces and authenticated parent references; applicability authority, decision point, and revision rules; logical event identity and authorized recovery; Task and Action state mappings; and the local commit boundary. It defines unknown-field handling, absent values, exact digest inputs, result retention, and cross-domain freshness. Revision, target, conditions, and effect-changing parameters are covered when they affect the operation.

The binding MUST identify which records become visible together, how revision conflicts and duplicates are handled, and when success is acknowledged. Its execution contract separately covers external effects. Unsupported operations and mappings MUST be reported explicitly. A deployment claiming interoperability supplies the binding and conformance evidence for the selected Task protocol.

<a id="human-decisions"></a>

## 22. Human Evidence and Decisions

The Human coordination model records who holds responsibility and how responses apply to a task. A deployment that also requires Human authentication or approval MUST specify the evidence it accepts for that purpose. The verifier derives the evidence class from validated artifacts.

**gateway-asserted-for-human**

An authenticated gateway is authorized to attribute the request to a Human Participant. The evidence establishes gateway attribution.

**authenticated-human-evidence**

The verifier accepts independent evidence authenticating the Human. Operation-specific approval requires a separate binding.

**human-held-key-exact-request**

An enrolled Human-held key authenticates a decision bound to the exact operation and a verifier challenge under a concrete confirmation profile.

Where approval is required, the decision record MUST bind the canonical operation digest, realm, audience, approver, eligibility authority, decision identifier and outcome, validity interval, challenge, and relevant policy and material revisions. The verifier MUST establish that the approver is eligible and that the decision remains applicable at admission.

Approval, decline, not-applicable, and undetermined are distinct outcomes. Only an applicable approval satisfies a required approval check. Standing mandates specify their permitted effects and conditions separately from confirmation of an individual operation. The authority evaluates the decision together with the grant and current policy.

<a id="separate-approval-channel"></a>

### 22.1. Separate Approval Channel

A Human device may use a channel independent of the Agent's connection. The verifier MUST join the two exchanges through the same immutable operation descriptor and a single-use challenge with at least 128 bits of unpredictability and a bounded lifetime. A reference used to locate the pending operation MUST NOT itself authorize approval.

The approval service MUST obtain the descriptor from an authenticated source and display the initiator and all decision-sensitive fields before collecting an explicit response. The device MUST authenticate the approval service independently of any untrusted link or reference.

A WebAuthn binding MUST validate the relying-party identifier, origin, challenge, credential mapping, signature, and required user verification under [WebAuthn](#WebAuthn). Its challenge MUST bind the operation and the selected decision. The approval service is responsible for showing the Human the same operation that the challenge binds to the decision.

The resource verifier MUST validate the decision evidence, approver eligibility, operation digest, realm, audience, freshness, and current applicability. An expired or consumed challenge, changed descriptor, or mismatched approver prevents approval. A continuation on a new Agent connection also requires fresh channel-bound acceptance.

<a id="deployment-topologies"></a>

## 23. Deployment Topologies

<a id="direct-agent-mode"></a>

### 23.1. Direct-Agent Mode

In Direct-Agent mode, the actor or its peer endpoint participates in the accepted channel instance and signs with the grant's confirmation key or an explicitly authorized endpoint key. The exporter-availability condition is specified in [Section 13.1](#endpoint-roles-and-leaf-spki).

<a id="gateway-routed-mode"></a>

### 23.2. Gateway-Routed Mode

The verifier authenticates the gateway as the endpoint. A verifier MUST NOT accept a downstream actor or target identity through that gateway unless a binding profile defines route assertions, downstream holder-of-key requirements when required by policy, freshness, replay protection, and local route policy.

A gateway-routed binding profile MUST define:

- whether the bound channel is actor-to-gateway, gateway-to-verifier, both, or another authenticated transport path;
- whether downstream actor holder-of-key proof is required end-to-end or whether a gateway route assertion is accepted as delegated authority;
- the gateway route assertion signer, audience, expiry, nonce, route, tenant or authority partition, downstream actor, target, interaction type, binding context, and replay key;
- which claims and payloads the gateway is allowed to see, transform, or withhold;
- how route assertions interact with authority grants and which value wins when they disagree; and
- how local policy rejects missing, stale, replayed, wrong-route, wrong-tenant, wrong-task, wrong-actor, or wrong-target assertions.

A gateway that exchanges tokens can use OAuth 2.0 Token Exchange [RFC8693](#RFC8693).

<a id="privacy-considerations"></a>

## 24. Privacy Considerations

Deployments SHOULD limit correlation through audience-scoped or pairwise identifiers, short lifetimes, selective disclosure or reference tokens, and minimized logs.

For Agents acting on behalf of a person or organization, deployment profiles SHOULD support audience-scoped disclosure, short-lived grants, and the disclosure options above. Where practical, they SHOULD let that person or organization choose the authorities and the disclosure mode. Security-required claims SHOULD be distinguished from application-convenience claims.

Deployment profiles SHOULD assess what intermediaries can see, whether participation requires a gatekeeper or monitoring, and whether people or organizations can choose which authorities to trust and which claims to disclose. Deployments need privacy and pervasive-monitoring analysis [RFC6973](#RFC6973) [RFC7258](#RFC7258) [RFC9518](#RFC9518).

Full grants, session proofs, key fingerprints, attestation evidence, tenant IDs, task IDs, capability references, route assertion IDs, and replay keys SHOULD NOT be logged unless needed for security audit. Keeping these values out of routine logs limits the ability to link an actor's tasks across sessions and follows the data minimization guidance in Section 6.1 of [RFC6973](#RFC6973). When logging is required, deployments SHOULD apply retention limits, access controls, and redaction appropriate to the sensitivity of the deployment.

Even when payloads are omitted, execution records can link Actors, Tasks, and targets. Execution evidence collected under [Section 25.1](#operation-admission-and-recovery) MUST be limited to what is necessary to verify operation outcomes, reconcile unresolved operations, or perform authorized security audits. Deployments MUST NOT use that evidence, or fields derived from it, for telemetry, analytics, or profiling, and MUST NOT export it to telemetry pipelines. These restrictions apply to application logs, traces, and metrics as well as to evidence sent to external services.

Attestation evidence can contain platform-unique or device-unique information. A binding profile that carries attestation evidence or detailed attestation results SHOULD consider pairwise identifiers, audience-scoped attestation results, reference tokens, or selective disclosure to reduce cross-verifier linkability.

The task_context can identify a customer or reveal what they requested. Binding profiles SHOULD hash or reference its values when intermediaries or logs do not need the full task content.

Application correlation values and parent-child relationships can link activity across domains even when payloads are hidden. Binding profiles SHOULD use audience-scoped values and disclose parent-child relationships only to parties that need them.

Intermediaries SHOULD receive only the claims and payloads needed for their role. A gateway-routed binding profile SHOULD state which identity, task, attestation, and capability fields are visible to each intermediary.

Predictable or reused hashes can disclose or link sensitive values. Deployments SHOULD use scoped opaque or keyed references where disclosure is unnecessary, while preserving the mandatory binding digests. Human relationship and contact data follow the purpose and consent restrictions in [Section 21.8](#human-reachability).

<a id="operational-and-performance-considerations"></a>

## 25. Caching, Admission, and Operation Recovery

Verified grants, session proofs, attestation evidence, authorization decisions, and verification results MUST NOT be cached as acceptance evidence for a later channel instance or request.

The default for profile-sensitive HTTP responses is no-store [RFC9111](#RFC9111). Vary distinguishes requests by header values. A verifier may also depend on security state held outside those headers.

Implementations can cache inputs that are not themselves acceptance evidence, such as trusted key sets, key-status metadata, parsed local policy, endpoint public key hashes, and precomputed grant hashes. Such caches need to be scoped by the same fields used for key lookup, profile version, issuer, audience, key use, algorithm, key status, and local policy. Cached inputs MUST NOT expand the effective authorization and MUST NOT be reused as proof of acceptance for a different request or channel instance.

For one-shot or non-idempotent interactions, a verifier deployment SHOULD use a strongly consistent replay-commit mechanism across all verifier instances that can accept the same replay key. If the replay cache is unavailable, partitioned, or cannot provide the consistency required by local policy, the verifier MUST fail closed unless the request is idempotent and local policy permits a fallback mode in which the verifier can still enforce single use of the nonce.

Multi-region deployments SHOULD bound the accepted replay window, identify which region owns the replay key, or use replay-key sharding that prevents an attacker from choosing a less-protected verifier instance. Replay commit MUST occur before the application observes a positive acceptance decision, as required by [Section 15](#verification-procedure). An application MUST NOT use this profile to authorize a side effect before that decision.

A binding profile that supports retry or result recovery MUST distinguish the logical operation from each authentication attempt. It defines the operation identifier's namespace, the canonical application-request digest, and which authenticated callers may retry the operation or retrieve its result. A retry retains the identifier and digest across changes of channel and uses a fresh verifier nonce and session proof. Reuse of an identifier with a different request digest MUST be rejected.

For a non-idempotent operation, a deployment can reserve the replay key, stable operation ID, and request digest in one transaction. If the connection or response is lost after execution may have begun, the receiver consults the application record before any retry. It returns the recorded operation state or marks the result indeterminate until it can reconcile the external effect. Retrieving the result requires a fresh acceptance decision under current local policy.

An application MUST NOT begin a new operation after the accepted assertion expires. If expiry is reached after the operation is reserved but before the external call, the receiver records that the operation was not run and does not invoke it.

<a id="operation-admission-and-recovery"></a>

### 25.1. Admission, Outcomes, and Recovery

For state-changing operations, the deployment MUST define the consistency boundary for admission. Relevant revision checks, decision applicability, policy and revocation state, replay use, budget reservation, the operation record, and any transactional outbox MUST be committed consistently before dispatch. A new admission MUST fail if the required consistency or policy freshness cannot be established.

The deployment MUST specify the maximum accepted age of each authority source and how revocation prevents subsequent admissions. The executor MUST check effect-sensitive conditions at the last enforceable boundary. Revocation after an irreversible effect begins prevents further admissions and triggers reconciliation of that operation.

An acceptance assertion establishes authority for the bound interaction. It does not establish whether an external effect occurred. The application that controls the effect, directly or through its executor, MUST enforce the admission decision at the effect boundary and reject execution without a valid admission. The application MUST establish the outcome from authoritative evidence at that boundary, independently of the Actor's report. If the evidence cannot establish whether an effect occurred, the outcome remains unresolved. The absence of an application log entry is not, by itself, evidence of no effect.

The operation record MUST distinguish admission, dispatch, confirmed completion, and an unresolved outcome. Completion requires the evidence specified by the executor contract. An Actor's report or a replay record alone does not establish that an external effect occurred; receipt provenance can distinguish such evidence [I-D.zambo-aer1](#I-D.zambo-aer1).

A binding profile for external effects MUST define stable idempotency or deduplication identifiers, authoritative outcome lookup, applicable fencing, and failure handling. An unresolved non-idempotent operation MUST NOT be dispatched again without authorized reconciliation establishing that a retry is safe.

Recovery MUST authenticate and authorize access to the original operation and its result under current policy. After that check, the receiver MUST consult the operation record before applying revision checks intended for a new mutation. A completed operation returns its recorded result; an in-progress or unresolved operation returns that state without new dispatch. Reuse of the operation identifier with a changed digest is rejected under [Section 25](#operational-and-performance-considerations).

The audit record SHOULD retain the authenticated Actor, Participant where applicable, operation digest, authority references, policy and state revisions, decision evidence class, admission result, and outcome evidence. Retention and disclosure follow [Section 24](#privacy-considerations). The record identifies the evidence on which the outcome determination rests.

An absent operation record alone does not authorize repeating a non-idempotent effect. The binding defines the evidence required to establish that no prior effect occurred.

<a id="security-considerations"></a>

## 26. Security Considerations

The rejection cases in [Appendix B](#minimal-negative-acceptance-cases) exercise the acceptance rule in [Section 4](#core-invariant).

JWT- or JWS-based binding profiles MUST follow [RFC8725](#RFC8725), including issuer and subject validation, audience validation, algorithm verification, explicit typing when applicable, and mutually exclusive validation rules for different token types.

TLS deployments rely on [RFC9846](#RFC9846) and the deployment recommendations in [RFC9325](#RFC9325). Local policy selects the trust roots for the deployment.

The acceptance assertion establishes authority for the specified interaction. Applications establish external outcomes from the evidence required by their executor contract. [Section 21.5](#human-applicability) and [Section 25.1](#operation-admission-and-recovery) define the decision and recovery checks at that boundary.

<a id="diagnostics"></a>

### 26.1. Diagnostics

Diagnostics SHOULD record the acceptance dimension, field, and error class. They SHOULD NOT echo raw peer values.

Local diagnostics SHOULD distinguish a failed check from unavailable input, an unsupported verifier capability, or a check not attempted. Each prevents acceptance when the check is required. The disclosure policy can group these reasons in external responses.

Implementations SHOULD reject invalid UTF-8, CRLF, control characters, and HTML delimiter characters in profile fields unless the field profile explicitly permits and canonicalizes them.

Diagnostic error classes SHOULD be stable enough to support conformance tests for D0 through D7 failures, replay failures, and context-diversion failures. The external diagnostic response SHOULD avoid revealing whether a guessed issuer, key identifier, tenant, task reference, target, route, or capability reference exists.

<a id="iana-considerations"></a>

## 27. IANA Considerations

This document makes no IANA requests and defines no TLS exporter label. Label selection, the prohibition on peer-selected or request-selected labels, and registration under [RFC9847](#RFC9847) are specified in [Section 13.2](#context-and-exporter-construction).

## 28. Normative References

<a id="RFC2119"></a>

**[RFC2119]** S. Bradner. [Key words for use in RFCs to Indicate Requirement Levels](https://www.rfc-editor.org/info/rfc2119). BCP 14; RFC 2119; DOI 10.17487/RFC2119. March 1997.

<a id="RFC8174"></a>

**[RFC8174]** B. Leiba. [Ambiguity of Uppercase vs Lowercase in RFC 2119 Key Words](https://www.rfc-editor.org/info/rfc8174). BCP 14; RFC 8174; DOI 10.17487/RFC8174. May 2017.

<a id="RFC5280"></a>

**[RFC5280]** D. Cooper, S. Santesson, S. Farrell, S. Boeyen, R. Housley, W. Polk. [Internet X.509 Public Key Infrastructure Certificate and Certificate Revocation List (CRL) Profile](https://www.rfc-editor.org/info/rfc5280). RFC 5280; DOI 10.17487/RFC5280. May 2008.

<a id="RFC6234"></a>

**[RFC6234]** D. Eastlake 3rd, T. Hansen. [US Secure Hash Algorithms (SHA and SHA-based HMAC and HKDF)](https://www.rfc-editor.org/info/rfc6234). RFC 6234; DOI 10.17487/RFC6234. May 2011.

<a id="RFC7800"></a>

**[RFC7800]** M. Jones, J. Bradley, H. Tschofenig. [Proof-of-Possession Key Semantics for JSON Web Tokens (JWTs)](https://www.rfc-editor.org/info/rfc7800). RFC 7800; DOI 10.17487/RFC7800. April 2016.

<a id="RFC8392"></a>

**[RFC8392]** M. Jones, E. Wahlstroem, S. Erdtman, H. Tschofenig. [CBOR Web Token (CWT)](https://www.rfc-editor.org/info/rfc8392). RFC 8392; DOI 10.17487/RFC8392. May 2018.

<a id="RFC9846"></a>

**[RFC9846]** Eric Rescorla. [The Transport Layer Security (TLS) Protocol Version 1.3](https://www.rfc-editor.org/info/rfc9846). RFC 9846; DOI 10.17487/RFC9846. July 2026.

<a id="RFC8725"></a>

**[RFC8725]** Y. Sheffer, D. Hardt, M. Jones. [JSON Web Token Best Current Practices](https://www.rfc-editor.org/info/rfc8725). BCP 225; RFC 8725; DOI 10.17487/RFC8725. February 2020.

<a id="RFC8747"></a>

**[RFC8747]** M. Jones, L. Seitz, G. Selander, S. Erdtman, H. Tschofenig. [Proof-of-Possession Key Semantics for CBOR Web Tokens (CWTs)](https://www.rfc-editor.org/info/rfc8747). RFC 8747; DOI 10.17487/RFC8747. March 2020.

<a id="RFC8949"></a>

**[RFC8949]** C. Bormann, P. Hoffman. [Concise Binary Object Representation (CBOR)](https://www.rfc-editor.org/info/rfc8949). STD 94; RFC 8949; DOI 10.17487/RFC8949. December 2020.

<a id="RFC9052"></a>

**[RFC9052]** J. Schaad. [CBOR Object Signing and Encryption (COSE): Structures and Process](https://www.rfc-editor.org/info/rfc9052). STD 96; RFC 9052; DOI 10.17487/RFC9052. August 2022.

<a id="RFC9261"></a>

**[RFC9261]** N. Sullivan. [Exported Authenticators in TLS](https://www.rfc-editor.org/info/rfc9261). RFC 9261; DOI 10.17487/RFC9261. July 2022.

<a id="RFC9325"></a>

**[RFC9325]** Y. Sheffer, P. Saint-Andre, T. Fossati. [Recommendations for Secure Use of Transport Layer Security (TLS) and Datagram Transport Layer Security (DTLS)](https://www.rfc-editor.org/info/rfc9325). BCP 195; RFC 9325; DOI 10.17487/RFC9325. November 2022.

<a id="RFC9334"></a>

**[RFC9334]** H. Birkholz, D. Thaler, M. Richardson, N. Smith, W. Pan. [Remote ATtestation procedureS (RATS) Architecture](https://www.rfc-editor.org/info/rfc9334). RFC 9334; DOI 10.17487/RFC9334. January 2023.

<a id="RFC9421"></a>

**[RFC9421]** A. Backman (ed.), J. Richer (ed.), M. Sporny. [HTTP Message Signatures](https://www.rfc-editor.org/info/rfc9421). RFC 9421; DOI 10.17487/RFC9421. February 2024.

<a id="RFC9530"></a>

**[RFC9530]** R. Polli, L. Pardue. [Digest Fields](https://www.rfc-editor.org/info/rfc9530). RFC 9530; DOI 10.17487/RFC9530. February 2024.

<a id="WebAuthn"></a>

**[WebAuthn]** Jeff Hodges (ed.), J.C. Jones (ed.), Michael B. Jones (ed.), Akshay Kumar (ed.), Emil Lundberg (ed.). [Web Authentication: An API for accessing Public Key Credentials - Level 2](https://www.w3.org/TR/2021/REC-webauthn-2-20210408/). W3C Recommendation REC-webauthn-2-20210408. 8 April 2021.

## 29. Informative References

<a id="I-D.schrock-ep-authority-introduction"></a>

**[I-D.schrock-ep-authority-introduction]** Iman Schrock. [Authority Documents and Scoped Authority for Agent-Action Evidence](https://datatracker.ietf.org/doc/html/draft-schrock-ep-authority-introduction-03). Internet-Draft draft-schrock-ep-authority-introduction-03. 4 August 2026.

<a id="RFC5056"></a>

**[RFC5056]** N. Williams. [On the Use of Channel Bindings to Secure Channels](https://www.rfc-editor.org/info/rfc5056). RFC 5056; DOI 10.17487/RFC5056. November 2007.

<a id="RFC5705"></a>

**[RFC5705]** E. Rescorla. [Keying Material Exporters for Transport Layer Security (TLS)](https://www.rfc-editor.org/info/rfc5705). RFC 5705; DOI 10.17487/RFC5705. March 2010.

<a id="RFC6973"></a>

**[RFC6973]** A. Cooper, H. Tschofenig, B. Aboba, J. Peterson, J. Morris, M. Hansen, R. Smith. [Privacy Considerations for Internet Protocols](https://www.rfc-editor.org/info/rfc6973). RFC 6973; DOI 10.17487/RFC6973. July 2013.

<a id="RFC7258"></a>

**[RFC7258]** S. Farrell, H. Tschofenig. [Pervasive Monitoring Is an Attack](https://www.rfc-editor.org/info/rfc7258). BCP 188; RFC 7258; DOI 10.17487/RFC7258. May 2014.

<a id="RFC8693"></a>

**[RFC8693]** M. Jones, A. Nadalin, B. Campbell (ed.), J. Bradley, C. Mortimore. [OAuth 2.0 Token Exchange](https://www.rfc-editor.org/info/rfc8693). RFC 8693; DOI 10.17487/RFC8693. January 2020.

<a id="RFC9111"></a>

**[RFC9111]** R. Fielding (ed.), M. Nottingham (ed.), J. Reschke (ed.). [HTTP Caching](https://www.rfc-editor.org/info/rfc9111). STD 98; RFC 9111; DOI 10.17487/RFC9111. June 2022.

<a id="RFC9266"></a>

**[RFC9266]** S. Whited. [Channel Bindings for TLS 1.3](https://www.rfc-editor.org/info/rfc9266). RFC 9266; DOI 10.17487/RFC9266. July 2022.

<a id="RFC9449"></a>

**[RFC9449]** D. Fett, B. Campbell, J. Bradley, T. Lodderstedt, M. Jones, D. Waite. [OAuth 2.0 Demonstrating Proof of Possession (DPoP)](https://www.rfc-editor.org/info/rfc9449). RFC 9449; DOI 10.17487/RFC9449. September 2023.

<a id="RFC9457"></a>

**[RFC9457]** M. Nottingham, E. Wilde, S. Dalal. [Problem Details for HTTP APIs](https://www.rfc-editor.org/info/rfc9457). RFC 9457; DOI 10.17487/RFC9457. July 2023.

<a id="RFC9518"></a>

**[RFC9518]** M. Nottingham. [Centralization, Decentralization, and Internet Standards](https://www.rfc-editor.org/info/rfc9518). RFC 9518; DOI 10.17487/RFC9518. December 2023.

<a id="RFC9651"></a>

**[RFC9651]** M. Nottingham, P-H. Kamp. [Structured Field Values for HTTP](https://www.rfc-editor.org/info/rfc9651). RFC 9651; DOI 10.17487/RFC9651. September 2024.

<a id="RFC9711"></a>

**[RFC9711]** L. Lundblade, G. Mandyam, J. O'Donoghue, C. Wallace. [The Entity Attestation Token (EAT)](https://www.rfc-editor.org/info/rfc9711). RFC 9711; DOI 10.17487/RFC9711. April 2025.

<a id="RFC9847"></a>

**[RFC9847]** J. Salowey, S. Turner. [IANA Registry Updates for TLS and DTLS](https://www.rfc-editor.org/info/rfc9847). RFC 9847; DOI 10.17487/RFC9847. December 2025.

<a id="I-D.bu-agentproto-security-principal-binding"></a>

**[I-D.bu-agentproto-security-principal-binding]** Songbo Bu. [Security Principal and Verifier Binding for Agent Communication Protocols](https://datatracker.ietf.org/doc/html/draft-bu-agentproto-security-principal-binding-06). Internet-Draft draft-bu-agentproto-security-principal-binding-06. 17 August 2026.

<a id="I-D.foroughi-agent-protocol-dimensions"></a>

**[I-D.foroughi-agent-protocol-dimensions]** Parisa Foroughi. [A Dimensional Model for Characterizing AI Agent Protocol Proposals and Their Substrates](https://datatracker.ietf.org/doc/draft-foroughi-agent-protocol-dimensions/). Internet-Draft draft-foroughi-agent-protocol-dimensions-00. 6 July 2026.

<a id="I-D.ietf-oauth-identity-assertion-authz-grant"></a>

**[I-D.ietf-oauth-identity-assertion-authz-grant]** Aaron Parecki, Karl McGuinness, Brian Campbell. [Identity Assertion JWT Authorization Grant](https://datatracker.ietf.org/doc/draft-ietf-oauth-identity-assertion-authz-grant/). Internet-Draft draft-ietf-oauth-identity-assertion-authz-grant-04. 21 May 2026.

<a id="I-D.ietf-wimse-arch"></a>

**[I-D.ietf-wimse-arch]** Joseph A. Salowey, Yaroslav Rosomakho, Hannes Tschofenig. [Workload Identity in a Multi System Environment (WIMSE) Architecture](https://datatracker.ietf.org/doc/html/draft-ietf-wimse-arch-08). Internet-Draft draft-ietf-wimse-arch-08. 6 July 2026.

<a id="I-D.ietf-wimse-workload-creds"></a>

**[I-D.ietf-wimse-workload-creds]** Brian Campbell, Joseph A. Salowey, Arndt Schwenkschuster, Yaron Sheffer, Yaroslav Rosomakho. [WIMSE Workload Credentials](https://datatracker.ietf.org/doc/html/draft-ietf-wimse-workload-creds-02). Internet-Draft draft-ietf-wimse-workload-creds-02. 2 July 2026.

<a id="I-D.ietf-wimse-mutual-tls"></a>

**[I-D.ietf-wimse-mutual-tls]** Joseph A. Salowey, Yaroslav Rosomakho. [Workload Authentication Using Mutual TLS](https://datatracker.ietf.org/doc/html/draft-ietf-wimse-mutual-tls-02). Internet-Draft draft-ietf-wimse-mutual-tls-02. 6 July 2026.

<a id="I-D.ietf-wimse-wpt"></a>

**[I-D.ietf-wimse-wpt]** Brian Campbell, Arndt Schwenkschuster. [WIMSE Workload Proof Token](https://datatracker.ietf.org/doc/html/draft-ietf-wimse-wpt-01). Internet-Draft draft-ietf-wimse-wpt-01. 2 March 2026.

<a id="I-D.ietf-wimse-identifier"></a>

**[I-D.ietf-wimse-identifier]** Yaroslav Rosomakho, Joseph A. Salowey. [Workload Identifier](https://datatracker.ietf.org/doc/html/draft-ietf-wimse-identifier-03). Internet-Draft draft-ietf-wimse-identifier-03. 6 July 2026.

<a id="I-D.ietf-wimse-http-signature"></a>

**[I-D.ietf-wimse-http-signature]** Joseph A. Salowey, Yaron Sheffer. [WIMSE Workload-to-Workload Authentication with HTTP Signatures](https://datatracker.ietf.org/doc/html/draft-ietf-wimse-http-signature-06). Internet-Draft draft-ietf-wimse-http-signature-06. 4 August 2026.

<a id="I-D.zambo-aer1"></a>

**[I-D.zambo-aer1]** Brennan Zambo. [AER-1: A Portable Execution Receipt for AI Agent Tool Calls](https://datatracker.ietf.org/doc/html/draft-zambo-aer1-26). Internet-Draft draft-zambo-aer1-26. 22 October 2026.

<a id="AIMS-01"></a>

**[AIMS-01]** Pieter Kasselman, Jeff Lombardo, Yaroslav Rosomakho, Brian Campbell, Nick Steele, Aaron Parecki. [AI Identity Management System](https://datatracker.ietf.org/doc/html/draft-ietf-wimse-aims-01). Internet-Draft draft-ietf-wimse-aims-01. 2 November 2026. Work in Progress.

<a id="ASB-IMPLEMENTATION"></a>

**[ASB-IMPLEMENTATION]** ToppyMicroServices. [Agents Secure Binding](https://github.com/ToppyMicroServices/agents-secure-binding/tree/0492fbd2cd432efd7c86f8d9eed8d8c259667b4d). 2026. Source revision 0492fbd2cd432efd7c86f8d9eed8d8c259667b4d.

<a id="ASB-LEAST-PRIVILEGE"></a>

**[ASB-LEAST-PRIVILEGE]** ToppyMicroServices. [Bounded least-privilege authorization](https://github.com/ToppyMicroServices/agents-secure-binding/blob/0492fbd2cd432efd7c86f8d9eed8d8c259667b4d/docs/least-privilege-v1.md). 2026.

<a id="ASB-S3-EVIDENCE"></a>

**[ASB-S3-EVIDENCE]** ToppyMicroServices. [Linux S3 release qualification](https://github.com/ToppyMicroServices/agents-secure-binding/blob/0492fbd2cd432efd7c86f8d9eed8d8c259667b4d/docs/s3-release-qualification.md). 2026.

<a id="ASB-HUMAN-INGRESS"></a>

**[ASB-HUMAN-INGRESS]** ToppyMicroServices. [ASB TaskCoord Human request binding v1](https://github.com/ToppyMicroServices/agents-secure-binding/blob/0492fbd2cd432efd7c86f8d9eed8d8c259667b4d/docs/asb-taskcoord-human-request-binding-v1.md). 2026.

<a id="AHI-01"></a>

**[AHI-01]** A. Okutomi. [An Agent-Human Interaction Overlay for Task Protocols](https://datatracker.ietf.org/doc/html/draft-okutomi-agent-human-interaction-01). Internet-Draft draft-okutomi-agent-human-interaction-01. 1 November 2026.

<a id="non-normative-context-encoding-test-vector"></a>

## A. Context-Encoding Test Vector

Use this vector to check field order, length encoding, grant_hash treatment, and hash representation. The TLS-related inputs are fixed sample bytes.

Inputs:

```text
endpoint_role = "client-tls-endpoint"
interaction_type = "agent-to-tool"
protocol_id = "https-jws-direct-v2"
aud = "https://verifier.example/api"
grant_hash = 000102030405060708090a0b0c0d0e0f
             101112131415161718191a1b1c1d1e1f
task_context = "task:v2:transfer#123"
target_context = "tool:v1:payments-api/transfer"
verifier_nonce = a0a1a2a3a4a5a6a7a8a9aaabacadaeaf
attempt_id = "attempt-123"
leaf_spki_input = 53504b49  ; sample byte string "SPKI";
                            ; not a DER SPKI
EKM_input = 202122232425262728292a2b2c2d2e2f
            303132333435363738393a3b3c3d3e3f
            ; sample exporter output; not generated by TLS
```

Line breaks in the following hex values are for display only.

Expected context hex:

```text
53424149502d434f4e544558542d763200000d656e64706f696e745f726f6c65
00000013636c69656e742d746c732d656e64706f696e740010696e7465726163
74696f6e5f747970650000000d6167656e742d746f2d746f6f6c000b70726f74
6f636f6c5f69640000001368747470732d6a77732d6469726563742d76320003
6175640000001c68747470733a2f2f76657269666965722e6578616d706c652f
617069000a6772616e745f6861736800000020000102030405060708090a0b0c
0d0e0f101112131415161718191a1b1c1d1e1f000c7461736b5f636f6e746578
74000000147461736b3a76323a7472616e7366657223313233000e7461726765
745f636f6e746578740000001d746f6f6c3a76313a7061796d656e74732d6170
692f7472616e73666572000e76657269666965725f6e6f6e636500000010a0a1
a2a3a4a5a6a7a8a9aaabacadaeaf000a617474656d70745f69640000000b6174
74656d70742d313233
```

Expected hashes:

```text
binding_context_sha256 =
  5e667cbd7d74e96d89a0cb346a68e4879da4d0335ae9a751fbb5ce9f8df1e1df
accepted_endpoint_spki_sha256 =
  0eabce0bf771c5036457802bab1dded04e5668664206847f7ce0375a476c7972
tls_exporter_sha256 =
  72dbb7336c76780023f83da4c355f2eeea85733b13d3477697917790c1229084
attestation_binder_sha256 =
  c266f31e94ec89b0f5a96b34f236aa6c463f6dfcf1d81976f2acbef2a9d77fc2
```

This vector checks context encoding and digest construction. The profile-specific binding differs from tls-exporter in [RFC9266](#RFC9266). A concrete binding also supplies TLS exporter and signature-verification vectors.

<a id="minimal-negative-acceptance-cases"></a>

## B. Acceptance Tests

A binding supplies vectors for the core cases below and for each optional profile it supports. Required results describe verifier behavior; they are not reports of test execution.

**Core acceptance cases**

| Case | Required result |
| --- | --- |
| C01: Valid grant, but TLS exporter hash mismatch | Reject |
| C02: Valid sender-constrained token, but no profile-defined TLS-exporter binding | Reject |
| C03: Valid session proof, but grant_hash was computed from reserialized claims | Reject |
| C04: Valid endpoint identity, but D3 service value is only peer-supplied metadata | Reject |
| C05: Valid endpoint key, but endpoint role is not the role selected by local policy | Reject |
| C06: Valid endpoint role, but interaction_type is not the type selected by local policy | Reject |
| C07: Actor identity matches, but the target resource or operation differs from D6 expected policy | Reject |
| C08: Valid exported authenticator, but it is accepted for a different TLS connection | Reject |
| C09: Valid attestation result, but not bound to the accepted channel instance | Reject |
| C10: Local policy requires attestation, but proof is channel-binding-only | Reject |
| C11: Valid grant with surplus capability not allowed by local policy | Reject, or ignore the surplus capability according to local policy; MUST NOT expand effective authorization |
| C12: Reused verifier_nonce and binding context on the same channel instance for another task | Reject |
| C13: Valid session proof and active channel, but a reverse request is not bound to the locally expected parent invocation | Reject |
| C14: Callback opens a new channel instance but reuses the session proof accepted on the parent channel | Reject |
| C15: Application-session continuation token presented on a replacement channel without a new channel binding | Reject |
| C16: Parent task reference matches, but the downstream actor lacks a verified derived grant | Reject |
| C17: Task transfer omits an inherited condition without verified replacement authorization | Reject |
| C18: Signed audit record names the operation, but the required authority grant is absent | Reject |
| C19: External verification result reports success, but a required prerequisite is unresolved | Reject |
| C20: Actor authentication succeeds, but required Human-approval evidence is absent | Reject |
| C21: Local policy requires creator-isolated key custody, but the actor supplies only a key identifier and holder-of-key proof | Reject |
| C22: Replay cache unavailable for a one-shot, non-idempotent operation, and the verifier cannot enforce single use of the nonce | Reject |
| C23: Profile-authenticated identity requested for TLS 0-RTT data | Reject |
| C24: Gateway-authenticated endpoint presented as final-Agent identity without a gateway-routed binding profile | Reject |

**Additional profile cases**

| Case | Required result |
| --- | --- |
| O01: Same operation identifier with a changed request digest | Reject |
| O02: Crash after dispatch with no authoritative outcome | Retain unresolved state; do not dispatch again |
| O03: Correction or withdrawal races a dependent admission | Serialize the history check and admission; reject an inapplicable decision |
| O04: Sibling delegations exceed a shared parent budget | Admit only within the aggregate limit |
| O05: Revoked authority or an authority source older than policy allows | Reject new admission |
| O06: Cancellation or lease loss without confirmation of the external outcome | Retain the recorded execution uncertainty |
| O07: Parser disagreement, integer overflow, or an ambiguous default | Reject |
| O08: Admission denied for a state-changing operation | No external effect at the application boundary, independently of the Actor's report |
| O09: A telemetry collector attempts to collect execution evidence | Prevent export and telemetry use; retain only evidence needed for authorized purposes |
| H01: Human decision reused for another operation or material outside its scope | Reject or obtain a new applicable decision |
| H02: Approval challenge substituted between pending operations | Reject |
| H03: Correction or withdrawal names another author's response | Reject |
| H04: Competing corrections with no resolved successor | Applicability remains unresolved |
| H05: Delegation commits only a subset of the parent event, child offer, and record | No successful delegation |
| H06: Resume or takeover using an old lease generation | Reject at the effect boundary |
| H07: Unknown dependency target or possible external progress | Do not conclude global deadlock from local state |
| H08: Cross-realm contact lookup or revoked reachability consent | Reject or disclose no contact information |
| H09: Valid core-only operation with no required Human profile | Accept without a Human evidence claim |
| M01: Feasible permission set with a cheaper feasible alternative | Reject the verified-minimum claim |
| M02: Implication closure contains a forbidden permission combination | Reject |
| M03: Optimal candidate without permission for automatic execution | Require Human handling; issue no automatic capability |
| M04: Changed model, incomplete certificate, or exhausted verification budget | Reject |
| M05: Reissued capability under an already consumed single-use mandate | Reject a second admission |
| M06: Executor can reach authority wider than the verified minimum | Reject execution under this profile |

<a id="implementation-status"></a>

## C. Implementation Status

The ASB reference implementation [ASB-IMPLEMENTATION](#ASB-IMPLEMENTATION) includes channel-bound verification, a finite least-privilege optimizer, independent optimality checking, exact-action capabilities, and durable execution admission.

The least-privilege implementation [ASB-LEAST-PRIVILEGE](#ASB-LEAST-PRIVILEGE) supports up to 20 selectable grants and 256 permission atoms. Its verifier enumerates the candidate space without calling the solver. A portable certificate checker uses a separate closure evaluator and checks complete coverage of the finite search space. Model validation and canonical hashing remain shared. The objective minimizes the total cost of distinct effective permissions, including implications, under the declared requirements and constraints.

Authorization requires a trusted mandate for the Actor, Task, exact action, model digest, and validity period. The mandate must explicitly permit automatic execution. The executor checks current policy and consumes the stable mandate identity, so reissuing a capability does not create another use. The durable journal preserves receipts and uncertain outcomes across restart. Retries of a running operation or one with an unknown outcome do not dispatch again.

The Linux S3 reference profile has recorded tests against AWS [ASB-S3-EVIDENCE](#ASB-S3-EVIDENCE). They cover OIDC/STS authentication, an allowed object read and denial outside that object, mTLS/ASB execution, sealed recovery, and credential expiry and renewal under systemd without restarting the service. The record identifies the tested source revisions and binaries. Its scope is a single-host reader using an explicitly restricted S3 fixture.

The Human coordination implementation includes Participants, Assignments, interaction history, delegation, dependencies, and optional reachability. Its external ingress profile [ASB-HUMAN-INGRESS](#ASB-HUMAN-INGRESS) authenticates offer, transition, delegation, and interaction append over TLS 1.3/mTLS. The SQLite adapter commits replay use, coordination changes, outbox records, and the original response together, with a separately authenticated recovery request. Task-Action lifecycle and reconciliation APIs are implemented as internal interfaces.

The current external Human profile supplies gateway-asserted-for-human evidence. Independent Human authentication, Human-held-key confirmation, and general shared delegation-budget enforcement are specified here but are not implemented by the current profiles. The implementation's stable D0-D6 identifiers retain their existing meaning; this draft's D0-D7 model does not rename them.

<a id="implemented-coordination-vocabulary"></a>

### C.1. Coordination State Vocabulary

The reference implementation uses the values below. A binding maps them to its selected Task or Action protocol.

| Record | Values |
| --- | --- |
| Participant | ACTIVE, SUSPENDED, REVOKED |
| Assignment | OFFERED, ACCEPTED, DECLINED, RELEASED, REVOKED, FULFILLED |
| Action | ACCEPTED, RUNNING, WAITING, PAUSED, ORPHANED, CANCELING, INDETERMINATE, SUCCEEDED, FAILED, CANCELED |
| Reconciliation status | `REQUIRED`, `RUNNING`, `RESOLVED` |
| Reconciliation result | NO_EFFECT, SUCCEEDED, FAILED, CANCELED |
| Outcome | SUCCEEDED, FAILED, CANCELED |

## Author

Akira Okutomi

Individual

okutomi+ietf@pm.me
