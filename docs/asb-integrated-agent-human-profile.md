# Integrated Agent and Human Acceptance Profile

Candidate revision 0.1 — 2026-12-08
Status: proposed repository specification; not an IETF submission or an implementation claim.

This document integrates the architectural requirements of
[draft-okutomi-session-bound-agent-identity-08](https://datatracker.ietf.org/doc/html/draft-okutomi-session-bound-agent-identity-08)
(SBAIP) and [draft-okutomi-agent-human-interaction-01](https://datatracker.ietf.org/doc/html/draft-okutomi-agent-human-interaction-01)
(AHI). Existing [SSOT](SSOT.md), v1 compatibility contracts, and experimental
v2 wire profiles remain unchanged pending review. Capitalized requirements
apply to a future implementation claiming this integrated profile, not
retroactively to existing releases. This document is a composition profile:
a concrete protocol binding still defines wire formats.

## 1. Purpose and scope

The receiver verifies not only the identity and authority of the sending
workload, but whether the actual operation belongs to the intended task,
target, delegation, decision and current execution state. Human participation
is optional and not limited to approval: a Human can accept an assignment,
consult, answer, correct, withdraw, delegate and take responsibility across
administrative domains. A Human is not an Agent workload.

Reuse TLS 1.3, WIMSE, OAuth, WebAuthn, RATS, A2A, MCP and existing task/action
protocols as appropriate; do not define replacement credential provisioning,
general discovery, workflow engines, or new cryptographic primitives.
An authenticated or authorized operation does not imply a correct model
answer, valid legal consent, successful external effect, or clinical safety.

## 2. Entities and authority

* Actor: authenticated workload or endpoint sending an operation; a gateway
  may act on behalf of another Participant.
* Participant: accountable Human or Agent in the scope of a Task. Human is a
  natural person; Agent is a workload. A Tool without responsibility is not
  an Assignment holder. Existing AUTOMATED_SERVICE mappings require explicit
  compatibility rules.
* Assignment: bounded responsibility linking Task and Participant; records
  parent, scope, state, conditions, and revision.
* Action: concrete execution under an accepted Assignment.
* Interaction Event: append-only question, response, correction, withdrawal
  or other profile-defined event.
* Authority issuer, approver, verifier and executor are separate roles.
  An Actor's proof is not an issuer's grant or an approver's decision.
  Roles can be combined only under explicit trusted policy.

The LLM is not the security principal and MUST NOT determine expected policy,
access signing credentials, or manufacture trusted identity/approval evidence.
A runtime MUST enforce authorization outside the model. Trusted local policy
defines realm, audience, issuer/key usage, expected actor and target, task,
delegation, authorization, and required assurance. Peer input and discovery
metadata MUST NOT create trust roots or overwrite these expectations.

## 3. Threat model and assumptions

The adversary may control a legitimate Actor, present authentic artifacts for
another channel/task/target, inject metadata or model input, replay or relay
messages, race parallel requests or delegation branches, cause crashes or
timeouts, and exploit stale policy or lost execution receipts.

Assume correct cryptography and accepted TLS/appraisal results, trusted
verifier policy, trust anchors and enforced resource boundary. A malicious
trusted issuer, fully compromised verifier, approval client or executor can
invalidate the corresponding guarantee. Availability, semantic correctness,
and prevention of all prompt injection are not promised. Each deployment
declares its trust boundaries, including proxies, providers, storage and
cross-domain evidence sources.

| Threat | Required receiver control |
| --- | --- |
| Channel/attestation diversion | Live channel and accepted appraisal binding |
| Same-host wrong Actor | Independently authorized holder key and workload mapping |
| Tenant/task/target diversion | Exact local D3–D6 checks and actual request digest |
| Privilege escalation | D7 effective permission, deny precedence, parent constraints |
| Approval substitution | Exact descriptor, question/material revision, approver eligibility |
| Replay/concurrency | One-shot attempt and stable operation reservation |
| Delegation overspend | Authoritative cumulative allocation/admission ledger |
| Stale decision or revocation | Re-evaluation at declared admission/effect boundary |
| Confused deputy / TOCTOU | Same canonical operation at verification and execution |
| False success / lost response | Evidence-source distinction and authorized reconciliation |
| Identity or contact leakage | Pairwise references, relay-only reachability, audience limitation |

## 4. Core acceptance

The core D0–D7 checks are inherited from SBAIP-08: accepted channel (D0),
required platform appraisal (D1), binding (D2), intended service/deployment
(D3), Actor (D4), task context (D5), target (D6), effective authorization (D7).
Use the exact definitions and cryptographic constructions in that revision;
do not reinterpret existing repository D0–D6 identifiers.

For operation q and selected profile P, define a receiver-side predicate:

    Admit(q) =
      CoreAccept_P(q)
      AND CoordinationValid_P(q)
      AND DecisionApplicable_P(q)
      AND DelegationValid_P(q)
      AND CurrentPolicyPermits_P(q)
      AND AtomicAdmission_P(q)

Each optional predicate is true only if verifier policy explicitly marks it
not required or its required evidence succeeds. Missing or unsupported
required evidence, Deny, Indeterminate and NotApplicable MUST NOT be treated
as Permit. Human decision outcomes, policy outcomes, response applicability
and execution results are separate types. The verifier returns a scoped
assertion, not a reusable general identity or approval token. Acceptance of
a request is distinct from admission of an effect and from its completion.

The selected binding specifies grant and proof encoding, key roles,
audience, channel exporter, exact grant hash, protocol/endpoint roles,
nonce/attempt IDs, canonical task and target context, replay consistency,
attestation binding, expiry and revocation. Existing SBAIP rules remain
mandatory; a WPT, DPoP proof or message signature does not silently replace
a required live-channel proof. An alternate transport profile must explicitly
define equivalent assurance or a distinct weaker claim.

## 5. Canonical operation and execution boundary

A binding MUST define a typed canonical descriptor covering every input
capable of changing authorization, effect, recipient, returned information
or coordination state. At least: profile, realm, audience, operation ID,
Task/Assignment/parent references when applicable, target, operation,
arguments, relevant state revision and decision references. Derive Actor
identity from verified evidence and authoritative state, not caller fields.

Define encoding, size limits, duplicate and unknown fields, absent/null,
integer units and bounds, ordering, comparison, and mapping to the actual
executor. Reject ambiguous or unsupported semantics. Use exact bytes or
specified deterministic encoding; domain-separate digest types. A binding
MUST use the existing request/context binding to commit to the actual
descriptor. Avoid adding redundant trusted caller-controlled hashes.

Execute the same immutable descriptor that was verified. Recheck
effect-sensitive preconditions at the enforcement boundary. If target
resolution or transformations alter its meaning, re-authorize the actual
operation. Hash equality alone does not prove semantic equivalence between
different parsers. A concrete wire profile MUST supply schemas and
interoperability vectors before claiming interoperable implementation.

## 6. Delegation and cumulative authority

A child grant MUST retain authenticated parent authority, constraints,
audience, downstream confirmation-key mapping and applicable conditions.
Every parent link must be resolved and verified; reject cycles, ambiguous
references and excess depth. Verify the delegator is entitled to delegate
the requested authority. A parent Assignment retains responsibility unless
a separately authorized transition changes it.

Effective child authority is a subset of verified parent authority and local
policy; unsupported predicate-subset evaluation fails closed. Free-text
mission similarity is not proof of attenuation. Time validity is bounded by
all applicable ancestor intervals. Independent downstream key isolation may
be claimed only if accepted evidence establishes it.

When policy includes cumulative count, rate or spend limits, individual
child validity is insufficient. Use either disjoint reserved child allocations
or a shared serializable consumption ledger. Do not double-count allocations
and spending. For every ancestor and applicable period, the sum of outstanding
reservations and committed consumption MUST NOT exceed its limit. Use integer
units and explicit currency, scope and time windows. Charge atomically with
admission using the stable operation ID and digest. No authoritative ledger
means no new budget-bound admission. Unknown effect outcomes retain the
reservation until authorized reconciliation. Release only with evidence
appropriate to the effect type. Token exchange alone cannot establish this
property.

### 6.1 Least privilege and independently checked minimum authority

Attenuation alone is not least privilege. A child or execution grant can be
a strict subset of its parent's authority and still contain unnecessary
permissions. For each operation or bounded delegation, the authority MUST
restrict effective permissions, resources, conditions, duration and uses
to those necessary under trusted task requirements and local policy.
No unnecessary ambient credential or fallback authority may be available to
the executor. If a provider cannot enforce the required boundary, reject
that execution profile or explicitly obtain a new authorized policy; never
silently broaden privileges.

A deployment claiming verified minimum authority MUST declare a trusted,
finite authorization model, including candidate grants, required permissions,
allowed upper bound, implication rules, forbidden combinations, and positive
integer permission costs. Model implied privileges, not only explicitly
selected grants. For candidate grant subset S, let E(S) be the least fixed
point of the union of its permissions under the implication rules. Require
Required ⊆ E(S) ⊆ Allowed, no forbidden combination contained in E(S), and

    S* ∈ argmin { sum(cost(p) for p in E(S)) : S is feasible }.

Candidate proposals may come from an Agent or an untrusted optimizer.
The authority MUST independently verify feasibility, closure, exact cost,
and optimality for the trusted model; it MAY use an independently checked
optimality certificate. Equal-cost feasible optima are acceptable; this
objective minimizes effective permission cost, not grant count. Unknown
references, overflow, incomplete verification, untrusted model changes,
and exhausted work budgets MUST fail closed for the verified-minimum path.
The requester MUST NOT control the model, its costs or required permissions.

An optimum proves only a minimum relative to the declared model and
objective; it cannot prove task correctness or the absence of undeclared
provider privileges. A merely subset-minimal solution, a heuristic solution,
and a globally optimal solution MUST NOT be presented as equivalent.

A prior mandate MUST authorize the Actor, Task, exact action, full problem
digest, validity and whether automatic execution is permitted. Mathematical
optimality is not authorization and MUST NOT waive a required Human decision.
An unset or false AllowAutomatic requires Human handling; this path MUST
NOT issue an automatic execution capability. Bind the verified candidate
and mandate to a short-lived, exact-action capability, and check it against
fresh ASB proof and current policy at execution. Atomically consume the
stable mandate/use identity rather than the reissued capability identity.
Enforce the same effective privileges at the actual resource boundary,
with no broader reachable credential. Reconciliation does not imply
permission to retry.

ASB already contains an experimental bounded implementation:
[finite model and optimizer](least-privilege-v1.md),
[independent portable optimality certificates](least-privilege-certificates.md),
[authenticated execution](least-privilege-execution.md),
[TaskCoord delegation integration](least-privilege-v1.md#taskcoord-integration),
and [bounded S3 adapter](least-privilege-aws.md).
The current model limits include 20 selectable grants and 256 permission
atoms. These are implementation limits, not universal protocol limits.
The existing preview does not establish arbitrary IAM-policy equivalence,
general multi-provider enforcement or production qualification.

## 7. Human coordination and responsibility

Integrate AHI as an optional coordination profile rather than making every
Agent action require a Human. Human or Agent Participants can receive
Assignments; authenticated Actors send operations. A receiver resolves
Participant status and role from a trusted registry, and binds the Actor,
Participant and exact requested transition.

Assignment state: OFFERED, ACCEPTED, DECLINED, RELEASED, REVOKED, FULFILLED.
Action state: ACCEPTED, RUNNING, WAITING, PAUSED, ORPHANED, CANCELING,
INDETERMINATE, SUCCEEDED, FAILED, CANCELED. These names preserve the existing
repository vocabulary; a concrete binding defines allowed transitions,
authorized roles, revision/lease rules and mappings to its task protocol.
An accepted Assignment does not prove an Action started; a canceled
Assignment or cancellation request does not prove an external effect stopped.
A Task dependency is not delegation; require authenticated satisfaction
evidence. Unknown targets or possible external progress preclude claiming
global deadlock from local observations alone.

Interactions are append-only within their retention and privacy policy.
QUESTION references Task, Assignment, reviewed material/version, audience
and response scope. RESPONSE references the question and reviewed material;
INTERIM and FINAL describe response assertions, not execution states.
CORRECTION and WITHDRAWAL reference prior events and do not overwrite history.
A response used for an effect MUST be applicable to the exact question,
materials, scope, conditions, validity and current history revision.
A concurrent withdrawal or correction before admission invalidates affected
pending authorization unless separately resolved by authorized policy.
Material changes outside the approved scope require clarification or a new
decision. Record the assessing authority and revision. Distinguish advice,
responsibility, authentication, authorization and approval.

A pause, resume, cancel, takeover or execution-changing correction is a new
bound operation. Reconnection and handoff MUST use fresh proof and check
current authority and Assignment. Credential expiry alone does not prove
a running external effect stopped. Lease expiry alone is not proof of no
effect. Recovery of old results is separately authorized.

Humans are excluded from Agent discovery. Human matching requires scoped
consent, pairwise opaque references, expiry and separate approval of contact;
return relay reachability rather than direct contact details. Recheck
consent, Participant status and revocation on use. Public contact information
does not imply permission to index or solicit.

## 8. Human evidence and exact decisions

Preserve the distinct existing assurance categories:
1. gateway-asserted-for-human: verified gateway Actor with authorized
   attribution; no independent Human authentication or exact approval.
2. authenticated-human-evidence: independently verified Human authentication
   artifact; not necessarily transaction-specific confirmation.
3. human-held-key-exact-request: a concrete enrolled-key profile binds the
   Human decision to the exact operation and verifier challenge.

The verifier derives the evidence class from validated artifacts, never
from a caller-controlled label. Where exact approval is required, define
a decision record binding the canonical operation digest, realm, audience,
approver, eligibility authority, decision ID, decision type, issue/expiry,
challenge, and relevant policy/material revision. Positive approval is
required; decline, not-applicable and undetermined never authorize the
effect. Standing mandates are distinct from per-operation confirmation and
must define bounded effects, conditions and cumulative limits. A prior login,
delivery acknowledgment, gateway attribution, or silence is not approval.

### 8.1 Independent device confirmation (candidate binding requirements)

An independent Human device can use its own authenticated channel rather
than share the Agent's TLS exporter. Both channels MUST converge at the
verifier on the same operation and decision transcript.

* Verifier creates a pending operation and unpredictable single-use challenge
  (at least 128 bits from a CSPRNG), with bounded expiry.
* A QR reference locates the pending operation; it MUST NOT carry bearer
  approval or reusable credentials. The device selects a trusted origin
  independently of untrusted QR content.
* The approval service retrieves the immutable descriptor from the verifier,
  displays all decision-sensitive fields and authenticated initiator, and
  collects an explicit decision. A UI incapable of faithfully displaying
  the operation MUST NOT offer approval.
* A concrete WebAuthn profile binds its server challenge to the pending
  operation and selected decision, validates RP ID, origin, challenge,
  credential mapping, required user-verification and replay rules. WebAuthn
  authentication alone does not prove what text the Human saw; the trusted
  approval UI and its binding are separate assumptions. Do not claim secure
  display or legal consent without evidence.
* Approval authority creates or supplies independently verifiable evidence
  for that exact operation; the resource verifier checks its issuer,
  applicability, eligibility, and freshness. In an OAuth composition,
  use the decision as input to issuance/step-up authorization, not as an
  unvalidated local replacement for a required access grant.
* Reject expired or consumed challenges, different request digests,
  cross-realm joins, untrusted origins, mismatched approvers and material
  changes. A fresh Agent connection is permitted only by an explicit
  continuation rule and fresh channel-bound proof.

This profile is not an OAuth Device Authorization Grant replacement or a
claim that QR codes prevent phishing. CIBA, WebAuthn or other existing
mechanisms can supply components, subject to the binding requirements.

## 9. Freshness, execution, failure and recovery

Record immutable operation identity separately from authentication attempt
identity. A fresh proof cannot authorize a different digest under the same
operation identity. The scoped assertion expires at the earliest applicable
trusted limit; replay retention MUST cover the entire period in which a
replayed artifact could be accepted, even after assertion expiry.

For new mutations, serialize relevant revision, decision validity, revocation
snapshot, replay use, budget reservation, operation record and transactional
outbox within the declared consistency domain. If the required consistency
or policy freshness is unavailable, fail closed for new admissions.
Specify the maximum permitted age of each authority/revocation source and
how a revocation signal fences subsequent admissions. Do not imply
instantaneous global revocation in a partitioned deployment.

A successful local commit is not evidence that an external effect occurred.
External effects require an executor contract: stable idempotency key or
equivalent effect deduplication, authoritative lookup, fencing where relevant,
and documented failure handling. Recheck eligibility at the last enforceable
boundary according to the effect contract. If authority changes after an
irreversible effect began, stop future admissions and reconcile; do not
promise rollback. Distinguish admitted, dispatched, externally confirmed,
and unresolved outcomes. Do not retry an unresolved non-idempotent effect
without authoritative reconciliation. Recovery lookup requires fresh
authorization for the specific original operation and result. A reused
operation ID with a changed digest MUST be rejected. Never infer success
from a replay record or an Actor's self-report.

## 10. Audit, privacy and observability

Record scoped authenticated Actor, accountable Participant where permitted,
issuer/authority references, task/target, canonical operation reference,
policy revision, decision/evidence class, admission result, relevant state
revision, time, and execution evidence or unresolved status. Separate
self-reported success from authenticated executor receipts and independent
resource observation. Tamper evidence detects modifications within its
trust model; does not prove truthful source content or prevent omission
without an external anchoring/completeness mechanism. Document these limits.

Minimize disclosure, use audience/realm-scoped identifiers and retention
controls, restrict audit access, and do not log full tokens, private contact
data, prompts or secrets by default. Hashes of predictable sensitive values
are not anonymous. Use scoped opaque or keyed references where appropriate
without changing mandatory binding digests. Diagnostic output uses stable
reason categories, not raw attacker-supplied or private policy contents.
Security inputs and accepted assertions MUST NOT be reused outside their
original binding and lifetime.

## 11. AIMS-01 composition and comparison

AIMS is a WIMSE working-group architecture that assembles existing mechanisms.
This integrated profile is an individual verifier-side proposal specifying
receiver behavior; it is not an alternative credential lifecycle system.

| AIMS-01 | Integrated profile |
| --- | --- |
| Sections 6–8: identifiers, credentials, posture/provisioning | Reuse WIMSE/SPIFFE and appraisal sources; require local Actor mapping and evidence for the interaction |
| 9.1–9.3: mTLS, WPT, HTTP signatures and streams | Specify exact channel/operation and grant linkage, explicit proxy boundary, stream-operation binding, replay and required-mode rejection |
| 10.1–10.7: mission, OAuth, policy, transaction and cross-domain tokens | Receiver-local expected context, D3–D7 checks, retained parent conditions, typed cumulative authority |
| Least privilege within §10 authorization architecture | Explicit effective-permission optimization, independently verified optimum, exact-action mandate and enforcement; minimum is relative to a trusted model |
| 10.8: Human confirmation and CIBA | Independent evidence, applicable decision, exact operation, multi-stage assignment/response/correction, and optional device channel |
| 10.9–10.11: tools, privacy, discovery | Bind actual effect boundary and target; trust-constrained discovery; scoped disclosure |
| 11–13: remediation, audit, policy, compliance | Specify admission/revocation ordering, operation recovery, evidence source and deployment consistency |
| 14: inherited security considerations | Explicit compositional adversary model, negative acceptance cases, and declared non-guarantees |

AIMS already addresses context preservation, message proof, attenuation,
revocation, and authorization after Human confirmation. The delta is an
explicit acceptance and effect contract, not the absence of these concerns
in AIMS. AIMS §10.8 explicitly identifies mid-execution out-of-band
confirmation as a design gap. ASB can supply a profile for that gap without
replacing OAuth, CIBA, WIMSE, SSF or existing Task protocols.

### 11.1 Technical advantages and evidence

ASB advances beyond the guidance in AIMS-01 in the specificity and
verifiability of the receiving-side security contract. This is a comparison
of published specification coverage and recorded ASB evidence, not a claim
that every AIMS-compatible deployment is less secure. AIMS is an
informational architecture and can incorporate these controls.

| Claim | AIMS-01 boundary | ASB advantage | Evidence / maturity |
| --- | --- | --- | --- |
| ADV-01 Context integrity | Sections 9, 10.1, 10.6 describe authentication, mission and transaction context | Explicit local D0-D7 acceptance, exact grant/request/session binding, separation of expected and observed values | [Stable v1 SSOT](SSOT.md), [v2 profile](draft06-a2a-profile.md), [negative evidence](live-red-team-report.md); v2 is experimental |
| ADV-02 Verified least privilege | Sections 10.1 and 10.10 leave mission-to-authorization derivation outside scope and recommend requesting minimal scopes | Explicit optimization of effective authority including implication closure; independent optimality verification and proof checker | [Finite implementation](least-privilege-v1.md), [certificate checker](least-privilege-certificates.md); model-relative only |
| ADV-03 Enforced minimum authority | Sections 10.2–10.7 describe delegation/downscoping and token exchange | Trusted prior mandate, exact-action short-lived capability, single-use admission and restricted executor | [Authenticated execution](least-privilege-execution.md); [recorded AWS reference qualification](s3-release-qualification.md), bounded S3 read only |
| ADV-04 Human participation | Section 10.8 identifies an execution-stage out-of-band confirmation gap | Participant/Actor separation, assignment lifecycle, interaction history, explicit assurance classes and decision applicability | [Human ingress](asb-taskcoord-human-request-binding-v1.md) implements gateway attribution; independent device exact confirmation is proposed |
| ADV-05 Cumulative delegation | Section 10.6 describes non-expanding scope along token exchanges | Concurrent aggregate resource limits across sibling delegations, authoritative reservation and uncertainty accounting | Proposed integrated requirement, not general implemented ledger claim |
| ADV-06 Effect integrity | Sections 11–13 discuss observability, policy and compliance, leaving detailed deployment criteria open | Stable operation identity, durable admission, explicit uncertain outcomes, authenticated recovery and external evidence boundary | [Existing bounded execution](least-privilege-execution.md), [development status](development-status.md); distributed generalization proposed |
| ADV-07 Assurance transparency | Section 14 inherits the security considerations of component standards | Explicit composition threat model, negative test anchors, profile-specific non-guarantees and evidence levels | [Existing red-team record](live-red-team-report.md), integrated conformance expansion proposed |

The strongest established advantage is the implemented, independently
checkable minimum-authority mechanism coupled to authenticated execution,
not a claim of solving the natural-language mission-to-permission problem.
AIMS §10.1 leaves that translation outside scope; ASB likewise requires
trusted task requirements and models rather than claiming to infer them
correctly from arbitrary prompts.

### 11.2 Recorded execution evidence

The [Linux S3 qualification record](s3-release-qualification.md) documents
actual AWS OIDC/STS, permitted object reads and outside-object denial
([run 36246640700](https://github.com/ToppyMicroServices/agents-secure-binding/actions/runs/36246640700)),
mTLS/ASB with recovery evidence
([run 36287447802](https://github.com/ToppyMicroServices/agents-secure-binding/actions/runs/36287447802)),
92 reads during a roughly 45-minute operational fixture
([run 36437065955](https://github.com/ToppyMicroServices/agents-secure-binding/actions/runs/36437065955)),
and successful natural credential expiry and renewal under systemd
([run 36711947746](https://github.com/ToppyMicroServices/agents-secure-binding/actions/runs/36711947746)).
The last run records 338 regression cases including subtests under the race
detector and 32 offline evidence checks. These are historical reported
results tied to the identified source revisions and binaries. They do not
qualify this integrated candidate, general IAM, or other providers.
The [dedicated CI](../.github/workflows/leastprivilege.yaml) exercises the
optimizer, authorization, recovery and proof generator/checker.

### 11.3 Publication claim

Suggested abstract claim: ASB provides a more prescriptive and independently
testable security profile than the architectural guidance in AIMS-01 for
context-bound acceptance, verified minimum authority, and accountable
Agent-Human execution. It provides implemented evidence for bounded
least-privilege execution and specifies additional protections for
coordination and cumulative delegation that require further evaluation.

Do not assert empirical superiority from specification detail or historical
ASB-only tests. AIMS does not prohibit more restrictive enforcement.
A sufficiently strengthened AIMS-based deployment may satisfy the same
invariants; that is a valid outcome and supports interoperability.

## 12. Conformance and evaluation plan

Each implementation declares selected profile/version, supported topology,
Human evidence classes, operations, canonical schema, delegation model,
consistency domain, dependencies, and unsupported claims. Separate
specification, implemented, regression-tested, independently interoperable
and deployment-qualified status. No claim is inherited from an older commit.

| ID | Test | Required result |
| --- | --- | --- |
| IA-01 | Valid proof for another channel or task | Reject |
| IA-02 | Same endpoint, different actual resource/tenant/operation | Reject |
| IA-03 | Valid gateway proof with missing required Human evidence | Reject |
| IA-04 | Same Human decision, changed recipient/amount/material | Reject or require new decision |
| IA-05 | Correction or withdrawal races admission | Serialize; no admission on invalidated decision |
| IA-06 | Two children concurrently exceed shared parent budget | At most permitted total admitted |
| IA-07 | Child removes inherited obligation | Reject |
| IA-08 | Approval device challenge substituted across pending operations | Reject |
| IA-09 | Revoked grant or stale policy source at admission | Reject |
| IA-10 | Replayed attempt; fresh proof with same operation/digest | Reject replay; recover only as authorized |
| IA-11 | Same operation ID with changed digest | Reject |
| IA-12 | Crash after external effect but before receipt | Unresolved; no blind retry |
| IA-13 | Cancellation or lease loss without executor evidence | Do not claim stopped/no-effect |
| IA-14 | Dependency unknown or external response possible | Do not declare global deadlock |
| IA-15 | Self-reported success lacking required independent evidence | Do not elevate assurance |
| IA-16 | Cross-realm contact lookup / revoked consent | Reject or disclose nothing |
| IA-17 | Positive bounded operation, valid approval, current policy | Admit; report outcome only after evidence |
| IA-18 | Valid core-only operation where Human evidence is not required | Admit without fabricated Human claim |
| IA-19 | Unknown critical extension or silent downgrade | Reject |
| IA-20 | Parser mismatch, integer overflow or default ambiguity | Reject |
| IA-21 | Feasible but higher-cost permission set | Reject verified-minimum claim |
| IA-22 | Implied forbidden privilege despite apparently safe grants | Reject |
| IA-23 | Optimal candidate without automatic mandate or required Human decision | No automatic execution |
| IA-24 | Tampered model, incomplete certificate or verifier timeout | Reject verified-minimum path |
| IA-25 | Reissued capability for already consumed single-use mandate | No second effect |
| IA-26 | Executor has wider reachable authority than verified minimum | Reject qualification; no silent fallback |

Use mutation-based negative cases derived from accepted controls, independent
canonicalization vectors, property testing, concurrency/partition/crash
tests and a second implementation. Model-check replay/admission, revocation
and delegation budgets with explicit consistency assumptions; results are
not cryptographic or deployment proofs. Compare baseline OAuth/WPT,
AIMS-mechanism composition and ASB using the same policy, threat model,
workload and evaluator. Measure unauthorized effects, false rejection,
recovery correctness, latency, throughput and disclosure. Do not interpret
an architecture document as an executable baseline; document each concrete
baseline implementation and its enabled protections.

## 13. Migration and next draft

Keep the stable v1 acceptance API and existing v2 experimental wire formats.
Integrate the public AHI model into the next candidate SBAIP revision as an
optional section/profile; preserve AHI scope and references to A2A, MCP,
WS-HumanTask, ROS 2 Actions and W3C PROV. A future IETF submission should
retain the current draft name and credit both prior drafts; after author
review, the AHI draft can point to the integrated successor rather than
maintain conflicting requirements. No submission, withdrawal, version bump
or release is performed by this candidate.

Before promotion: cross-check all requirements against both source drafts,
select the exact concrete Human binding, assign stable identifiers and
encoding vectors, map requirements to code and tests, validate independently,
review backwards compatibility and run existing security gates. Existing
gateway-asserted Human ingress is not upgraded by this document alone.

## References

* draft-ietf-wimse-aims-01, 2026-11-02.
* draft-okutomi-session-bound-agent-identity-08, 2026-11-28.
* draft-okutomi-agent-human-interaction-01, 2026-11-01.
* RFC 8446 (TLS 1.3), RFC 9261 (Exported Authenticators), RFC 9266
  (Channel Bindings), RFC 9334 (RATS), RFC 9421 (HTTP Message Signatures),
  RFC 9700 (OAuth Security BCP), RFC 9396 (RAR), RFC 8693 (Token Exchange).
* OpenID Connect CIBA Core 1.0; W3C Web Authentication.
* [Repository Human binding](asb-taskcoord-human-request-binding-v1.md);
  [experimental A2A binding](draft06-a2a-profile.md);
  [red-team evidence](live-red-team-report.md).
