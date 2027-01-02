# ASB and the December 2026 Internet-Drafts

The [SSOT](SSOT.md) defines repository behavior. The initial comparison
dates from 18 December 2026. On 25 December we rechecked the public
revisions and XML hashes below and compared the [inference profiles](#inference-and-session-continuity)
with the local SBAIP-10 proposal.

The [supported API](API_COMPATIBILITY.md) preserves the Direct-Agent v1 wire
profile across the Go module migration to `/v2`. [`draft06-v2`](draft06-a2a-profile.md)
remains an experimental profile name. Neither profile claims full conformance
to these drafts.

See the [local -10 proposal](../drafts/README.md) for suggested changes to the public text and the corresponding model checks. The [Go verification notes](../drafts/GO_CONFORMANCE.md) cover the opt-in draft-10 profiles and all 44 rejection cases.

## Which text to use

[SBAIP-09](https://datatracker.ietf.org/doc/html/draft-okutomi-session-bound-agent-identity-09) and [Agent-Human Interaction-02](https://datatracker.ietf.org/doc/html/draft-okutomi-agent-human-interaction-02)
were published on 13 December 2026 as individual Internet-Drafts with intended
status Informational. They expire on 16 June 2027. They carry no product
certification or IETF consensus.

| Document | SHA-256 of the exact XML bytes |
| --- | --- |
| [Public SBAIP-09](https://www.ietf.org/archive/id/draft-okutomi-session-bound-agent-identity-09.xml) | `623466a8c0a4843b35750fa74110232dc005025e477d74f7f45286489e22b888` |
| [Public Human-02](https://www.ietf.org/archive/id/draft-okutomi-agent-human-interaction-02.xml) | `a11f5a1647c8c3ba6bf351b89831d762c25170a3cc84511203c2f1321c632024` |
| [Earlier proposal in PR #109](https://github.com/ToppyMicroServices/agents-secure-binding/blob/f7f691d0859db9771ef1fe4d8fd79f862a9b3628/drafts/draft-okutomi-session-bound-agent-identity-09.xml) | `6f6ca5d935f470bceba9bef220423a427b0f6378a29774fb61a2ffbf6bf749b5` |

The proposal and public SBAIP document share a revision number. The
[Tamarin note](../formal/tamarin/README.md) refers to the proposal. Use
the document link alongside each section number or test ID.

| Earlier repository proposal | Public text and remaining ASB work |
| --- | --- |
| Section 18, exact operation | Public SBAIP Section 18 covers topologies. See [SBAIP Section 20](https://datatracker.ietf.org/doc/html/draft-okutomi-session-bound-agent-identity-09#section-20) and [Human Section 6](https://datatracker.ietf.org/doc/html/draft-okutomi-agent-human-interaction-02#section-6) for operation identity and recovery. |
| Section 20, minimum authority | Public [Sections 6 and 15](https://datatracker.ietf.org/doc/html/draft-okutomi-session-bound-agent-identity-09#section-15) separate the target and effective authorization. ASB's least-privilege execution Preview has additional application-specific obligations. |
| Sections 21–22, Human | Use the separate Human-02 draft. [Section 9](https://datatracker.ietf.org/doc/html/draft-okutomi-agent-human-interaction-02#section-9) reports experiments on [6e6acd55](https://github.com/ToppyMicroServices/agents-secure-binding/commit/6e6acd55f3ae6f2b41a9cfb724ca5bdb60e70e83) with explicit limits. |
| Sections 24–25, telemetry and admission | Public [Section 19](https://datatracker.ietf.org/doc/html/draft-okutomi-session-bound-agent-identity-09#section-19) covers privacy and logging. Section 20 covers caching, replay and recovery. [O08 and O09](o08-o09-application-evidence.md) have executable checks for a synthetic application boundary and the Linux S3 Preview. External effects, site access controls and forwarding still need deployment evidence. |
| Appendix B, 24 C, 9 O, 9 H and 6 M checks | Public [Appendix B](https://datatracker.ietf.org/doc/html/draft-okutomi-session-bound-agent-identity-09#appendix-B) instead gives a non-normative context vector. The 48 identifiers belong to the earlier proposal. The M01–M06 cases address verified minimum authority. Public §15.2 lists 31 rejection cases for supported features. |

## Public SBAIP-09 comparison

- [Sections 5–6](https://datatracker.ietf.org/doc/html/draft-okutomi-session-bound-agent-identity-09#section-5) require a named binding profile.
  ASB v1 uses D0–D6. Public D6 checks the resource and operation. D7 checks
  what the grant and local policy both permit. Keep these observations separate
  in a mapping, even when a verifier groups diagnostics. Section 15 permits
  an explicit grant/proof version pair such as a v1 grant and a v2 proof.
- [Section 7](https://datatracker.ietf.org/doc/html/draft-okutomi-session-bound-agent-identity-09#section-7) defines a scoped assertion with profile,
  channel, actor, authority, interaction, replay confirmation, effective
  authorization and one overall expiry. Supporting evidence may be separate.
  The [v1 projection](../pkg/production/profile.go) exposes individual expiry
  fields. An application would need to map the remaining values and the
  aggregate deadline. [Experimental V2](../pkg/atls/identitypolicy/accepted_assertion_v2.go)
  explicitly separates assertion expiry from replay retention.
- [Section 13.2](https://datatracker.ietf.org/doc/html/draft-okutomi-session-bound-agent-identity-09#section-13.2) specifies the nine-field
  `SBAIP-CONTEXT-v2` encoding. Both [v1 constructions](../interop/direct-v1/README.md)
  have different preimages. The [V2 vector](../interop/draft06-v2/appendix-b-context.json)
  reproduces the 361 octets and all four hashes from public Appendix B.
  Its context SHA-256 is
  `5e667cbd7d74e96d89a0cb346a68e4879da4d0335ae9a751fbb5ce9f8df1e1df`.
  The supplied SPKI and exporter outputs are synthetic.
- The same section requires unregistered private labels to begin with the
  ASCII prefix `EXPERIMENTAL`. Neither v1 `Attestation` nor the example's
  `EXPORTER-Agents-Secure-Binding-A2A-v2` appeared in the
  [IANA TLS Exporter Labels registry](https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml#exporter-labels)
  on 18 December 2026. Neither begins with that prefix. Preserve existing
  labels for compatibility. A future interoperable profile needs appropriate
  registration or a separately versioned private label, without fallback.
- [Sections 15–16](https://datatracker.ietf.org/doc/html/draft-okutomi-session-bound-agent-identity-09#section-16) reserve the nonce in a verifier or
  audience namespace, independent of other fields. The mark survives late
  rejection and must cover the last applicable assertion, proof, challenge
  or nonce expiry. V1 reserves a tuple. The production deadline covers the
  joint validity of grant and proof with skew. Experimental V2 reserves
  audience plus nonce through the later of proof and challenge expiry.
  Any extra nonce lifetime must also be accounted for in a draft mapping.
- [Section 20](https://datatracker.ietf.org/doc/html/draft-okutomi-session-bound-agent-identity-09#section-20) recommends strongly consistent replay
  commit for shared one-shot or non-idempotent use. Enforce the configured
  consistency requirement. [Replica acknowledgements](redis-failover-runbook.md)
  alone cannot guarantee arbitrary failover durability. For operations in
  scope, use a fresh proof and nonce for each attempt with the same scoped
  operation identifier and request digest. Enforce at most one start for
  a non-idempotent operation and reconcile uncertain effects. A replay mark
  alone cannot establish the outcome.

## Inference and session continuity

The section numbers here apply to both [public SBAIP-09](https://datatracker.ietf.org/doc/html/draft-okutomi-session-bound-agent-identity-09)
and the [unpublished SBAIP-10 proposal](../drafts/draft-okutomi-session-bound-agent-identity-10.xml)
unless a revision is named. The optional ASB profiles below preserve
Direct-Agent v1's wire format, exporter construction and replay rules.
Selecting any of them leaves the §13.2 interoperability differences above
in place.

### What the verifier accepts and where inference runs

[§2](https://datatracker.ietf.org/doc/html/draft-okutomi-session-bound-agent-identity-09#section-2)
defines context diversion as accepting evidence from one interaction as
authority for another. In [§6](https://datatracker.ietf.org/doc/html/draft-okutomi-session-bound-agent-identity-09#section-6),
D1 checks the appraisal, D2 binds evidence to the channel, D6 identifies
the requested resource or operation and D7 checks effective authorization.
Identifying the requested operation does not identify the GPU that runs it.

Both revisions already require operation-bound appraisal **when policy
constrains model state**. [§14](https://datatracker.ietf.org/doc/html/draft-okutomi-session-bound-agent-identity-09#section-14)
covers the approved starting state and update rules throughout the run.
A later operation relying on a prediction must link it to its producing
run and check the state and updates. A checkpoint digest alone cannot
establish this. Neither revision prescribes a CPU TEE, NVIDIA CC or a
particular device protocol.

The local -10 proposal cites two examples in §9. The [RATS device
assignment draft](https://datatracker.ietf.org/doc/html/draft-ietf-rats-eat-da-01)
describes evidence about a device assigned to a trusted VM. The [inference
binding draft](https://datatracker.ietf.org/doc/html/draft-elekula-rats-ai-inference-binding-00)
discusses evidence linking a request to execution and the delivered result.
These are informative references. ASB does not require either format.

The [ASB controller](composite-attestation.md) makes two distinct checks.

1. [SSOT §11.2](SSOT.md#112-supported-direct-agent-v1-production-binding)
   supplies the production v1 binding. The server checks the **caller**
   by verifying the proof and attestation for the live mTLS channel and
   exact request.
2. [SSOT §11.3](SSOT.md#113-optional-composite-attestation-profile)
   adds a **serving-side** check. The controller binds its endpoint key
   and the inference request to signed CPU and GPU appraisals. It compares
   the authenticated link peer with the appraised GPU and checks the live
   worker, model and CUDA context at input, submission and output. Even two
   genuine reports for one request cannot establish this link on their own.

The controller runs a fixed configuration. Its fresh worker generation
cannot substitute for §14's independent approval counter when rollback
protection is required. The separate experimental [draft-10 evidence adapter](../pkg/production/draft10_evidence.go)
checks invocation, later prediction use and approval generation. The
[§15.2 rejection tests](../drafts/GO_CONFORMANCE.md#what-each-case-exercises)
for cases 11–14 and the [ASB execution models](../formal/MODEL_MAP.md#composite-attestation)
test different obligations. The draft cases reject missing channel or
model evidence. The ASB models also check the selected path at use.
Neither qualifies a physical GPU path.

### What can survive a reconnect

[§16](https://datatracker.ietf.org/doc/html/draft-okutomi-session-bound-agent-identity-09#section-16)
allows a logical application session to span channels when the profile
supports continuation. Reconnection or TLS resumption creates a new
channel. Authenticate and rebind the session state, require a fresh proof
and decision, and use the earlier of the old and new assertion expiries.
Changing the task, target or delegation requires separate authorization.
The rejection test for a continuation token without a fresh channel
binding is §15.2 case 20 in -09 and case 21 in -10.

If an address change preserves the connection, §16 still requires a
profile supporting migration to detect it and complete a fresh decision
with a new nonce and proof on that channel before reusing an assertion.

[§20](https://datatracker.ietf.org/doc/html/draft-okutomi-session-bound-agent-identity-09#section-20)
prohibits reusing acceptance evidence for a later request or channel.
It does not define a model's KV tensor lifecycle. Local -10 adds one
sentence in §21. Session binding alone cannot guarantee KV erasure at
session end or authorize reuse on a new channel.

The two KV references in §21 describe separate decisions.

- [Das, tensor memory §10](https://datatracker.ietf.org/doc/html/draft-das-cross-tenant-tensor-memory-00#section-10)
  ties cleanup evidence to the allocation generation. Its
  [§11.1 admission table](https://datatracker.ietf.org/doc/html/draft-das-cross-tenant-tensor-memory-00#section-11.1)
  allows reuse across sessions within a tenant only with compatible
  context and a session-transfer grant. A matching prefix is insufficient.
- [Das, inference state transfer §5.2](https://datatracker.ietf.org/doc/html/draft-das-inference-state-transfer-manifest-00#section-5.2)
  separates compatibility for direct KV import from [§9.1 authorization to
  inject the state](https://datatracker.ietf.org/doc/html/draft-das-inference-state-transfer-manifest-00#section-9.1)
  for one operation at the chosen runtime.

ASB's [optional KV profile](SSOT.md#181-optional-session-bound-inference-kv-cache)
chooses a stricter boundary. KV-02 creates a fresh partition on reconnect.
KV-03 through KV-05 require fresh authorization, a fixed retention ceiling
and invalidation and cleanup. CA-05 requires both checks on the same
target when both profiles apply. Continuing a task conveys neither a KV
transfer grant nor an execution permit. The single-use CUDA worker has no
cross-request KV reuse.

The separate [ASB reconnect profile](SSOT.md#182-optional-kv-handoff-on-reconnect)
allows one change of ownership on the same backend if local policy
selected it before the fill. It preserves the original deadline and
requires a fresh decision for the handoff and another for inference.
It cannot upgrade a strict entry or transfer output from an old request.
This optional contract has a [Quint model](../formal/MODEL_MAP.md#conditional-kv-handoff).
No current ASB launcher implements it.

The [KV and composite Tamarin theories](../formal/MODEL_MAP.md#session-bound-inference-kv-cache)
check the profiles separately. A confirmed purge depends on a trusted
backend destruction event. The theories do not establish physical erasure,
cross-session transfer or the combined enforcement of CA-05.

## Reproducible evidence

Run these from the repository root with the documented toolchains.

```sh
sh interop/direct-v1/check-releases.sh
python3 interop/draft06-v2/verify_context_vector.py interop/draft06-v2/appendix-b-context.json
python3 interop/draft06-v2/verify_wire_fixture.py examples/a2a-multiprocess/testdata/draft06-v2-wire.json
```

These local checks cover fixed vectors and selected verifier behavior.
[Formal checks](../formal/MODEL_MAP.md) have their own assumptions.
Interoperability with another vendor, a live provider, fleet-wide key
disablement, and production Human or S3 deployment remain outside this evidence.
