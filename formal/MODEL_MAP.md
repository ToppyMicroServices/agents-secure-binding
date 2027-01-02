# Model-to-implementation map

This map is traceability evidence. It is not a machine-checked proof that the
Go implementation refines these models.

## Core binding acceptance

| Model term | Current implementation surface |
| --- | --- |
| `grant_payload`, `grant_issued` | `clients.VerifyIdentityGrantJWT` produces an authenticated `identitypolicy.VerifiedGrant` from locally accepted issuer, audience, method, and key policy |
| `binding_payload`, `agent_bound` | `clients.VerifySessionBindingJWT` produces an authenticated `identitypolicy.VerifiedSessionBindingStatement` |
| Grant-to-holder authorization | `identitypolicy.ValidateSessionBindingStatement` checks grant hash, audience, confirmation or authorized endpoint key, signer separation, and lifetime |
| Exporter, request context, and attestation binder | `identitypolicy.Binding`; `atls.IdentityBindingFromConnectionState` derives accepted-session values |
| Exact local semantic policy | `identitypolicy.Policy.ValidateAssertion` compares verified observed values with verifier-local expected values |
| One-shot nonce use | `identitypolicy.MarkSessionBindingUsed` and the caller-supplied `identitypolicy.ReplayCache` |
| `accepted` | Successful `clients.VerifySessionIdentityJWT`, after grant and session-proof verification, local policy comparison, and replay marking |

The ProVerif model idealizes signatures, hashing, and fresh session inputs. It
does not model the JWT parser, Go error paths, certificate validation, replay
store failure, time arithmetic, or the concrete TLS exporter implementation.

## V1 byte and replay boundaries

The [SSOT](../docs/SSOT.md) reference construction (Section 11) and
production construction (Section 11.2) use the same v1 token types.
ProVerif treats their context and exporter as symbolic terms. Neither that
model nor Tamarin establishes the octet encoding. The
[fixed Go tests](../interop/direct-v1/README.md) separately observe the
compact JWS digest, both contexts, signed values, projection, exact
reservation and rejection of a duplicate (SP-01, SP-03, SP-04 and SP-07).
`TestV1ExporterFromPeer` observes the production TLS exporter independently.
Production uses a tuple with no exporter component in the store key, even
though the proof must match the current exporter. The reference helper
includes that component. Neither v1 tuple is the V2 nonce reservation.

## Observations shared with the models

The [V2 TLS test](../pkg/atls/sbaipv2/exporter_test.go) compares the two
endpoints on one TLS 1.3 connection with seven synthetic contexts and a
test-only label. It complements the two-task witness in Tamarin. The
[trust tests](../pkg/production/acceptance_trust_test.go) include
`TestManagerNoticeAfterOwnRead` for both production profiles. The Agent
snapshot delivers the Manager notice after the Manager refresh. The
in-flight call completes, the next check sees the disabled key and the
original replay mark survives restoration of trust.

## Direct V2 acceptance

[SSOT](../docs/SSOT.md) defines the acceptance order. The experimental
[draft06-v2 profile](../docs/draft06-a2a-profile.md#verification-and-replay-order)
defines the replay key for this comparison. It uses a single audience and
verifier nonce even when proof identifiers change. The legacy helper above
uses a different key. The Tamarin namespace abstracts the verifier audience.
The checks below cover the direct binding and local policy aspects of SP-01
and SP-02 and the one-shot nonce case of SP-03. They assume the key separation
in SP-07. They do not test a gateway or cover the full profile.

| Requirement | Model check | Go observation |
| --- | --- | --- |
| §§10, 12 steps 1–12, 22. Check the authenticated proof and local context first | Tamarin `acceptance_has_exact_provenance` and Quint `checkedBeforeWrite` | `VerifySessionIdentityJWTV2` checks grant, binding, selected attestation and policy. `RetryAfterFailure` rejects a local task mismatch and then accepts the same proof with matching policy. |
| §§12 step 13, 17, 22. Commit atomically before returning identity | Tamarin single-commit and single-use lemmas, Quint `singleUse` and `committedBeforeReturn` | `ConcurrentCommit` holds both calls at the cache, checks exactly one accepted result and checks the subsequent duplicate. |
| §12 step 13. Reject when replay protection is unavailable | Quint `unavailableRetryTest` and `lostReplyTest` | `RetryAfterFailure` observes no identity on either error. A retry distinguishes an absent mark from a stored mark with a lost reply. |
| §§12 step 11, 22. Return only a fresh assertion | Quint `noLateReservation` and `noLateReturn` | `CommitExpiry` tests the clock checks around `CommitPreparedAssertionV2` and probes the cache while the longer challenge retention window remains open. |

The [Go tests](../pkg/clients/identity_jwt_v2_replay_test.go) share the prefix
`TestVerifySessionIdentityJWTV2`. They use local signed fixtures, a synthetic
attestation result and the in-process `MemoryReplayCache`. The lost reply
represents uncertainty about an actual insert. No store rollback, durable
restart, multi-replica agreement or application effect is assumed.

## Production Direct-Agent v1

[SSOT §§12, 16, 17, 22 and 25](../docs/SSOT.md) and the
[production profiles](../docs/production-deployment-profile.md) define
the supported path. The replay key covers the profile, grant hash,
audience, request context and nonce. The models assume distinct keys per
role. A verifier learns of disablement only through its configured sources.

| Requirement | Model evidence | Independent Go observation |
| --- | --- | --- |
| SP-03, one shared mark and fail-closed storage | [Quint](quint/README.md#distributed-replay) checks confirmation, interrupted waits and conditional single use. [Tamarin](tamarin/README.md#production-key-exposure) requires a confirmed copy before return. | [Redis tests](../pkg/production/redis_test.go) observe TLS commands, one winner out of 20, the returned identity for thresholds 0/1/2, and duplicate rejection by a fresh cache after a lost or short reply. |
| §17, retention during the accepted lifetime | Quint fixes the retention interval. Arithmetic is checked separately. | `TestRedisSetNXStoreRoundsReplayTTLUp` reads the actual `PX` argument. `TestProductionInitialFreshnessUsesEachAuthoritySkew` checks the chosen deadline. `TestProfileReplaySurvivesAttestationRefresh` checks renewal. |
| §12 step 14, §§16–17 and SP-07, trust changes and role separation | Tamarin checks conditional signature provenance for Manager, Agent and attester. Quint `readBeforeReturn` and `noClearAfterDisable` place the cutoff at the Manager read. Its `noticeAfterReadTest` and Tamarin’s `notice_after_own_read` allow a later return. | [Trust tests](../pkg/production/acceptance_trust_test.go) switch source state after the mark, check the identity and error, then retry after restoring trust. Cases include disablement, overlap, replacement, revoked token ID, source outage and unchanged trust. |
| SP-01, attested result and final freshness | Tamarin requires appraisal in the selected profile. | The attested fixture disables the verifier key after commit. [Deadline tests](../pkg/production/acceptance_deadline_test.go) observe cancellation and expiry during refresh. |

The TLS fixture speaks a local subset of RESP. The separate
[Redis Sentinel gate](../docs/redis-failover-runbook.md#reproducible-sentinel-gate)
tests actual elections. Neither a successful election nor a `WAIT 1`
reply establishes durability across arbitrary promotions. A fresh challenge may be necessary after an uncertain commit.

[Quorum recovery](tla/ReplayRecovery.md) and [revocation visibility](tla/RevocationVisibility.md)
examine the stronger store and propagation assumptions separately. The
[operation model](tla/ExternalEffect.md) begins with one admitted operation.
These models do not extend the claims of the direct acceptance proofs.

## Composite attestation

[SSOT §11.3](../docs/SSOT.md#113-optional-composite-attestation-profile)
adds an opt-in inference gate. The [v1 compatibility tests](#v1-byte-and-replay-boundaries)
cover the underlying encodings. The existing production
[attestation result](../pkg/production/attestation.go) checks a signed
appraisal against the binder and local policy. It does not establish
the GPU path. The [composite controller](../pkg/llmruntime/composite)
checks two additional signed appraisals. Each [single-request worker](../docs/composite-attestation.md)
observes the CUDA target before tensor transfer and generation. The models
assume atomic use and fencing. A Go permission sent to a worker cannot
by itself enforce either property on a physical GPU.

| Requirement | [Quint](quint/README.md#composite-attestation) and [Tamarin](tamarin/README.md#composite-attestation) | Independent deployment evidence still required |
| --- | --- | --- |
| CA-01 | `noFallbackTest` covers unavailable support and missing acceptance. Selection is local and assumed. | Check v1 with the option off. When required, observe zero protected transfers on unsupported backends and no provider retry. |
| CA-02 | `bothAppraised` and `appraisal_has_both_reports` require matching requests and independent origins. | Compare the accepted endpoint and both signed challenges to verifier records. Change connection, action or attempt independently. |
| CA-03 | `same_challenge_different_peer` reaches two authentic reports on one challenge with a different link peer. `sameChallengeTest` and `unapprovedPairTest` require denial. | Verify production CC mode, collateral, channel and device keys. Independently observe the physical transfers, including all participating GPUs and interconnects. |
| CA-04 | `input_requires_appraisal`, `ordered` and `oneShot` check the permit boundary. Section 12 success is abstract. | Compare replay confirmation and final trust checks with actual key and input transfers. Verify failed admission preserves the reservation. |
| CA-05 | `exactTarget`, `submission_matches_input` and `release_matches_execution` cover the job, live allocation and output. | Observe the executing device, CUDA context, effective model and receiving stream independently of scheduler metadata. Change one after admission. |
| CA-06 | `noLateUse` and `no_use_after_fence` exclude late effects. `fresh_session_after_reset` witnesses new authorization. | Race expiry, revocation, reset, restart and reassignment with queued work and output. Observe old key retirement, worker drain and suppression of late results. |

A control-plane report alone cannot establish the effect. No model here
checks a real driver, conditional key service, cache composition, batched
or streaming execution, multi-GPU fabric or diagnostic disclosure.

### Single-request llama.cpp acceptance criteria

[SSOT §11.3.1](../docs/SSOT.md#1131-single-request-llamacpp-on-nvidia)
specializes CA-01 through CA-06. Test one fresh v1 connection, one
independently recorded replay reservation, one server and one slot per
attempt. Use public synthetic inputs. Observe effects outside the
controller, including the bytes received by the original mTLS peer.

| Requirement | Required observation | Failure control |
| --- | --- | --- |
| LC-01 | The v1 action selects the approved executable, bundle, launch policy and device. Independent CPU and GPU appraisals match the observed child, context, generation and protected peer. | A missing hook or mismatched appraisal yields zero prompt deliveries. A changed action fails v1 verification. |
| LC-02 | Record one prompt, permitted upload and graph work at the worker. Compare the live target before each use. | Change the path before transfer or computation. No corresponding effect, no response, no retry. Reject a CPU-only result. |
| LC-03 | Record native clear, exact erase receipt, zero readback and final revalidation. While readback is held, receive zero bytes. After success receive one result and observe child retirement and lease drain. | A wrong receipt, absent clear, nonzero readback, cancellation, expiry or path change cannot release text. An uncertain cleanup requires isolation. A repeated attempt cannot dispatch. |

[LlamaCleanup](quint/README.md#single-request-llamacpp) specializes the
use and retirement sequence. Tamarin binds the selected backend to the
appraised context and checks `guarded_release_requires_both_confirmations`.
The [application tests](../pkg/llmruntime/composite/llama_linux_test.go)
observe the worker and mTLS result. The [guard controls](../pkg/llmruntime/llama_guard_test.py)
exercise the native checks separately with synthetic CUDA and NVML calls.
See the [build and controls](../integrations/llama/README.md).

Synthetic observations cannot establish CC-On, encrypted transfers,
device fencing or physical erasure. Qualify those on the target platform
with independent observations of the real device and driver. Include
reset and reassignment while work is queued. Signed appraisals and
one-shot v1 acceptance continue to use the CA-02 and CA-04 assumptions.

## Session-bound inference KV cache

[SSOT §18.1](../docs/SSOT.md#181-optional-session-bound-inference-kv-cache)
is an opt-in contract for the application and inference backend after
Direct-Agent acceptance. The models use synthetic identifiers. They
compose by assumption, with no machine-checked refinement between them.

| Requirement | Model observation | Independent backend check still needed |
| --- | --- | --- |
| KV-01 | [Quint](quint/README.md#session-bound-inference-kv-cache) `qualified` excludes dispatch on an incapable backend. | Disable a required capability. Observe zero model input and no fallback, including automatic prefix caching. |
| KV-02 | `isolated` rejects a changed channel, tenant, authority, task, model, prefix or generation. [Tamarin](tamarin/README.md#session-bound-inference-kv-cache) `reuse_access_has_exact_fill` links a read to a matching publication. | Compare authorized hits with resumed connections, pooled tenants, changed adapters and the same weights under a new approval. Observe the actual cache allocation used. |
| KV-03 | `freshDecision` and `authorization_is_one_shot` cover fresh decisions and duplicate delivery. A witness permits reuse across two requests. | Observe the verifier's distinct replay reservations and a backend read. Deny an unconfirmed attempt. Purge and repeat an old proof. |
| KV-04 | `boundedUse` checks the shorter request deadline and absolute entry cutoff. | Advance a trusted clock through equality during an active request. Confirm no extension on a hit and no late output. |
| KV-05 | `drained` and `confirmedDestruction` check pending work and two copies. The session purge invariants cover allocation order, inventory reconciliation and aggregation across generations. `confirmation_has_exact_destruction` requires signed evidence matching the pending operation. | Observe cancellation, every storage tier, allocation racing purge, restart with complete and incomplete inventory, lost and stale receipts, retry and escalation. Verify an unrelated session survives. |
| KV-06 | No log, telemetry or timing model. | Check operator authorization and scan diagnostics and provider hints for synthetic markers. Compare caller-visible outcomes across partitions. |

The [frozen v1 vectors](../interop/direct-v1/README.md) check the unchanged
wire and replay contracts. [The external endpoint test](../pkg/llmruntime/openai_test.go)
checks that the public constructor still refuses external model endpoints.
Neither test qualifies a cache. See [backend limits](../docs/llm-model-bundles.md#inference-cache-boundaries).

## Conditional KV handoff

[SSOT §18.2](../docs/SSOT.md#182-optional-kv-handoff-on-reconnect) defines
a separate opt-in policy for reconnects. [KVHandoff](quint/README.md#conditional-kv-handoff)
starts with an immutable, published allocation. It abstracts the §18.1
copy inventory and Section 12 verification. There is no model composition
proof or backend implementation of this contract.

| Requirement | Checked in Quint | Still needed from a backend |
| --- | --- | --- |
| KH-01 | `strictIsolation` and `strictTest` keep a strict entry out of hold and transfer. | Inspect the policy selected before fill. Verify no upgrade and no dispatch to an unsupported worker. |
| KH-02 | `soleOwner`, `validAccess` and `drainTest` cover hold, worker drain and late output. | Interrupt the channel during fill and after publication. Observe the actual input, read, write and output paths on each worker. |
| KH-03 | `oneMove` and `scopeTest` check a fresh decision and matching claim. | Independently compare live channels, grant, attestation, model approval and actual prefix. Check separate replay reservations for handoff and inference. |
| KH-04 | `oneMove`, `soleOwner`, `validAccess` and `raceTest` cover exclusivity, conflicting claims and duplicates. | Race two reconnects, lose a commit reply and restart. Inspect durable ownership, permit consumption and the actual allocation used. |
| KH-05 | `boundedRetention` and the deadline runs check non-extension, a shorter cap and exact cutoffs. | Test clock uncertainty, a stalled claim and a queued result at expiry. Confirm no work escapes the cutoff. |
| KH-06 | `stopWins` and `exactCleanup` cover purge on both sides of commit and stale confirmation. | Purge by old and new identities. Inspect the durable inventory and authenticated evidence for every tier after interruption and recovery. |

## Durable gate target

`tla/DurableGate.tla` has no current implementation mapping in this repository.
The public Go tree exposes in-process and SETNX-style replay-cache adapters, but
it does not implement the model's single durable snapshot containing
revocations, leases, an audit outbox, and a persistent logical-time floor.

The TLA+ result therefore supports review of a possible application-level
contract only. It must not be cited as evidence that current Go packages have
durable crash-recovery or revocation semantics.

## Human Coordination models

[Human Coordination](HUMAN_COORDINATION_MAP.md) maps the ProVerif ingress
queries, Tamarin routed delegation theory, and TLA+ models for ingress,
dispatch and delegation to their assumptions and Go observations.
The [draft-10 evidence table](../drafts/README.md#guarantees-and-evidence)
distinguishes the proposed profile rules from model assumptions and current
implementation limits. These mappings do not establish refinement.
