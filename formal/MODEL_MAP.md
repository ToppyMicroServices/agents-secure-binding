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
