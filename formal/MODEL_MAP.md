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

## Durable gate target

`tla/DurableGate.tla` has no current implementation mapping in this repository.
The public Go tree exposes in-process and SETNX-style replay-cache adapters, but
it does not implement the model's single durable snapshot containing
revocations, leases, an audit outbox, and a persistent logical-time floor.

The TLA+ result therefore supports review of a possible application-level
contract only. It must not be cited as evidence that current Go packages have
durable crash-recovery or revocation semantics.

## Human Coordination models

`HUMAN_COORDINATION_MAP.md` provides the detailed mapping for the Human ingress
ProVerif model and the two Human Coordination TLA+ target models. It also
records their requirement identifiers, compromise assumptions, and current
implementation gaps. None of those mappings is a refinement proof.
