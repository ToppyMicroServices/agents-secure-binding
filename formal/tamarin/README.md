# Direct acceptance in Tamarin

The [original theory](direct_acceptance.spthy) covers the direct acceptance order in
[SSOT §§10, 12, 17 and 22](../../docs/SSOT.md). It originated with draft PR #109 at
`ecdf6ce49d12b7c362fb6aaff87b7ecb3abcf8d9` (§13.2 channel binding, §15
acceptance, §16 freshness/replay, and the abstract request context of §18).
Those are the proposal's section numbers. The [published -09](../../docs/ietf-draft-alignment.md)
uses Section 18 for deployment topologies. This theory supplies no Go
refinement, wire-format or public-draft conformance proof.

One honest issuer and holder are modeled per verifier namespace. Each namespace
uses a fixed scope and trusted static expected contexts. Setup supplies the
authenticated association between a symbolic fresh channel and its exporter.
The exporter term is public in this abstraction. The signed binding covers
the exact grant hash, that channel, nonce and the abstract task/target/request
tuple. The network may reorder and duplicate messages. Signatures and hashes
are symbolic, and issuer and holder keys are distinct and uncompromised.
The grant has a fixed scope. Task-specific authority is outside this model.
Argument encoding, TLS/PKI, key compromise, scope-set computation,
expiry/revocation, the distributed replay store, gateways/delegation,
Human coordination, effects and telemetry are not checked here.

## Reproduce

Use Tamarin 1.12.0 with Maude 3.5.1 on PATH. From the repository root:

```sh
formal/tamarin/run.sh
```

| Lemma | Result |
| --- | --- |
| `acceptance_has_exact_provenance` | Verified, 30 steps |
| `nonce_single_commit_within_namespace` | Verified, 20 steps |
| `nonce_single_use_within_namespace` | Verified, 12 steps |
| `honest_acceptance` | Witness found, 10 steps |
| `concurrent_checks_before_commit` | Witness found, 16 steps |
| `two_distinct_tasks_on_same_channel` | Witness found, 19 steps |

The challenge precedes holder signing. Two successful checks can precede one
commit. The linear `Unused` fact assumes atomic reservation, and a linear
`Reserved` fact ties the return to that exact commit. A second task on the
same channel can succeed with a fresh nonce and the same grant.

The runner checks the final summary for every expected lemma and quantifier.
Missing, falsified or incomplete results fail the check. Step counts describe
proof search with `--stop-on-trace=SEQDFS`. They do not bound protocol runs.
The model SHA-256 is
`af90d1acde5af9a20e8ed6ac32296a2660eff38ec0ecdefec07405d2f2c38ca2`.

## Production key exposure

[key_exposure.spthy](key_exposure.spthy) checks the production
[Direct-Agent v1 path](../MODEL_MAP.md#production-direct-agent-v1). Each
fresh namespace represents one admission with its own Manager and Agent
keys. Local configuration selects software-only or attested verification
once. An attested admission adds an independent verifier key. The public
context stands for the authenticated channel, exact request and nonce.
Signatures and hashing use Tamarin's symbolic built-ins.

Any subset of the signing keys can be exposed at any time. Exposure gives
the network the corresponding fresh symbolic secret. It does not update a
trust source. Each role has its own monotonic disablement event and a final
local check. A check retains the original public key or observes disablement.
The Go tests also cover key replacement, token revocation and source errors.

| All-traces property | Verified steps |
| --- | ---: |
| `independent_role_secrets` | 9 |
| `grant_origin_until_manager_exposure` | 8 |
| `proof_origin_until_agent_exposure` | 14 |
| `result_origin_until_attester_exposure` | 8 |
| `acceptance_requires_confirmation_and_refresh` | 54 |
| `attested_return_requires_appraisal_and_refresh` | 36 |
| `no_refresh_after_local_disable` | 45 |
| `lost_reply_precludes_acceptance` | 46 |

A checked signature has an honest origin or that role's key was already
exposed. Disclosure of another role's key alone does not remove this
obligation. Once a role's key is exposed, its signature alone cannot
establish honest origin. A successful return requires a confirmed write,
then the Manager and Agent checks in order, and the attester check when
selected. No successful refresh can follow a visible disablement of that key.

| Exists-trace witness | Verified steps |
| --- | ---: |
| `honest_software_return` | 8 |
| `honest_attested_return` | 9 |
| `exposure_before_notice` | 15 |
| `copied_without_reply` | 8 |
| `manager_notice_during_commit` | 13 |
| `agent_notice_during_commit` | 13 |
| `attester_notice_during_commit` | 14 |
| `notice_after_own_read` | 15 |

The witnesses include denial on an update during commit for each role.
They also show that an honestly signed request can complete before a notice
or when a notice follows that role's last read. The reads are independent.
There is no atomic global revocation boundary.

The theory assumes an honest verifier, trusted local policy, a fixed grant
payload per namespace, correct appraisal, and a trusted store connection
with one required replica. It abstracts the initial trust checks and omits
timestamps, cross-request key reuse, key rotation, transport compromise,
hardware evidence, retries and election. [Quint](../quint/README.md#distributed-replay)
checks the bounded election separately. Both models are non-normative.
The theory SHA-256 is
`7b173e851048eea0509a53d42a9ad5e013af2365e3f4aa1a7c4abe815944047f`.
