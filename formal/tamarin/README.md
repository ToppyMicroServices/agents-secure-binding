# Tamarin models

The [original theory](direct_acceptance.spthy) covers the direct acceptance order in
[SSOT §§10, 12, 17 and 22](../../docs/SSOT.md). It originated with draft PR #109 at
`ecdf6ce49d12b7c362fb6aaff87b7ecb3abcf8d9` (§13.2 channel binding, §15
acceptance, §16 freshness/replay, and the abstract request context of §18).
Those are the proposal's section numbers. The [published -09](../../docs/ietf-draft-alignment.md)
uses Section 18 for deployment topologies. This theory supplies no Go
refinement, wire-format or public-draft conformance proof.

One honest issuer and holder are modeled per verifier namespace. Each namespace
uses a fixed scope and trusted static expected contexts. Setup pairs a fresh channel with an authenticated
public handle. The event argument `e` identifies this handle. Following
[public §13.2](https://datatracker.ietf.org/doc/html/draft-okutomi-session-bound-agent-identity-09#section-13.2),
the proof covers the hash of `ekm(handle, label, context)`. This free
constructor models dependence on the inputs. Role, interaction, protocol
and label are fixed, the namespace represents the audience, and the
attempt field is empty. The context includes the grant hash, abstract
task/target/request tuple and nonce. The two-task witness observes distinct
symbolic outputs on the same handle. This assumes symbolic separation and
makes no claim about real output collisions or secrecy.
The network may reorder and duplicate messages. Signatures and hashes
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
| `two_distinct_tasks_on_same_channel` | Witness found, 23 steps |

The challenge precedes holder signing. Every accepted binding has matching
`ExportSigned` and `ExportObserved` values at the signing and checking events. Two successful checks can precede one
commit. The linear `Unused` fact assumes atomic reservation, and a linear
`Reserved` fact ties the return to that exact commit. A second task on the
same channel can succeed with a fresh nonce and the same grant.

The runner checks the final summary for every expected lemma and quantifier.
Missing, falsified or incomplete results fail the check. The runner allows
60 seconds for message derivation checks under load. A timeout warning
still fails the run. Step counts describe
proof search with `--stop-on-trace=SEQDFS`. They do not bound protocol runs.
The model SHA-256 is
`e07b2fcc8568e63961cca988057ee30c0ca2f5716a7e033a64bd99be5496e115`.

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
or when a notice follows that role's last read. The latter witness requires that no role key was exposed in that admission.
The reads are independent.
There is no atomic global revocation boundary.

The theory assumes an honest verifier, trusted local policy, a fixed grant
payload per namespace, correct appraisal, and a trusted store connection
with one required replica. It abstracts the initial trust checks and omits
timestamps, cross-request key reuse, key rotation, transport compromise,
hardware evidence, retries and election. [Quint](../quint/README.md#distributed-replay)
checks the bounded election separately. Both models are non-normative.
The theory SHA-256 is
`6b7cd9594f9295de4b08965c199d483c6771e56b4f249e06f82b293bc3238fb7`.

## Routed Human delegation

[routed_delegation.spthy](routed_delegation.spthy) checks the origin of
the authenticated inputs assumed by [CoordinationChain](../tla/CoordinationChain.md)
for a single delegation. The relying party faces a routing gateway. Its
upstream peer is a different gateway that asserts a request for Alice.
A Manager grant allows the Actor to submit a specific request. A separate
local decision permits delegating read authority to Bob.

Each fresh verifier realm has independent unexposed Manager, Actor and router
signing keys, one accepted parent revision and one candidate child. The
environment may open unbounded attempts. It supplies an authenticated
pairing of the two public channel handles and two fresh nonces per attempt.
The request includes the parent, child, operation, responsible Human,
target and rights. The Actor signs its own hop and the request. The router
verifies that proof and signs a statement linking the observed proof and
grant to its own hop. A public network transports the signed messages.
The verifier checks all three signatures against its local state. The
transaction consumes the parent revision and both reservations and records
the original identities. Matching a trusted decision is mandatory.

| Lemma | Tamarin 1.12.0 result |
| --- | --- |
| `delegation_has_both_hops` | Verified, 17 steps. Grant and challenges precede the Actor assertion. The router observes it before the relying party checks it and commits. |
| `child_requires_exact_permit` | Verified, 5 steps. Every offer has prior permission for that parent, child, Human, recipient and scope. Only read is permitted. |
| `one_child_per_parent_revision` | Verified, 24 steps. Every offer for a given realm and parent revision has the same commit point. |
| `honest_delegation` | Witness found, 15 steps. A read delegation succeeds. |
| `authenticated_expansion_reaches_policy` | Witness found, 12 steps. An expanded request with valid signed observations reaches the checked state. The independent decision excludes that scope. |

Permission is persistent and can predate the grant and both channels.
Only its precedence over the offer is proved. The expansion witness ends
at verification. The explicit denial is a separate TLC observation. The
revision is represented by the single parent input. Single-child uniqueness
depends on its consumption and does not independently prove replay safety.
Explicit revision numbers, event and decision identifiers, and permit age
are absent from this theory. Alice has no signing key here.

The policy is a fixed relation, with `read` and `read-plus-admin` as the
two candidate scopes. This checks exact correspondence. Set inclusion and
recovery are checked in TLC. The two models have different domains and
no machine-checked refinement relation. A channel handle abstracts an
authenticated transport observation. These results do not validate a TLS
handshake, complete [route assertion](../../docs/gateway-routed-profile.md)
claim map, credential rotation, compromised roles, durable storage,
expiry, cross-realm delegation, recursive delegation or Human consent.
The [Human profile](../../docs/asb-taskcoord-human-request-binding-v1.md)
does not provide a two-hop runtime in this repository. The theory SHA-256 is
`8a87d8100b3a97fe42abd56956420519642c4c477da65e21e470a1b00dd80f12`.

## Session-bound inference KV cache

[session_kv.spthy](session_kv.spthy) models authenticated admission and
destruction confirmation for the optional
[SSOT §18.1 profile](../../docs/SSOT.md#181-optional-session-bound-inference-kv-cache).
Each channel has a fresh local session and generation, even when it shares
the backend and other bindings with another channel. A trusted tuple binds
the session, backend and the grouped identity, authority, policy and runtime
inputs from KV-02. The exact reuse target pairs this scope with the generation
and a symbolic prefix and model-input context.

Section 12 acceptance is a trusted precondition. Each decision issues a
fresh one-shot permit for the exact action, target, request and challenge.
The symbolic public network transports action and challenge terms and
synthetic channel and request labels. It can deliver them out of order,
duplicate them or construct combinations. These terms are abstract delivery
inputs. The model defines no wire fields and makes no KV-06 disclosure claim.
Linear entry state serializes fill publication, reuse access, reuse release
and invalidation. Successful reuse access has a prior published fill for the
same target and a distinct challenge. Output release checks the entry again.

The controller obtains purge authority over the locally resolved target.
The fence removes the entry before the backend finishes cleanup. The model
assumes an honest backend records destruction only after workers quiesce and
all copies are destroyed. Its unexposed key signs an opaque completion over
the cleanup kind, target and cleanup identifier. The controller reconstructs
that message from its pending record and verifies it with the trusted backend
key. A successful confirmation requires the exact earlier cleanup start,
destruction and signature, in that order. Replayed completions cannot confirm
twice. One witness starts a purge during reuse and later confirms
destruction. A separate witness fences a fill before publication.

The model represents unbounded fresh sessions with one generation, one fill
and one reuse each. Purge operates on the allocated slot and closes it.
Multiple generations within a session, cleanup of an empty session, clocks,
capability discovery, policy-change detection, worker scheduling, persistent
recovery, retry and escalation policies, compromised keys and physical erasure
are outside this symbolic model. The conclusion relies on the backend evidence
contract and the atomicity of the modeled state transitions.

`formal/tamarin/run.sh` verified all nine safety obligations and four
reachability witnesses with Tamarin 1.12.0 and Maude 3.5.1.

| Lemma | Quantifier | Verified steps |
| --- | --- | ---: |
| `application_has_exact_authorization` | All traces | 17 |
| `authorization_is_one_shot` | All traces | 154 |
| `fill_publication_has_exact_admission` | All traces | 4 |
| `reuse_access_has_exact_fill` | All traces | 4 |
| `reuse_release_has_exact_admission` | All traces | 4 |
| `no_access_or_release_after_fence` | All traces | 68 |
| `purge_closes_session` | All traces | 33 |
| `confirmation_has_exact_destruction` | All traces | 27 |
| `completion_is_one_shot` | All traces | 54 |
| `fill_and_distinct_reuse` | Exists trace | 11 |
| `authorized_purge_completes` | Exists trace | 19 |
| `purge_fences_unpublished_fill` | Exists trace | 11 |
| `fresh_channels_and_generations` | Exists trace | 10 |

The theory SHA-256 is
`e1f83ba1ec6adcee1b4915bfbce17df0c5f296c33a65b9b6319f8061cb681eab`.

## Composite attestation

[composite_attestation.spthy](composite_attestation.spthy) checks the
[optional inference gate](../../docs/SSOT.md#113-optional-composite-attestation-profile)
with independently provisioned CPU and GPU identities. A fresh challenge
fixes the expected endpoint, GPU and model. The context includes the
selected backend with the action and authority inputs. The binder models dependence on the accepted
channel, endpoint key, context and nonce. It specifies no exporter bytes.
All network terms are synthetic and may be delivered out of order or
replayed.

The controller reconstructs the binding from its own endpoint and
authenticates the observed device, link, execution context, model and
generation. Any trusted GPU can answer the challenge. The verifier checks
both role-specific signatures against the same attempt, matching the GPU
key to the controller's peer and local policy. A linear allocation must
still exist when the permit is issued. Submission joins the queued request
with the loaded allocation. A result can return only to the original
request on the matching allocation. Invalidation can remove that allocation
even after computation completes. For `llama`, release also consumes the
same request's native clear and qualified receipt with idle zero readback.
These observations come from a trusted measured controller and child.
Cleanup after invalidation never restores the permission to release.

Tamarin 1.12.0 and Maude 3.5.1 verified seven universal lemmas and six
existence witnesses with the repository runner.

| Obligation | Verified steps |
| --- | ---: |
| `appraisal_has_both_reports` | 7 |
| `input_requires_appraisal` | 3 |
| `submission_matches_input` | 3 |
| `release_matches_execution` | 7 |
| `one_submission_per_attempt` | 10 |
| `guarded_release_requires_both_confirmations` | 14 |
| `no_use_after_fence` | 54 |
| `honest_inference` | 19 |
| `honest_guarded_release` | 18 |
| `fenced_during_readback` | 16 |
| `fresh_session_after_reset` | 33 |
| `fence_after_completion` | 15 |
| `same_challenge_different_peer` | 11 |

The last witness shows why a shared challenge alone cannot establish
the actual peer. In separate control copies, accepting a CPU record for
an independently chosen peer falsified `appraisal_has_both_reports`.
Removing target equality between the queued request and loaded slot
falsified `submission_matches_input`.

The symbolic result covers unbounded attempts, each with one GPU,
one allocation and one output. It assumes honest endpoint and device
observations, role-separated uncompromised keys, a trusted v1 acceptance
gate, unique generations and atomic control of the real execution path.
Signatures abstract authenticated records. No hardware report format,
SPDM exchange, time or reset detection, guest integrity, physical locality,
model execution correctness or availability is proved.
