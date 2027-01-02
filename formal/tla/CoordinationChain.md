# Delegation through two gateway roles

[CoordinationChain.tla](CoordinationChain.tla) is a finite target contract.
It follows one Human delegation through route verification, an authorization
decision, a transaction, loss of the reply and a second authenticated attempt.
The [Human request profile](../../docs/asb-taskcoord-human-request-binding-v1.md)
uses a Human-facing Actor. A separate
[routing gateway](../../docs/gateway-routed-profile.md) terminates the
verifier's connection in this composition. The current Go runtime lacks a
composed two-hop network path. This distinction limits what the model says
about the deployment.

## What is checked

| Observation | Contract and correspondence |
| --- | --- |
| `BoundInputsInvariant` | The two authenticated observations must agree on Actor, grant and request. A route binds the verifier–router channel and the router's observation of the router–Actor channel. Each hop has its own channel and nonce, indexed by attempt. See the local [gateway route gate](../../pkg/agtp/gatewayroute/) and Human profile §§4–6. |
| `AttributionInvariant` | The stored scope identifies Alice as responsible Participant, the submitting relay as Actor, and the router as the verifier's peer. The only assurance is `gateway-asserted-for-human`. It supplies no evidence of Human presence or approval. See ASB-HC-CORE-001 and ASB-HC-CORE-003 in the [registry](../../docs/human-coordination-conformance-v1.md). |
| `ParentResponsibilityInvariant`, `AtomicDelegationInvariant` | A successful delegation retains an accepted parent and increments its revision once. Child status is offered. Bob owns the child. The edge, first response scope and proof use agree with that transition. Compare [Delegate](../../pkg/taskcoord/machine.go), [delegateAccepted](../../pkg/taskcoord/asbbinding/profile.go) and ASB-HC-CORE-005. |
| `AttenuationInvariant` | A parent with read and write can grant either or both. A request adding admin is denied even when a decision says Permit. This is an explicit application policy. Go checks correspondence with the trusted decision and opaque authority digests. The deployment's [DelegationDecisionVerifier](../../pkg/taskcoord/asbbinding/profile.go) must establish the subset relation. |
| `LocalEligibilityInvariant` | The recorded local status at each successful commit is live. Local invalidation may precede authentication, follow authentication, or intervene between decision and commit. The target makes a final serialized eligibility check. Go [executeDurable](../../pkg/taskcoord/asbbinding/ingress.go) checks final expiry and resolves the Participant within the transaction. Remote policy and key updates need their own observation contract. |
| `ReplayInvariant`, `RecoveryInvariant` | Both proof namespaces advance together at a successful commit. If a competing transaction takes one or both reservations, this attempt consumes neither and returns no result. A new execution of the same event cannot commit again, including with a fresh proof and updated revision. Authorized recovery returns the retained response scope with original provenance and consumes fresh proof values. Compare [HumanOutcome](../../pkg/taskcoord/asbbinding/durable.go) and [SQLite transaction](../../pkg/taskcoord/sqlitestore/human.go). |

The [Tamarin theory](../tamarin/README.md#routed-human-delegation) checks
symbolic origin for the first attempt in a narrower domain. The TLC model
assumes authenticated evidence, a trusted local resolver and
serialization of both replay reservations with the application writes. The
trusted source for delegation decisions is distinct from the operation grant.
The second attempt varies the Actor, Participant, event, original digest or
operation kind. The holder may supply a fresh, valid proof for a different
request. The receiver still checks the retained scope. The competitor can
win between preparation and commit. Only its overlapping reservations are represented.
The history records which keys it took, independently of the commit checks.
Eligibility at commit is local. No action revokes an already returned result.

The domain has one realm, one parent, one child, one delegation, two attempts,
two possible responsible Humans, two submitting Actors, one router and four
candidate child permission sets. There are three initial parent configurations.
Each attempt varies one input family at a time, with an independent choice of
local invalidation. Stale channel and nonce inputs use the preceding index,
including index zero for the first attempt. Exact request tuples abstract
digests and the response record abstracts bytes. The second attempt assumes
the durable state survived a lost response. The model does not simulate crash
recovery inside a transaction, cross-replica coherence, actual signature or
TLS verification, simultaneous authorizations, cumulative budgets across
siblings, recursive delegation, Human interactions, outbox dispatch or
external execution. See the separate [Human models](../HUMAN_COORDINATION_MAP.md).
Terminal states are intentional. Deadlock checks are disabled and progress is
unproved.

## Reproduction and controls

Run `sh formal/tla/run_boundaries.sh` from the repository root with
the [verified TLC 2.19 jar](README.md#distributed-state-and-coordination).
TLC checked eight invariants from 297 initial states, generating 4,140
states with 3,690 distinct states, depth 10 and an empty queue.

Five runs refuted the named negated goals as expected. They reached
read-only child delegation followed by exact recovery, revocation after
the recovery decision before disclosure, and denial of an expanded scope
with a matching Permit decision. The last two observations require an
abort while still eligible, once after a holder reservation conflict at
delegation and once after a route reservation conflict at recovery.

Eight single changes to isolated copies each failed its corresponding
check with exit 12. Each run selected only the affected invariant.

| Isolated change | Failed invariant |
| --- | --- |
| Store the Actor as the Human | AttributionInvariant |
| Omit the recovered response | RecoveryInvariant |
| Omit the delegation edge | AtomicDelegationInvariant |
| Project admin rights onto the child | AttenuationInvariant |
| Omit the holder reservation check | ReplayInvariant |
| Omit the route reservation check | ReplayInvariant |
| Omit the final local eligibility check | LocalEligibilityInvariant |
| Omit the route channel comparison | BoundInputsInvariant |

## Go observations

```sh
GOWORK=off go test -mod=readonly -race -count=1 ./pkg/taskcoord/asbbinding \
  -run '^TestSQLite(GatewayDelegationChain|HumanIngressLostResponsesRecoverAllOperationKinds)$'
```

The [delegation test](../../pkg/taskcoord/asbbinding/delegation_chain_test.go)
uses mTLS, a signed request and a fixed policy decision prepared independently
of the request. A mismatched child digest is denied. The parent remains
accepted and no child or edge appears. With the matching digest, reopening
SQLite shows the revised parent, offered child, exact edge, original Human
and gateway Actor, and one matching delegation outbox event. The existing
lost-response test includes delegation, renewed authorization, preserved
response bytes, conflicting scope and denial of repeated execution. Neither
test establishes the separate routing hop or validates real policy semantics.
