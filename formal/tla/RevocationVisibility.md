# Visibility of a Manager key disablement

[RevocationVisibility.tla](RevocationVisibility.tla) isolates four events.
An authority disables a key, a verifier learns of it, the verifier reads key
status, and it makes a decision. The [production profile](../../docs/production-deployment-profile.md#trust-and-revocation)
requires current role-specific sources and rejection on source errors. The
[working proposal](../../drafts/README.md) asks profiles to state freshness
and the observation point. Neither calls a sequence of reads an atomic
snapshot.

## Scope and observations

Two verifiers each have a different valid attempt and a confirmed replay
mark. Only the final Manager check and decision remain. There is one shared
key, one irreversible disablement, at most one decision per verifier, and
arbitrarily many connection changes. A partition affects the status source
or notification path. The peer and replay store are separate. Each run fixes
one of three policies for both verifiers.

| Policy | Source and decision | Result after disablement |
| --- | --- | --- |
| Snapshot | A readable local copy can lag until delivery. | A disconnected verifier can still read the old value and accept while the other rejects. This is a diagnostic case for lag, never permission to ignore a known source error. |
| Online | The read queries a single authoritative view and refuses if unreachable. The decision is a later action. | Every new read refuses. A previous successful read can still lead to a later acceptance. |
| Serialized | The decision itself is ordered atomically with disablement and requires contact with the authority. | A decision after disablement cannot accept. This is an additional coordination assumption. It gives no bound on response delivery or on the time when replicas learn the news. |

The histories record successful reads after disablement, the subset performed
offline, successful reads after local notice and acceptances after disablement.
They do not enable transitions. A status source reporting failure differs from
a source successfully returning an older snapshot. The model has no physical
time, maximum cache age, reactivation, multi-role atomicity, in-flight response
delivery, or undo of a completed action.

## Results

TLC 2.19 exhausted 1,976 distinct states at depth 14. Four invariants held.
Types remained valid, reads after local notice refused, authoritative reads
after disablement refused, and serialized decisions respected the cutoff.
`AfterStableRecovery` held under weak fairness of each notification. Once
both links stay up, an enabled notification eventually arrives. No fairness
is assumed for reconnection or completion of a request.

The [runner](run_boundaries.sh) separately requires five observations.

| Deliberately false property | Required trace |
| --- | --- |
| `InstantVisibility` | The disablement precedes notification. |
| `NoDivergence` | One verifier refuses and the other accepts after a disconnected, post-disablement read. |
| `OnlineDecisionCutoff` | The authority disables the key after a successful online read and before acceptance. |
| `NoSerializedSuccess` | Both serialized attempts succeed while the key remains enabled. |
| `EvenWithoutContact` | Verifier 2 stays disconnected forever and never receives the update. Weak fairness permits this. |

## Independent implementation checks

Run the [visibility test](../../pkg/production/revocation_visibility_test.go)
and the [role ordering test](../../pkg/production/acceptance_trust_test.go)
from the repository root.

```sh
GOWORK=off go test -mod=readonly -race -count=1 ./pkg/production \
  -run '^Test(VerifierRevocationVisibility|ManagerNoticeAfterOwnRead)$'
```

Two copies of the Go profile use one test replay store and controlled sources.
The first rejects before reservation. The second can verify the same unused
request with a lagging snapshot. The test observes zero then one replay mark
at its two source reads and one returned identity. Source error and delivered
notice each deny a new request without a reservation. Later propagation does
not roll back the earlier mark. This sequential fixture tests the API contract
and the effects of supplied snapshots. It does not simulate a live registry
or the two in-flight reservations of the model. `TrustSnapshot` carries no
source timestamp. These tests cannot measure a deployment's propagation lag.
