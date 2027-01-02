# Reservation survival across repeated failures

[ReplayRecovery.tla](ReplayRecovery.tla) checks a candidate store contract
during the retention interval for one replay key. It distinguishes a
reservation surviving on disk, a second successful insert, and whether
the service can answer. These are separate properties.

[SSOT §§16–17](../../docs/SSOT.md) require an atomic insert and retention
for the selected domain. The [working proposal](../../drafts/README.md)
adds conditions for failover and restoration. The production
[Redis adapter](../../pkg/production/redis.go) uses a fixed endpoint and
optional replica acknowledgements. Neither quorum agreement nor quarantine
of restored copies is supplied by that adapter. The existing
[Quint model](../quint/README.md#distributed-replay) covers asynchronous
replication with one election. The [runbook](../../docs/redis-failover-runbook.md)
describes the deployment evidence still needed.

## Contract and observables

- Three fixed storage identities. The leader and its visible component
  may change before every atomic action. Any subset containing the leader
  can be visible. A stopped node cannot vote. Two live, visible,
  eligible nodes including the leader must agree in one atomic
  read-and-conditional-write. They reserve only when both copies are empty.
  The model assumes serialization and stable writes at this boundary. It
  supplies no election protocol, fencing implementation or message proof.
- An ordinary restart retains data. A stale replacement restores an empty
  pre-insert image. A separate trusted record quarantines that identity
  until a live eligible pair supplies the union of its marks in an atomic
  repair. Lost records are detectable by assumption. A silent rollback of
  the quarantine record is outside the contract.
- The independent `commits` history saturates at two successful insertions.
  The `stage` observer recognizes a particular recovery sequence. Neither
  observer guards store actions. A retained copy on a stopped node counts
  for physical retention and is unavailable for voting.
- A quorum containing a restored voter is unsafe without proof of repair.
  At insertion, any pair intersects the writing pair. Removing a voter
  cannot create a new eligible pair. A readmitted voter learns any
  retained mark from an eligible pair before it can vote again. This
  preserves intersection with a marked voter for each eligible pair.
  If fewer than two eligible voters remain, that statement becomes
  vacuous. The service then withholds decisions and cannot repair itself.

## TLC 2.19 results

| Configuration | Outcome | Distinct states and depth |
| --- | --- | --- |
| [ReplayRecovery](ReplayRecovery.cfg) | Type, quarantine, single use and retention in every eligible pair held | 8,448 at depth 23, empty queue |
| [ReplayRecoveryDurable](ReplayRecoveryDurable.cfg) | With at most one unrepaired loss, the four checks and physical mark retention held | 4,992 at depth 21, empty queue |
| [ReplayRecoveryLoss](ReplayRecoveryLoss.cfg) | `NoMarkLoss` falsified after two unrepaired stale replacements | Witness at state 6 |
| [ReplayRecoveryUnsafe](ReplayRecoveryUnsafe.cfg) | Without quarantine, `SingleUseInvariant` falsified | Witness at state 5 |
| [ReplayRecoveryWitness](ReplayRecoveryWitness.cfg) | `NoRecoveryWitness` falsified as intended | Witness at state 12 |

The loss trace begins with copies on nodes 1 and 2. Both are replaced
from stale snapshots. Neither copy remains. The third node cannot form a
quorum alone. If quarantine is omitted, even one stale replacement can
create an eligible pair with no copy of the original mark. A second
insert then succeeds. These are counterexamples in the abstract store.

The positive witness reserves on nodes 1 and 2, observes withholding at
an isolated node 1, and changes leader to node 3. Nodes 1 and 2 undergo
separate stale replacements, each followed by repair before the next
loss. Nodes 2 and 3 reject the duplicate. This rules out an always-deny
interpretation of the safety checks.

The finite graphs allow cycles with no step limit. They cover repeated
changes of visibility, crashes, leadership changes and restores under
the assumptions above. Permanent partitions can prevent progress.
There is no fairness, wall-clock expiry, multiple-key, in-flight network
or physical storage qualification. No recovery algorithm can infer whether
a mark existed from identical empty snapshots alone. Resuming safely needs
independent evidence, or continued refusal for the affected namespace
until previous reservations can no longer matter.

## Reproduce

From the repository root, use the verified jar specified in the
[formal workflow](../../.github/workflows/asb-formal.yaml). Set
`TLA2TOOLS_JAR` to its absolute path. Run each configuration in a
temporary directory. For example, substitute the desired file for
`ReplayRecovery.cfg` below.

```sh
work=$(mktemp -d)
cp formal/tla/ReplayRecovery*.cfg formal/tla/ReplayRecovery.tla "$work/"
(cd "$work" && java -Xmx1g -XX:+UseParallelGC -cp "$TLA2TOOLS_JAR" tlc2.TLC \
  -workers 1 -config ReplayRecovery.cfg ReplayRecovery.tla)
```

The first two runs must exit 0 with no states left on the queue. The
last three deliberately check the negated observation or an overstrong
claim. Require exit 12 and the exact violation named above. These early
terminations give witnesses and do not exhaust the state graph.
