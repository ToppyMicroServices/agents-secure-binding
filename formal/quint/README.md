# One-shot replay in Quint

[ReplayCommit.qnt](ReplayCommit.qnt) models the decision between checking
the V2 binding and returning an accepted identity. See the
[requirement map](../MODEL_MAP.md#direct-v2-acceptance) and
[SSOT §§12, 17, 22](../../docs/SSOT.md).

## Run

Use Quint 0.35.0 and Java 21 on `PATH`. From the repository root run

```sh
formal/quint/run.sh
```

The runner uses the TypeScript evaluator for six V2 and twelve production
examples, then TLC for each finite graph. Quint starts the Apalache 0.62.4
compiler on port 8822. Run one checker at a time on an isolated worker.
Quint downloads the distribution on first use unless already present.
The [Linux CI job](../../.github/workflows/asb-formal.yaml) verifies both
release archives by SHA-256 and populates `QUINT_HOME` first.

## V2 replay

Two attempts share one `(audience, verifier_nonce)` and a single monotonic
freshness boundary within the retention interval. Either attempt may start
first. Each can prepare once, attempt one atomic insert and finish once.
`valid` abstracts the results of cryptographic and local policy checks.
[Tamarin](../tamarin/README.md) checks the symbolic provenance separately.

| Example | Required observation |
| --- | --- |
| Overlapping preparations | One accepted identity and one duplicate |
| Policy mismatch | No mark, then a valid retry succeeds |
| Store unavailable before insertion | No identity or mark, then retry succeeds |
| Acknowledgement lost after insertion | No identity, retry sees the existing mark |
| Expired at the pre-commit clock check | No mark or identity |
| Expiry observed between insert and return | The mark remains, the identity is withheld |

The clock models observations at the two checks around the store call.
A write can complete while a real clock advances. The model assumes an
atomic store retaining all successful writes in this window. It omits
eviction, persistence across restarts, replicas and external effects.

TLC reached **119 distinct states** (search depth 7, empty queue). All five
invariants held. Writers had passed validation, at most one writer and
one acceptance existed, and each accepted attempt had an acknowledged
write. No new reservation or return followed observed expiry.
A separate search through `step` reached a state with an accepted attempt
and a duplicate. This is a safety and reachability check for the stated
bounds. Eventual delivery and progress under faults remain out of scope.

## Distributed replay

[DistributedReplay.qnt](DistributedReplay.qnt) checks the production
[Direct-Agent v1 path](../MODEL_MAP.md#production-direct-agent-v1). Two
requests present valid tokens for one replay tuple during retention. A
single endpoint starts at primary 0 with replicas 1 and 2. Each replica can
copy a mark independently. At most one promotion occurs. Either replica may
win, and the old primary stops serving. A pending `WAIT` cannot continue on
a new connection. A client may also lose the `SET` or `WAIT` reply.

| Required replicas | What the graph exercises |
| --- | --- |
| 0 | The successful `SET NX PX` reply suffices. No replica need hold the mark. |
| 1 | Promotion of a synchronized replica retains the mark. The other candidate can still be missing it. |
| 2 | A confirmed mark survives either promotion. With only one remaining follower, a new write cannot meet the threshold. |

The history records confirmation separately from the decision to return.
After a local disablement becomes visible, the modeled role's final read
cannot approve a new return. Exposure by itself changes no eligibility.
[Tamarin](../tamarin/README.md#production-key-exposure) separates the roles
and allows each update to arrive after that role's last read.

TLC explored **5,424 distinct states** from three initial states, depth 13,
with an empty queue and no step cap. All six invariants held. Returns require
confirmation, pending waits belong to the current writer, retained marks stay
present, single use holds when confirmed marks survive, the disablement cutoff
holds, and confirmation by both replicas survives the modeled election.
Two additional searches through `step` reach both the retained and missing
mark cases with `WAIT 1`. The twelve examples include recovery after
unavailability, interrupted and short waits, ambiguous writes, denial after
disablement and continued acceptance before notification.

The bounded result assumes no split brain, expiry, eviction, disk loss,
restore or second failure. The model abstracts elapsed time and treats the
acknowledgement count as accurate. It establishes no delivery deadline or
availability guarantee. See the [Sentinel gate](../../docs/redis-failover-runbook.md#reproducible-sentinel-gate)
for a separate test of a real election. The model SHA-256 is
`351e8ae76894c0b703b1beae113793f7d52d1c1444ba90a9bfe1aa46275c1767`.
