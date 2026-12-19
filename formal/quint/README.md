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

The runner uses the TypeScript evaluator for six V2 and thirteen production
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

The model separates the Manager's final local read (`readRole`) from
returning the identity (`release`). Other required checks are assumed to
succeed. A visible disablement blocks a new successful Manager read.
A request that already passed that read can still complete. Exposure alone
does not change local trust. This matches the ordering in Tamarin's
[`notice_after_own_read`](../tamarin/README.md#production-key-exposure).

TLC explored **7,072 distinct states** from three initial states with an
empty queue and no step cap. One run reported depth 16. All seven invariants
held. Independent history records successful reads and confirmed writes.
Each return requires a successful read, each read requires confirmation,
and the set of successful reads stops growing at disablement. The other
checks cover confirmation before return, pending waits, retained marks,
conditional single use and confirmation by both replicas across one election.

Three searches through `step` reach both retained and missing marks with
`WAIT 1` and a return after a notice that followed the Manager read.
The thirteen examples also cover short and interrupted waits, ambiguous
writes, recovery after unavailability and denial at the final read.

The bounded result assumes no split brain, expiry, eviction, disk loss,
restore or second failure. The model abstracts elapsed time and treats the
acknowledgement count as accurate. It establishes no delivery deadline or
availability guarantee. See the [Sentinel gate](../../docs/redis-failover-runbook.md#reproducible-sentinel-gate)
for a separate test of a real election. The model SHA-256 is
`a5f2757140f288f7a191f3bf99e6cef16e5541d5fa97c62351f31bdba68ca678`.
