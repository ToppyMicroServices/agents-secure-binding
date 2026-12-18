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

The runner uses the TypeScript evaluator for six deterministic examples,
then TLC for the full finite graph. Quint starts the Apalache 0.62.4
compiler on port 8822. Run one checker at a time on an isolated worker.
Quint downloads the distribution on first use unless already present.
The [Linux CI job](../../.github/workflows/asb-formal.yaml) verifies both
release archives by SHA-256 and populates `QUINT_HOME` first.

## Scope and result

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
