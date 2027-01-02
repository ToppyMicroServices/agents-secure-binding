# One-shot replay and session-bound inference state in Quint

[ReplayCommit.qnt](ReplayCommit.qnt) models the decision between checking
the V2 binding and returning an accepted identity. See the
[requirement map](../MODEL_MAP.md#direct-v2-acceptance) and
[SSOT §§12, 17, 22](../../docs/SSOT.md).

## Run

Use Quint 0.35.0 and Java 21 on `PATH`. From the repository root run

```sh
formal/quint/run.sh
```

The runner uses the TypeScript evaluator for six V2, thirteen production,
sixteen session KV, eighteen conditional handoff and thirteen composite
attestation examples, plus six llama.cpp examples. TLC checks the finite
graphs for those models. The runner also tests four Cocos models with the
TypeScript evaluator.
Quint starts the Apalache 0.62.4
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

## Session-bound inference KV cache

[SessionKV.qnt](SessionKV.qnt) models [SSOT §18.1](../../docs/SSOT.md#181-optional-session-bound-inference-kv-cache).
One entry has two copies. Request 1 fills it. Requests 2 and 3 can
overlap on that prefix. Time is 0, 1 or 2. The entry expires at 2,
request 2 at 1 and request 3 at 3. A read cannot refresh the entry.
The capability check precedes dispatch. Section 12 acceptance and a
confirmed reservation are abstract inputs. A local set tracks the
admissions consumed by this entry during replay retention.

The finite binding set includes the owner and seven single-field changes.
The authority field abstracts the grant, principal, keys, effective
permissions and policy. The model field includes the backend, model,
adapter, tokenizer and approval generation. These abstract equality
comparisons assume trustworthy inputs. The model checks no encoding.

| Invariant | Observable condition |
| --- | --- |
| `qualified`, `isolated` | No access with an unqualified backend or mismatched binding. |
| `freshDecision` | Every access consumes a distinct confirmed decision. Reuse follows publication. Cleanup preserves reservations. |
| `boundedUse`, `fenced` | No access or publication after the applicable cutoff. A fenced generation stays closed. |
| `drained`, `confirmedDestruction` | All workers drain before any copy disappears. Confirmation needs both matching receipts and no remaining copy. |

The eleven runs include an unauthorized purge, a wrong session, duplicate
requests, an in-flight fill at close, revocation during two requests, a
restart, failed erasure and a lost reply. A different generation's reply
cannot complete cleanup. A retry can confirm a copy already removed.
Independent searches through `step` reach an overlapping request at
expiry and a manual purge that drains work and confirms both copies
after a successful reuse.

Quint 0.35.0 and TLC via Apalache 0.62.4 checked **927 distinct states**
from two initial states, depth 11 with an empty queue and no step cap.
All seven invariants and both reachability searches passed. The model
SHA-256 is `b8273069e78a2692f8c80856990784792ebfa60a45c06caa3bd6d190381332f2`.

[SessionPurge.qnt](SessionPurge.qnt) checks aggregation across two
sessions. Session 1 starts with zero or one generation and can allocate
another before its purge. Session 2 has a matching generation number.
Purge closes admission in one transition, including when the inventory
needs reconciliation. A verified empty inventory permits confirmation.
An unreconciled inventory keeps the purge pending. A trusted reconciliation
returns the complete durable inventory. Receipts can arrive in either
order, including duplicates and unrelated receipts.

The five named runs cover both orderings of allocation and purge, a
verified empty inventory, and reconciliation of empty and occupied
inventories. TLC checked `isolatedPurge`, `closedInventory`, `completePurge`
and `unverifiedInventoryStaysPending` on **24 distinct states** from four
initial states (depth 5, empty queue). Three separate searches reach confirmation for both
generations while preserving the other session, an empty purge pending
inventory verification, and confirmation of a verified empty purge. The
model SHA-256 is `2654d0e6133549ec82c374ed6b8246773a94fc516654db6e80e586c89d9f819b`.

In isolated model copies, `isolationTest` detected removal of binding
equality, `replayTest` detected reuse of a consumed reservation, and
`unknownEmptyTest` detected confirmation before inventory verification.

These finite safety checks assume a serializable controller, a trustworthy
clock, persistent inventory and correct backend reports. Restart models
loss of admission for the entry or suspension during cleanup with durable
state intact. The models do not simulate disk recovery.
Cleanup may remain pending indefinitely. The models do not establish
progress, escalation timing, arbitrary replication topologies, physical
erasure or confidentiality. See the [requirement map](../MODEL_MAP.md#session-bound-inference-kv-cache)
for the checks a backend still needs.

## Conditional KV handoff

[KVHandoff.qnt](KVHandoff.qnt) checks the optional reconnect policy in
[SSOT §18.2](../../docs/SSOT.md#182-optional-kv-handoff-on-reconnect).
It leaves the strict SessionKV and SessionPurge models intact. The two
initial states select strict or opt-in behavior for an already published
allocation. Source channel 1 can have one read in flight at interruption.
Channels 2 and 3 contend for one successor generation. Only the winner
can consume a separate inference decision. The claim set changes one
binding at a time, including a changed model approval with the same prefix.

Time ranges from 0 to 4. The original deadline is 4, the wait lasts at
most two ticks, and the two destination caps are 5 and 3. A commit at
time 0 may allow a read at 3 on channel 2. Channel 3 must stop at 3.
A claim still pending at the window boundary cannot commit.

Quint 0.35.0 with the TypeScript evaluator ran **18 named tests**.
TLC via Apalache 0.62.4 checked **5,347 distinct states** to depth 14
with an empty queue and no step bound. All seven safety invariants
passed. Three separate searches through `step` reached a successful
release and confirmed destruction, a purge while the source drains
with a successor prepared, and a purge during a successor read.
See the [requirement map](../MODEL_MAP.md#conditional-kv-handoff).
The model SHA-256 is
`8064571f537d8f08818b50fe3f65b766cb96ed54b4aff83d53fa433607050a2c`.

For a separate sensitivity check, run
`sh formal/quint/check-handoff-controls.sh` from the repository root.
All ten isolated model changes triggered their expected failed assertion.
The script leaves the tracked model untouched.

These checks assume trusted time, accurate interruption and revocation
signals, an honest local controller, authenticated inputs and atomic
durable ownership changes. A fresh decision includes proof, policy and
confirmed replay checks. A matching receipt summarizes all copies.
The graph models one worker at a time, one inference per channel and
one handoff. It checks neither cryptographic messages nor network
delivery, storage recovery, physical erasure, performance or eventual
progress. An inaccessible allocation can remain pending indefinitely.

## Composite attestation

[CompositeAttestation.qnt](CompositeAttestation.qnt) models
[SSOT §11.3](../../docs/SSOT.md#113-optional-composite-attestation-profile)
for two requests on one channel sharing a protected GPU. Each has a distinct
task, nonce, execution context and earliest deadline (1 or 2). The clock
runs from 0 to 2. Independent local assignments fix the target. The model
varies the reported CPU and GPU bindings and separately samples the worker,
path, context, model, generation and recipient at input, submission and
output. Each change is a single alternative to the expected value, with
an additional matched but unauthorized GPU pair at appraisal.

| Invariant | Observed property |
| --- | --- |
| `bothAppraised` | No permit without support, acceptance, both current appraisals and the matching protected peer. |
| `exactTarget` | No actual transfer, submission or release on a different request, target or recipient. |
| `ordered`, `oneShot` | Each effect follows its predecessor. Duplicate messages cannot repeat an effect. |
| `noLateUse` | Neither issuance nor use at or after the request cutoff or shared fence. |

Quint 0.35.0 with TLC via Apalache 0.62.4 checked **486 distinct states**
from one initial state (depth 12, empty queue, no step cap). All five
invariants and thirteen named runs passed. Two searches through `step`
reach both successful releases and, separately, request 1 still running
at its cutoff while request 2 has released. The named `cutoffTest` also
attempts the late release and checks that only the other request can
continue.

In isolated controls, removing the report-to-peer check failed
`sameChallengeTest`. Skipping the target comparison at submission failed
`queuedDiversionTest`, `newGenerationTest` and `changedModelTest`.
Dropping the recipient check failed `wrongRecipientTest`. Allowing use
at equality failed `cutoffTest`.

The model assumes trustworthy observations, atomic check and use, a
single output per invocation and an effective irreversible fence. A
restart retires both permissions. A new attempt in a new session is
covered separately in [Tamarin](../tamarin/README.md#composite-attestation).
The finite search does not establish progress, detection latency, key
retirement or physical GPU isolation.

## Single-request llama.cpp

[LlamaCleanup.qnt](LlamaCleanup.qnt) models [LC-01 through LC-03](../../docs/SSOT.md#1131-single-request-llamacpp-on-nvidia)
for one accepted job and one slot. Two target values represent the
approved execution and a changed one. Each observation can be valid
or invalid. The graph collapses repeated tensor operations into one
upload, execution and download. It orders cleanup facts logically,
independent of scheduling between the two pipes and HTTP.

With Quint 0.35.0 and Apalache 0.62.4, TLC explored the finite graph to
exhaustion in 34 distinct states at depth 10. `oneAttempt`, `executed`
and `verifiedRelease` held. Separate searches reached a successful release
and cleanup under a fence without release. In a control copy, permitting
release directly after the receipt violated `verifiedRelease` at depth 8.
The six explicit runs also cover a different peer, stale cleanup,
remaining tokens, a lost receipt and cancellation. The model assumes the
truth of observations, valid v1 admission and an effective device fence.
It proves no liveness, hardware behavior or cross-session KV policy.
