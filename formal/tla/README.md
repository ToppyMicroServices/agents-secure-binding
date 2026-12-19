# Durable gate TLA+ target model

`DurableGate.tla` is a finite, single-writer target state machine for an
application profile that adds durable replay, revocation, lease, audit,
restart, and logical-time state above the core binding acceptance rule.

It is intentionally neutral about higher-level applications. The current Go
tree does not implement this complete state machine, so the TLC result is not
implementation evidence.

## Target guarantees

The TLC configuration checks these safety claims:

- A response acknowledging lease issue or revocation is sent only after its
  replay or revocation state survives restart and its event is synced to the
  audit log.
- An acknowledged lease remains active until a later durable consumption or
  revocation retires it.
- An acknowledged consumption leaves the lease unavailable, and a revoked
  authorization has no active lease.
- At most one active lease exists for an authorization.
- Every durable mutation event is either in the durable outbox or present at
  least once in the audit log.
- A crash after audit append but before durable outbox clearing may create a
  duplicate. Audit delivery is therefore at-least-once, not exactly-once.
- Persistence or audit failure poisons the process and disables operational
  transitions until validated restart.
- Restart drains a non-empty durable outbox before returning to ready state.
- Responses use `max(observed_time, durable_time_floor)`, so acknowledged
  logical times do not decrease when the observed wall clock moves backward.

The write protocol distinguishes temporary-file write, file sync, rename,
directory sync, and memory publication. After rename but before directory
sync, recovery nondeterministically chooses the old or candidate state. An
unacknowledged request may take effect; an acknowledged request may not
disappear.

## Assumptions and exclusions

- One process owns and serializes writes.
- Lease tokens and event identifiers are fresh within the finite model.
- Audit append is durable when it completes.
- Directory sync is the assumed durability boundary. Platform evidence is
  required before applying this assumption to a deployment filesystem.
- Replay and lease expiry or pruning are omitted from this first finite model.
- Cryptography, certificates, request serialization, file permissions, lock
  acquisition, log rotation, storage exhaustion, and partial audit records are
  outside the model.
- `CHECK_DEADLOCK FALSE` is intentional for this bounded safety model. No
  liveness claim is made under repeated crashes or permanent I/O failure.

## Relationship to this repository

The public Go implementation provides `identitypolicy.ReplayCache`,
`MemoryReplayCache`, and a SETNX-style adapter. It does not currently provide
the model's unified durable snapshot, revocation and lease state, audit outbox,
or persistent logical-time floor.

Accordingly:

- no refinement mapping to current Go functions is claimed;
- `MonotonicLogicalTimeInvariant` is a target property, not a current
  implementation guarantee; and
- the TLA+ result must not be described as proof of current crash consistency
  or revocation behavior.

## Running TLC

CI uses Java 21 and the [v1.7.4 JAR](https://github.com/tlaplus/tlaplus/releases/download/v1.7.4/tla2tools.jar)
(TLC 2.19, SHA-256
`936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88`)
for all three finite checks. Each runner uses a private temporary directory.
It compares the top-level `*Invariant` definitions with the active configuration
and checks completion, distinct states and an empty queue. A changed model
or bound requires review of these expectations.

| Model | Enabled invariants | Distinct states | Depth |
| --- | ---: | ---: | ---: |
| DurableGate | 11 | 1,555,674 | 47 |
| HumanIngressCommitRetry | 9 | 165,185 | 21 |
| HumanRelayDispatch | 10 | 168,100 | 17 |

These counts were reproduced with the pinned JAR on 18 December 2026.
The older result files describe earlier runs, including different builds
of the Human checker. Use a verified `tla2tools.jar`:

```sh
TLA2TOOLS_JAR=/path/to/tla2tools.jar \
  JAVA_BIN=/path/to/java \
  sh formal/tla/run.sh
```

See `RESULTS.md` for the exact recorded toolchain, bounds, and state counts.
The recorded run is bounded exhaustive evidence for that configuration, not
an unbounded proof. `TLAPS_PLAN.md` records the separate unbounded-proof plan.

## Human Coordination target models

`HumanIngressCommitRetry.tla` starts after proof verification. It separates the
durable journal state, Worker control phase, external-effect ghost history, and
the outcome observed by the caller. It checks an immutable
operation-ID/request-digest binding, proof consumption on every exact retry, a
single effect attempt, crash cutpoints before/during/after the effect, response
loss after a terminal commit, preserved unknown outcomes, conflict rejection,
and evidence-gated reconciliation.

`HumanRelayDispatch.tla` checks two one-intent grants, two racing Workers,
grant-scoped revocation and dispatch ordering, crash cutpoints around the
provider callback, exact acknowledgement-to-intent binding, at most one
provider callback, preservation of an unknown callback outcome, and trusted
evidence before reconciliation. A reconciled `NO_EFFECT` remains
`DISPATCHING`; the current status vocabulary
does not authorize an implicit requeue.

Run SANY and TLC for both finite configurations with:

```sh
TLA2TOOLS_JAR=/path/to/tla2tools.jar \
  JAVA_BIN=/path/to/java \
  sh formal/tla/run_human.sh
```

The models treat journal writes and dispatch reservations as atomic, but do not
make an external effect atomic with those writes. Ghost effect/provider truth is
never used by an implementation action; only the modeled environment may turn
it into trusted reconciliation evidence. The single-host SQLite transaction,
Linux file-backed dispatch and trusted reconciliation interface cover parts
of these contracts. They do not establish durable agreement across hosts or
the truth of a live provider's history. No refinement to current Go code is
claimed. See
`../HUMAN_COORDINATION_MAP.md` and `HUMAN_RESULTS.md` for the mappings,
assumptions, exact finite bounds, and recorded results.

## Distributed state and coordination

These finite target contracts have different assumptions. Their conjunction
is not a proof about a single deployed system.

| Question | What held in the checked graph | Boundary and control |
| --- | --- | --- |
| [Replay after repeated failures](ReplayRecovery.md) | Single use with serialized 2-of-3 decisions and durable quarantine. Physical retention with at most one unrepaired loss. | Restoring both copies before repair loses the mark. Withholding decisions can preserve single use while progress stops. |
| [Revocation at every verifier](RevocationVisibility.md) | A read after local notice refuses. An atomic authoritative decision respects the cutoff. | A partition can delay notice indefinitely. Even an online check can precede a later decision. |
| [Exactly one external effect](ExternalEffect.md) | A journal limits repeated delivery. A stronger contract also achieves progress with a durable queue, atomic receiver and fairness. | A crash can leave zero effects. Redelivery to a receiver without deduplication can cause two. |
| [Human, Gateway and Delegation](CoordinationChain.md) | The one-level composition preserves responsibility, scope, both replay reservations and recovery provenance. | Both authenticated hops and an atomic transaction are assumptions. The Go integration covers one Human-facing Actor. |

From the repository root use the TLC 2.19 jar and checksum in the
[formal workflow](../../.github/workflows/asb-formal.yaml).

```sh
export TLA2TOOLS_JAR=/absolute/path/to/tla2tools.jar
export TLC_REPORT_DIR="$(mktemp -d)"
sh formal/tla/run_boundaries.sh
```

The runner checks six complete state graphs and 17 separate counterexample
or reachability runs. A positive reachability test asks TLC to refute the
absence of the desired observation. The runner requires the expected
exit status and diagnostic, including the named invariant for a safety
failure. Set the optional report directory to keep configurations and
traces. They contain only model data. The state counts are per configuration
with one TLC worker. Cyclic graphs have no fixed step cutoff. Domain sizes,
failure assumptions and liveness conditions are given on each model page.
