# External operation effects

[ExternalEffect.tla](ExternalEffect.tla) checks one admitted business operation
under three recovery contracts. Its safety criterion is at most one material
effect. Its progress criterion is eventual application. Exactly once requires
both for the same operation. Eventual local confirmation is a further property.

The conservative journal can uphold safety while leaving an admitted operation
unapplied. The sender can crash immediately after committing RUNNING, before
any delivery. Restart leaves UNKNOWN with zero effects. A crash immediately
after delivery leaves the same local state with one effect. In the absence of
authoritative evidence, the sender cannot distinguish these histories. Retrying
unconditionally can duplicate the second effect. Waiting indefinitely leaves
the first operation unexecuted.

## Contracts and scope

- **Journal** follows the recovery boundary in [SBAIP-09 §20](https://datatracker.ietf.org/doc/html/draft-okutomi-session-bound-agent-identity-09#section-20).
  The sender records the start once. Recovery can look up a trusted matching
  receipt. UNKNOWN cannot trigger a second call. A missing receipt leaves the
  outcome unresolved. The model gives the provider a durable positive receipt
  whenever the effect commits, which permits a separate check of reconciliation.
- **Atomic** is a hypothetical stronger contract. One local transaction starts
  the operation and enqueues one durable command. The queue may redeliver that
  same command. The receiver atomically checks a stable operation key, applies
  the effect once, and persists the receipt with that key and digest. Repeated
  delivery returns the existing receipt. The atomic boundary must include the
  actual external effect. A local deduplication table followed by a separate
  remote call does not establish this contract.
- **Plain** keeps the queue and removes receiver deduplication. It is the
  control for repeated application. Neither queue case authorizes retrying
  an unresolved non-idempotent call under the Journal contract.

Every state has the same scoped operation identifier and canonical digest.
The provider applies each new delivery successfully. Authority remains valid
and recovery lookups are authorized. Durable state survives worker crashes
without rollback or expiration. The worker can fail before delivery or after
the provider commits but before local confirmation. Losing the reply at the
latter boundary leads to the same recovery state. The model omits multiple
workers, changed requests, live credentials, permanent provider rejection,
in-flight network copies, backup restoration, and finite deduplication TTLs.
The [Human ingress model](HumanIngressCommitRetry.tla) separately covers
request conflicts and concurrent operation identities.

The independent counters record provider arrivals and committed effects.
Both saturate at two, meaning two or more. They never enable a protocol action.
The receiver's matching receipt and the worker's local result are separate
state. This finite abstraction permits arbitrarily many crash and restart
cycles. It supplies no latency bound.

## Results with TLC 2.19 and one worker

| Configuration | Expected result |
| --- | --- |
| [Journal](ExternalEffect.cfg) | 8 distinct states, depth 5. Four invariants hold. A committed effect eventually becomes known under fair, authoritative lookup. |
| [Atomic](ExternalEffectAtomic.cfg) | 11 distinct states, depth 8. Three invariants hold. Application and local confirmation both eventually occur under the stated fairness assumptions. |
| [Missing](ExternalEffectMissing.cfg) | TLC exit 13. Journal violates EventuallyApplied. Start, crash, restart, then stutter in UNKNOWN with zero effects. |
| [Duplicate](ExternalEffectDuplicate.cfg) | TLC exit 12. Plain violates NoDuplicateInvariant. Delivery, crash, restart and redelivery apply two effects. |
| [Redelivery](ExternalEffectRedelivery.cfg) | TLC exit 12. The deliberately negated witness NoRecoveredRedelivery fails. Atomic reaches DONE after two deliveries and one effect. |
| [Weak](ExternalEffectWeak.cfg) | TLC exit 13. Atomic violates EventuallyApplied with weak fairness alone. A crash and restart cycle preempts every delivery. |

Both successful graphs exhausted their queues. The other configurations ask
TLC for specific counterexamples. They must produce the indicated property
failure and trace. A failed parse or an incomplete run gives no evidence.

FairSpec requires continuously enabled starts, restarts and positive lookups
eventually to run. It also requires delivery and reply recording to succeed
when their opportunities recur infinitely often. WeakSpec replaces these last
two assumptions with weak fairness, which permits repeated interruption.
Terminal states can stutter. Deadlock checking is disabled. The state invariants
apply to reachable prefixes independently of fairness.

## Reproduction and implementation observations

Copy the module and configurations to an empty work directory. With the
verified jar on an absolute path, run each configuration separately there.
For example, the successful Atomic case uses

```sh
java -Xmx1g -XX:+UseParallelGC -cp "$TLA2TOOLS_JAR" tlc2.TLC \
  -workers 1 -config ExternalEffectAtomic.cfg ExternalEffect.tla
```

From the repository root, the following local Go tests check selected journal
behaviors. Go 1.26.12 on Linux amd64 passed six tests and four subtests with
the race detector.

```sh
GOWORK=off go test -mod=readonly -race -count=1 -v \
  -run '^(TestO08AdmissionAtEffectBoundary|TestUncertainEffectNeedsAuthoritativeReconciliation|TestOperationSessionV2ExecutesAtMostOnceAcrossFreshAuthentication|TestOperationSessionV2RecoversLostCompletionResponseWithoutReexecution|TestOperationSessionV2MarksExecutionFailureIndeterminate|TestOperationSessionV2DoesNotStartAfterAcceptanceExpiry)$' \
  ./pkg/leastprivilege/asbbinding ./examples/a2a-multiprocess
```

The [O08 fixture](../../pkg/leastprivilege/asbbinding/effect_boundary_linux_test.go)
counts dispatches and reads independent synced increments. It observes one
effect across a lost reply, restart, exact retry and authorized recovery.
It also observes zero dispatches when policy changes or authorization is
revoked before admission. The [A2A tests](../../examples/a2a-multiprocess/operation_acceptance_v2_test.go)
count invocations and read the journal during recovery and expiry scenarios.
These checks use synthetic providers. No external service or production
receiver was qualified for the Atomic contract.

The [subprocess test](../../examples/a2a-multiprocess/operation_crash_v2_test.go)
also stops a real worker inside its callback immediately before or after
one synced file append. A separate parent reopens the file journal and
reads both the journal and the independent sink before and after retry.

```sh
GOWORK=off go test -mod=readonly -race -count=1 ./examples/a2a-multiprocess \
  -run '^TestOperationSessionV2CrashAtDispatch$'
```

Both branches leave the same operation in RUNNING. The sink shows zero
or one effect respectively. Neither retry invokes the callback again.
The synthetic replay keys exercise session logic only. The model's UNKNOWN
represents unresolved knowledge and does not imply that the Go record
changes its stored status on restart. The model's receiver arrival count
also differs from callback entry, which precedes the material effect in
both subprocess cases. This check covers process exit, excluding host power
loss, real provider behavior and automatic authoritative lookup.
