# O09 — concurrent Cocos guests and the Ready handoff

Freeze at `ac414a094a92b4d4bc8d5a5184f157e6bc33517a` before replay.
Keep [the result boundary](o09-cocos-result-separation.md) and
[consecutive jobs](o09-cocos-next-ingress.md). The failed #136 AB guest
identified the call site after a successful Algo upload. Both jobs call
it. The saved output cannot distinguish a 20 s timeout from a record
overflow, or a missing transition from a missing notification.

* **O09-R1**. First run three copies of the original two-job experiment
  together. Use only the pinned local binaries, loopback, synthetic mTLS
  and unprivileged work in NIC-less QEMU guests. Keep the 20 s handoff,
  50 s RPC context, 69-record cap and 140 s guest / 180 s host test limits
  for the two-job guest. No retry to convert a failed guest into a pass.
  Require a Ready from the current computation and expected producer,
  event type and status. A timeout or excess input must remain a failure.
* **O09-R2**. On failure, distinguish ordinal, timeout and overflow,
  observed lifecycle progress and independent ledger progress at the
  receiver. Only allow bounded diagnostic codes or counts in the harness.
  No raw errors, identifiers, private values or guest output. Exercise
  malformed or missing observations and mismatched identities. Require
  the existing private readbacks, old-reader rejection, exact controls,
  events and all ordinary output including local mirrors for both orders.
* **O09-R3**. Run the final build for at least 30 minutes of successive
  overlapping VM workloads. Require measured process overlap, both input
  orders, full checks on every guest, no failed, skipped or retried work,
  and at least 20 jobs per lane. Report elapsed time, guest lifetimes,
  concurrency, denominators and observed Ready delays. Keep a serial
  control. Report sustained host load separately from continuous uptime
  of an individual agent. Include a separate longer-lived agent check
  where practical. No inference about production capacity or hardware.
* **O09-R4**. Diagnose before changing production behavior. Do not increase
  per-operation timeouts, suppress diagnostics, substitute a polling success,
  or change v1 authority. Test failures stay in the record. Require a fresh
  non-author replay at the fixed candidate and all applicable CI before merge.

### Discriminating control for R2

One possible delay occurs inside the worker's stderr copy. The Linux
runner gives pipe copying one second after process exit. Warning delivery
can wait longer even when the log collector accepts the event within
the existing five-second attempt. Compare prompt and 1.5 s delayed
successful acknowledgements of that same warning, after admission by
the real forwarder, using only a guest-local test relay. No change to
the worker, transport bounds, process containment or forwarder. Require
one warning and one successful relay acknowledgement per job, the same
ledger, private result, denials and complete ordinary diagnostics. Keep
a failed worker or missed Ready as a failure. A controlled reproduction
can establish a cause of this symptom but cannot reconstruct the prior
incident. Preserve genuine worker errors and observable delivery failure
on shutdown. A queued warning is not proof of receipt.

### Observed boundary and planned repair

At test-only `eab5eefc2ac7a17114e14337f6f859e33708cccc` prompt
acknowledgements passed both guests. Delayed acknowledgements failed
both at the Ready deadline. Each had one matching ledger append, one
warning, one successful relay reply, Running/Failed and no Running/Completed.

The [stderr writer](../agent/algorithm/logging/logging.go) calls SendEvent
inside the pipe copy. The [old adapter](../agent/runner/events/adapter.go)
waits for the RPC there. After a successful worker exit, a still-busy copy
can make Go 1.26.12 `os/exec.Cmd.Wait` return ErrWaitDelay (exec.go lines
963–1006). [Linux containment](../agent/algorithm/process_linux.go)
sets one second. [Binary.Run](../agent/algorithm/binary/binary.go) returns
the error to the runner, and [the agent](../agent/service.go) publishes
Running/Failed instead of advancing to ConsumingResults. The VM observes
the outcome and the delayed reply, not the original Go error identity.

Use the existing bounded runner queue for typed events as well as logs.
Never wait for a collector reply in the worker's copy callback when
queue space is available. Keep a single sender, preserve the original
fields and distinguish local queue admission from successful delivery.
Join admitted RPCs before queue close. A failed send must survive later
success and the three-second shutdown budget still applies.

[Quint](../formal/quint/CocosRunnerQueue.qnt) models one normal worker,
one write, two small queue capacities and one in-flight send. It checks
ordering and shutdown conditions, not Go scheduling or throughput.
A full queue or stalled local writer can still block. No v1, authentication,
cryptography or message authorization change. No new Tamarin claim.

## Replay

Use the [offline Debian and Go caches](o09-cocos-result-separation.md#reproduce-on-an-offline-linux-amd64-host).
Run from a clean Linux amd64 checkout with Go 1.26.12 and Quint 0.35.0.
The VM runner builds the standalone agent with its pinned module and
the workspace runner, forwarder and receiver. Never launch the tagged
guest test directly on the host.

```sh
go test -race -count=1 ./cmd/computation-runner ./test/cocos ./internal/diagnostics
go vet -tags=cocos_vm ./test/cocos
quint typecheck formal/quint/CocosRunnerQueue.qnt
quint test formal/quint/CocosRunnerQueue.qnt --backend=typescript --seed=0x09
python3 test/cocos/run.py "$DEB_CACHE"
python3 test/cocos/run.py "$DEB_CACHE" --reuse
python3 test/cocos/run.py "$DEB_CACHE" --ack
python3 test/cocos/run.py "$DEB_CACHE" --slow-ack
python3 test/cocos/run.py "$DEB_CACHE" --wave
python3 test/cocos/run.py "$DEB_CACHE" --soak
```

The two acknowledgement modes are paired single-job controls with the
same local relay. Only the warning RPC reply is delayed. The relay counts
successful handler responses separately from the real forwarder's CVMS
delivery. `--wave` launches three concurrent QEMU processes with alternating
A/B, B/A and A/B inputs. Each guest reuses the same agent, runner and
forwarder for 16 jobs. Require 16 Ready notifications, 16 ledger appends,
16 exact readbacks, 47 zero-byte denials, 78 control replies, 354 logs
and 127 events per guest. Keep the original two-job budgets. Scale the
overall receiver budget by eight for 16 jobs plus the same 40 s host
allowance. All per-operation deadlines are unchanged.

`--soak` repeats complete waves until the sum of the three-way intersections
of the host-observed emulator intervals reaches 1,800 seconds, with at least
two waves. No other interval counts. These intervals include guest boot
and shutdown. `max_us` measures the longest time from entering the wait
after upload until the receiver observes Ready within a guest. Neither
measurement is worker CPU time. A failed wave stops the experiment.
This exercises repeated startup, rotation and shutdown under sustained
load. It does not measure a single 30-minute process or establish a
guarantee for unbounded load, retention, or downstream readers.

## Immediate state after a successful stop (O09-R5)

Freeze before the new control. At
`40dd41a13d3eba8865489b54b56d0b6c700b3d00` the serial reuse and delayed
reply pairs passed. The first sustained wave failed (exit 1). Two guests
completed 16 jobs each. One rejected the state immediately after a
successful stop reply at [the receiver](../test/cocos/guest_test.go)
lines 213, 216, 283 and 373. The bounded failure record does not tell us
the actual state, the ordinal or which interleaving occurred.

* Delay the state loop across initialization in a local control. A new
  service and a successful stop must expose ReceivingManifest immediately.
  The next valid manifest must advance exactly once, even if no receiver
  is scheduled at send time. Keep the first upload and result transitions.
  A failed stop cannot create a new lifetime. Reject stale work. Preserve
  cancellation of the old computation under the old diagnostic identity
  before clearing it. Errors and timeouts must remain observable.
* Establish a failing control before repair. Check the local transition
  model, race tests, existing shutdown and retry controls, standalone
  module identity and the unchanged VM receiver. Do not insert an extra
  poll or extend a delay. Repeat R1–R4 including a fresh 1,800 s overlap
  run from zero. Count all failures and require independent verification.
  These controls do not reconstruct the original guest schedule.

### Controlled result and repair

At `19a2eb0193456f704974bb1de4bc117edfb11b66` both new controls
failed in all three repetitions. Delaying the receiver left Idle after
successful Stop. Holding the cancellation diagnostic allowed Stop to
return success before the write finished. The old startup slept twice
around an unbuffered, nonblocking send. Neither sleep established that
Start was applied. The caller clears the shared log ID on success.

The [agent](../agent/service.go) now uses [synchronous transitions](../agent/statemachine/synchronous.go).
Each send commits state and captures the action under one lock. Actions
still run asynchronously with their existing lifetime guards. Invalid
transitions end the lifetime. Stop cancels before taking the service
lock, checks runner shutdown and joins the old diagnostic observer before
reset. It never joins an action that might need the service lock. A
deadline while waiting preserves the canceled lifetime for retry. A local
log call returning does not prove receipt by a remote subscriber.

[CocosLifecycle](../formal/quint/CocosLifecycle.qnt) checks one handoff
through the next read-ready state. It explores 44 states and 484 labelled
edges, including stuttering and retry. It assumes the old-action lifetime
guard and models parent cancellation at the restart decision. The Go
tests exercise the guard, concurrent manifests, delayed scheduling,
diagnostic blocking and retry. These checks cover neither OS fairness
nor arbitrary remote workloads. Message authorization and cryptography
are unchanged. No Tamarin result is claimed.

```sh
go test -race -count=1 ./agent ./agent/statemachine
go test -race -count=50 ./agent ./agent/statemachine -run '^Test(InvalidTransition|FirstManifestOnce|Synchronous.*|Stop(ReadyBeforeReceiverRuns|JoinsOldDiagnostic|DoesNotRestartCanceledParent|CancelsAutomaticResourcePullBeforeServiceLock|FailurePreservesCanceledLifecycleUntilTeardownConfirmed|ComputationConcurrent)|LateRunnerResponseCannotModifyNextComputation)$'
quint typecheck formal/quint/CocosLifecycle.qnt
quint test formal/quint/CocosLifecycle.qnt --backend=typescript --seed=0x09
```

For the two original regressions at the test-only commit use
`go test -race -count=3 ./agent -run '^TestStop(ReadyBeforeReceiverRuns|JoinsOldDiagnostic)$'`.
Continue with the VM commands above on the build pinning the repair.

## Longer uninterrupted run (O09-R6)

Freeze at `475abd4e471b9e79dfefac3a15001c738e0cdc7f`. The sustained
gate measures overlapping processes across waves. Separately require
one concurrent wave of three guests, each with 448 consecutive jobs
on the same agent, runner, forwarder and two streams. Alternate A/B,
B/A and A/B. Use the identical per-operation handoff, shutdown, RPC
deadlines, isolated workers and transcript checks. No retries, pauses
between jobs, provider traffic or certificate lifetime extensions.

Require 448 Ready notifications, 448 independent ledger appends,
448 exact readbacks, 1,343 zero-byte denials, 2,238 control replies,
9,858 logs and 3,583 events per guest. Verify every rotated identity
and old marker, the final job and all local copies. Reject substitution
of a stale Ready for the last job. Require positive overlap, successful
exit of every process and equal normalized logs. Measure the elapsed
time of each batch in the guest from before the first request through
the last result. Report actual durations separately from host emulator
overlap and the 1,800-second sustained gate. There is no minimum time
per batch. Keep the new batch within 3,300 seconds plus the existing
40-second host allowance. A missed bound fails the run.

```sh
python3 -B test/cocos/run.py "$DEB_CACHE" --endurance
```

## Classify a failed run before notification (O09-R7)

At `cf5836e42f1c551bb876a82659856106882bdc88` the four serial modes
passed. A separate three-guest wave failed with two passing guests.
The other guest missed Ready on the second job. After the unchanged
20-second deadline the receiver counted 63 records, one matching
Starting, InProgress, Failed and worker warning, zero Completed, and
a matching worker ledger. Neither long mode started. The independent
short wave passed at that commit. These observations do not identify
the private error, or prove that the transport dropped a notification.

* Keep that failure. After a failed Ready check only, allow one signed
  read with the current synthetic consumer and existing RPC deadline.
  Classify a known pipe wait error separately from an unsuccessful worker,
  an unavailable result and an unexpected answer. Return only a bounded
  code in the private test report. Never copy an error, credential, ID or
  payload into it. No change to ordinary telemetry. This observation
  cannot substitute for a notification, a passing guest or a retry.
* Require an isolated reproduction with a known failing stage before
  changing product behavior. Use only normal synthetic local jobs and
  controlled scheduling or a slow local writer. Check both streams,
  a real nonzero exit, incomplete I/O, cancellation and teardown where
  applicable. Preserve PID and user namespaces, bounded buffering,
  completions and genuine worker and delivery failures. No extra time
  for a Ready, RPC or shutdown and no dropping or filtering diagnostics.
* Recheck both successful and failed controls, the pinned checkout and
  full transcripts. Start new sustained and uninterrupted measurements
  from zero. Preserve the original failures separately, and require
  independent reproduction and all applicable CI at the new candidate.

### Diagnosis and verification

At the diagnostic-only commit `05a9a475ac08432340421c3e0979613b5979df66`,
three waves passed, with 227.079 seconds of three-way overlap. In the
fourth, job 13 of the B/A guest missed Ready. The worker ledger matched.
Running/Failed and the fixed warning each arrived once. The signed read
returned the exact binary execution error for Go's `exec.ErrWaitDelay`.
The two other guests passed. This was a failed run, exit 1. The read
happens only after failure and can itself add a diagnostic. No such
observation exists for the earlier job 2 failure at `cf5836e4`.

At `85158fa2e2f3e96a9d4117f69828fd7780dcdf35`, the isolated Linux
[output control](../agent/algorithm/process_output_linux_test.go) held
both destinations for 1.5 seconds. The worker exited successfully but
Go reported the same pipe timeout for a full copy, a rejected write and
a short write. Only the nonzero exit control passed. Go 1.26.12
`os/exec.Cmd.awaitGoroutines` closes the pipes after the timer fires,
waits for outstanding writes, then discards the copy result. The earlier
queue change removed the direct warning RPC from the copy path. It did
not guarantee that a local writer or copy goroutine would finish in time.

The [Linux runner](../agent/algorithm/output_linux.go) now owns the
reads for non-file output. After reaping the namespace init, it uses
the pipe's hangup indication to distinguish a finite tail from an open
producer. It drains a finite tail to EOF. An open or uncertain descriptor
gets the existing one-second read deadline. It joins both copies, keeps
nonzero exit status and otherwise propagates copy errors. A shared
comparable destination uses one pipe. A writer that never returns can
still prevent completion. No change to process isolation or admission,
the outer deadlines, the relay, or worker output policy. The standalone
agent is the RPC client. The VM builds the computation runner and
forwarder from the root checkout.

[CocosOutput](../formal/quint/CocosOutput.qnt) checks both streams after
reaping under success and failure, including late copies, deadline and
join. Its 40 abstract states and 240 labelled edges assume that a finite
pipe cannot acquire a new writer. A read deadline models the eventual
error of a still-open read. The model does not prove scheduling, kernel
behavior, delivery or a time bound on the destination.

For the Linux controls use an isolated test guest with unprivileged
user and PID namespaces available, Go 1.26.12 and CGO for race detection.
The commands use synthetic local I/O. Include the real VM tests above
separately. Do not disable isolation to run a contained worker.

```sh
go test -race -count=1 ./agent/algorithm -run '^Test(ContainedOutput.*|OutputPipe.*|ConfigureCommandRequiresAtomicNamespaces|ContainedCommand.*)$'
quint typecheck formal/quint/CocosOutput.qnt
quint test formal/quint/CocosOutput.qnt --backend=typescript --seed=0x09
python3 -B -m unittest discover -s test/cocos -p test_run.py
```
