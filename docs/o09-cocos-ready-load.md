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
