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
