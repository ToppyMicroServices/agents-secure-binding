# O09 — Cocos diagnostic delivery at orderly shutdown

Scope frozen against 474d9955ffbcd62674b8677c22966c7dceb9b9e9.
[Application boundary](o08-o09-application-evidence.md) and [SSOT](SSOT.md) apply.
This is a compatibility integration check. No new ASB wire, result access,
recipient authorization or evidence requirements.

* D1. Build the standalone Cocos agent with GOWORK=off, the runner and the
  log forwarder. With INFO enabled, stop them in that order (the reverse
  of the unit dependencies), keeping a synthetic CVMS peer alive. In each
  of two isolated workloads (ordinary exit and explicit failure), require
  one local shutdown notice per process, exactly one matching forwarded
  notice per producer and no extra events or send errors. Retain normal
  logs, warning, status, authorized readback and role-denial controls.
  Observe the receiver independently of sender exit and queue depth.
* D2. Quiesce producers and finish accepted FIFO work including in-flight
  sends before successful shutdown. Acknowledge local admission separately
  from finishing the forwarder stream. Require clean stream completion at
  the updated peer. No result content, IDs or raw transport errors in
  new failure diagnostics. A known send failure must survive later success.
* D3. Use a single three-second grace period per process starting at
  shutdown, including blocked producers, handlers, retries and stream
  completion. A stalled or failed delivery must indicate failure locally
  and exit nonzero. Allow five seconds per process for the external VM
  observation including scheduling. Check blocked and failing paths with
  synthetic controls. Do not change normal retry counts.
* D4. Distinguish sender acceptance, observed CVMS receipt and downstream
  consumption. A clean half-close is a stream status, not a durable or
  per-message subscriber acknowledgment. Older peers that return a non-OK
  terminal status cannot confirm delivery. Existing retries after an
  ambiguous acknowledgment can duplicate messages. No guarantee across
  crashes, reordered service stops, blocked local files or unobserved
  external subscribers. Timing and correlation via existing computation
  IDs remain outside this test. Process exit does not prove an ASB effect.

On the baseline, four isolated shutdowns after two repetitions of each
workload emitted all 12 local notices. CVMS observed 2 of 8 expected
producer notices. All 12 processes exited zero despite six send errors.
Agent stops took 11.30–11.42 s. Repeated identical workloads differed.
