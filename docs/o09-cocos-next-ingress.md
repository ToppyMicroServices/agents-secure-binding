# O09 — consecutive Cocos computations

Acceptance frozen against `1e712827c5105c1ddbe4bc6b2e6eb0ff9674381b`.

[Agent ownership](attestation-module-migration-v2.md#L56-L60) is per computation.
[VM identity](../agent/README.md#L28-L37) outlives one run. The
[backend](../agent/cvms/server/cvm_test.go#L430-L494) accepts a different ID
after stop. A single [proxy](../pkg/ingress/proxy_test.go#L193-L216) stays
single-use. The Cocos Makefile builds with GOWORK=off. Its original v2
pin was `474d9955ffbc`. The [integrated checks](o09-acceptance.md) use
`37f52afd18e6`. Changes only to the workspace proxy would
miss the shipped agent. The existing [CVMS client](../agent/cvms/api/grpc/client.go#L312-L455)
serializes run and stop, checks the active ID and only clears it after
successful cleanup. A Stopped event alone is insufficient.

* **O09-I1** — Same guest, VM identity, agent, forwarder, runner, port and
  CVMS control channel. Finish the first job, observe its matching successful
  stop reply and ReceivingManifest, then complete a different job. Preserve
  both persistent run markers. No process restart, sleeps or replaced sockets
  by the harness. One ledger append per job, independently checked before
  and after exact private ZIP readback. Two guests reverse the synthetic
  result order. First record the failure with the unmodified product.
* **O09-I2** — Use distinct mTLS trust roots, server identities, providers
  and readers. Require the current credentials to work. Reject the previous
  TLS identity under the second configuration and a fresh second-run request
  using the previous consumer key on a valid new channel. Denied reads return
  zero bytes without consumption. Keep the original peer and provider checks.
  Preserve VM/run proof scope and the upstream single-use ID rule.
* **O09-I3** — Extend [the existing full capture](o09-cocos-result-separation.md)
  with the second job, successful stop and reset. Require one worker notice
  and six lifecycle events plus one runner warning per job, the first
  Stopped event, both stop diagnostics, the unbound state probe, and matching
  control responses. Preserve IDs, check complete decoded messages and local
  mirrors after shutdown, and compare ordinary logs between guests. Only
  ordering, validated clocks and the exact successful
  InitComputation, Algo and StopComputation duration slots may vary.
  Fail on old IDs, missing, extra or duplicate records. Keep the original
  single-job control and its mutation checks.
* **O09-I4** — Reject overlap. Discard an instance that fails before binding.
  After a successful stop allocate a new proxy from the same dependencies
  with fresh configuration. An uncertain stop must bar replacement, even
  if the old proxy would report success on a repeated stop. Check failed
  start, failed stop and concurrent transitions independent of the VM pair.

This scope assumes an honest controller, the existing persistent ID store,
the pinned proxy's startup-error contract and local synthetic mTLS. No
changes to protocol v1, authentication, cryptography, persistent reservations
or the downstream ACL. A bounded lifecycle model concerns local state only.
Hardware attestation, external subscribers, durable receipt, arbitrary
worker output, crashes and long-running resource use remain outside this check.

## Reproduction and stop observation

From the repository root, use the pinned, offline Debian cache described in
[the single-job test](o09-cocos-result-separation.md). Run both modes.

```sh
go test -race -count=1 ./test/cocos
python3 test/cocos/run.py "$DEB_CACHE"
python3 test/cocos/run.py "$DEB_CACHE" --reuse
```

The first two-job expectation counted 45 logs. The original agent also emits
one first-ID `ERROR` with text `context canceled` when StopComputation cancels
the state machine (agent/service.go lines 211–215 and 321–325). Both original
orders produced this diagnostic before the second start failed. Require it
and its mirrors, including the first ID. This is distinct from an error
closing the fixture's control stream. Each two-job guest must deliver
46 logs, 15 events and 8 control responses. Require both private results,
five zero-byte denials and both ledger entries. Require current health
before and after the old client reports Unavailable. That transport status
alone does not identify a TLS failure reason.

## Local lifecycle check

[The Quint model](../formal/quint/CocosIngress.qnt) explores two distinct
IDs and configurations, pending requests, failed binds and uncertain stops.
It checks closure under every input after ten steps from empty and includes
witnesses for both outcomes of a failed close (listener live or gone).
The model abstracts the mutex as serialization and assumes upstream
reservation and successful backend cleanup. It covers neither liveness
nor TLS or authorization. No protocol or cryptographic change requires
a new Tamarin model.

```sh
quint typecheck formal/quint/CocosIngress.qnt
quint test formal/quint/CocosIngress.qnt --backend=typescript --seed=0x09
(cd integrations/cocos && GOWORK=off go test -race -count=1 ./cmd/agent)
```
