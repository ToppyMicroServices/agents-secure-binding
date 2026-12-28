# O09 application checks for the Linux reference build

## Boundary

Use the [O09 proposal](o08-o09-application-evidence.md#o09) tracked in
[#110](https://github.com/ToppyMicroServices/agents-secure-binding/issues/110).
The application must keep execution evidence and derived fields out of ordinary
diagnostics, metrics, traces and outbound propagation. It must still support
authorized verification, recovery and audit. A missing log cannot prove that
nothing happened. [SSOT §§17, 19 and 23](SSOT.md) apply. This is an application
check with synthetic effects. It adds no ASB message or v1 requirement.

The reference includes Linux S3 Preview, the least-privilege HTTP fixture,
Human Preview and the local Cocos boundary at main
`f14e0c178a02fb49122c134a9ff6a1e5d8d82de3`. The combined test base
`0ff19b55c915938cc3a82b01f5e3c023899546b3` includes the exact
[#120](https://github.com/ToppyMicroServices/agents-secure-binding/pull/120),
[#125](https://github.com/ToppyMicroServices/agents-secure-binding/pull/125) and
[#130](https://github.com/ToppyMicroServices/agents-secure-binding/pull/130)
heads. Keep the criteria in those reviews. The application boundary excludes
other builds, the earlier S3 release, site-specific forwarding, external
subscriber policies, remote acknowledgements, timing channels and physical
power loss. Deployment owners need independent evidence for those boundaries.

## Required observations before acceptance

1. **O09-D / O09-P.** Follow the [counter scenarios](o09-reconciliation-diagnostics.md).
   A readable line alone cannot establish successful sync. Count a successful
   append only after a full write, sync and close, and a lost acknowledgement
   only after that success. Inject write, sync and close failures as separate
   negative controls. Denied execution must do no work. After authorized
   terminal readback, revoke current authority and require a dedicated proof
   obtained before revocation to return only the fixed denial. Neither stored
   receipts, dispatch counts nor lookup counts may change. Keep both genuine
   TLS log controls. Require all six scenarios in separate test processes and
   the same-input pair together. Check complete stdout against the expected
   Go test lifecycle, empty stderr and exit zero. Missing, skipped, duplicate,
   truncated or additional output fails. Keep subprocess output private.
2. **O09-S.** Retain the [authorized S3 pair and lost acknowledgement](o09-cocos-status.md).
   Use a connected collector with transport credentials but no recovery
   authority. Require only a fixed rejection on attempted result readback,
   alongside the existing GET and POST metrics controls. Require fresh
   protected readback, no extra worker calls and no change to ordinary
   events. Exercise the same distinction on the built binary. Keep status,
   health, check, backups and inspect output on the private operator channel.
   For the installed systemd unit require one validated journal envelope per
   stopped-copy outcome and different observed invocations. Unknown metadata,
   a missing observation or an incomplete command cannot pass.
3. **O09-Q.** Hold the S3 writer while filling the bounded queue. Vary
   protected success, refusal and unknown results. No event, suppression
   delta or outcome change may follow from those results. Confirm suppression
   with an ordinary overflow, then check complete delivered diagnostics on
   recovery. Independently check that a full Cocos runner queue applies
   backpressure, drains in order once released and retains the warning.
   A stalled sink cannot be claimed as delivered. Keep shutdown bounds.
4. **O09-M.** Compare the actual Cocos State and Result middleware for
   different synthetic results and a service error. Pin the complete
   Prometheus families, labels, sample counts, quantiles, sums and clock
   fields under controlled time. Observe the existing gRPC server stats
   handler with test-only in-memory instrumentation. Require a successful
   role-authorized read of two different payloads and a denied non-consumer
   with zero result bytes. Require positive span and metric capture,
   check method, transport status, allowed endpoint metadata, cardinality
   and duration, and reject extra result-related fields or events. This
   tests the hook. It does not establish a deployed exporter. Preserve the
   [VM controls](o09-cocos-result-separation.md) including the authorized
   consumer, denied readers, separate worker ledger and ordinary diagnostics.
5. **O09-R.** Recheck the [Human binary](o09-human-preview-output.md),
   [supported recovery paths](o09-coordination-recovery-scope.md), fake CLI
   and HTTP projection, and [successive VM jobs](o09-cocos-next-ingress.md).
   Verify the source and configuration for each separate process. Classify
   unconnected destinations explicitly. Require Linux reference evidence for
   the named controls, including negative tests that remove observations.
   Require clean fixed-source independent replay and applicable CI before
   integration. Preserve prior failures as evidence. Skips never count.

Use synthetic data, private temporary storage, local sockets and NIC-less
guests. Do not run live provider tests or use a shared host service manager.
The initial plan preserved all state transitions. A failed sustained VM
wave added the [R5 stop handoff](o09-cocos-ready-load.md#immediate-state-after-a-successful-stop-o09-r5)
as a separate requirement. Keep authorization and cryptography unchanged.

### Additional gRPC observation

Use the workspace's actual agent server, client stats handlers and signed
Result method over a private Unix socket. A test-only backend supplies two
successful byte strings of different lengths and two private errors with
the same RPC code. An unrelated role must get no bytes. Keep RPC results
and error details intact for the authorized caller. Compare both client
and server observations. The allowed telemetry consists of the method,
RPC system, status code, endpoint, independently generated span identities
and timing. No free-form result text in span status, events, attributes or
metric dimensions. Fail if either side disappears. Establish a failing
observation before any product edit. The default commands install no
collector for these hooks. A recording SDK in the test does not prove an
export in a running deployment. Replay all five cases with the pinned
instrumentation's default, `rpc/old` and `rpc/dup` conventions. Require
one duration family per side for a single convention and two per side for
dual reporting. The consumer must retain the correct `file-size` header.

### Same decision with and without the acknowledgement

Keep the six separate recovery processes and the combined lost-commit
and lost-refusal process. Add an eighth observation for the ordinary
success and lost-commit cases in one process. Start each with a fresh
copy of the same closed database and the original authority and keys.
Require the same operation, request, one successfully synchronized
increment and identical final evidence. With the acknowledgement, require
immediate success and no lookup. Without it, require UNKNOWN and the
full four-query recovery sequence. No second dispatch is allowed. Apply
the same diagnostic and revocation checks to both runs. Separately
exercise the checker with a missing member of the comparison.

### Library logging controls

The Cocos agent already overrides the shared State and Result logger.
Its two protobuf handlers copy the message and omit structured attributes.
Check the reusable components separately with a capturing JSON handler
that keeps attributes. For two private results, a failure and a denial,
require one fixed State debug record and one fixed Result info record.
The caller must receive the original state, bytes and error. Use the
disabled algorithm as a local failure control through the runner and
agent. Require their existing error and warning messages, the Failed
lifecycle event and the error on consumer readback. No runner response
text or extra attributes may appear on these two log records. Preserve
the distinction between these worker diagnostics and authoritative
execution evidence. Do not run Docker or access a provider.

## What the checks establish

| Path | Observation | Limit |
| --- | --- | --- |
| [Counter over mTLS](o09-reconciliation-diagnostics.md) | A separate file records an increment or an explicit refusal. After loss, only a new authorized lookup with one unambiguous answer can resolve the record. The HTTP error log has two positive controls per case. | The callback registration is a fixture. [TaskCoord and HumanRelay](o09-coordination-recovery-scope.md) have separate library controls and no identified product caller for this lookup. |
| [S3](o08-o09-application-evidence.md#o09) | Protected receipts, real Serve wiring with a local executor, fixed outbound CLI and HTTP projections, queue pressure, a built binary and an installed service in CI. | The stopped copies establish readback. A production S3 executor has no trusted lookup for an unknown result. Local runs alone establish no journal receipt. |
| [Human Preview](o09-human-preview-output.md) | Authorized approval and refusal with the reply delivered or lost after a local commit. A separate SQL reader observes committed changes. The client receives the recovery path. | The reader shares SQLite's failure domain. Protect both CLI streams. A receipt filename can contain a pre-decision ID and link records. This is distinct from deriving a field from a result. |
| [Cocos](o09-cocos-result-separation.md) | Admission by the local forwarder, delivery to the configured synthetic CVMS peer, signed result reads, denials and independent worker markers. [Shutdown](o09-cocos-shutdown.md) and [concurrency](o09-cocos-ready-load.md) have distinct checks. | Worker exit and the existing failure-only diagnostic remain observable. They do not prove a §25.1 effect. The peer's mTLS identity provides no subscriber grant. There is no downstream subscriber or durable receipt implementation in the checked path. Workers must keep private data out of their own output. |
| [Cocos observations](../integrations/cocos/cmd/agent/observations_test.go) | The registered Prometheus middleware, forwarded and local State and Result messages, and both [recording gRPC hooks](../test/cocos/observer_linux_test.go) are checked independently. | RPC status and endpoint timing remain observable. An in-memory SDK records the hooks in the test process. Default Cocos commands do not install this exporter. |

[Manager](../cmd/manager/main.go) installs its own
[Prometheus route](../manager/api/http/transport.go) and
[OTLP/HTTP provider](../internal/runtime/tracing/tracing.go).
It registers ManagerService. The checked S3 and Cocos commands do not send
their receipts or stream records to this process. No manager export test
is credited. Adding a shared process, service registration, new observer
or downstream routing requires a new capture at that boundary.

### Observed regressions

* At `c4f54a0e46cba65d1992b0aeb696378eeb95ad9b` the two successful
  payload checks passed. Both worker errors were copied into the server
  and client span descriptions. The denied client description also had
  free text. These were local SDK observations, with no network collector.
  The [stats adapter](../internal/runtime/grpcstats/result.go) preserves
  endpoint and status information for Result without giving the observer
  message contents, trailers or free-form status details.
* At `84414c94833e0fecf8c06e0670d1daa659edd479` the JSON logger saw four
  state strings, both caller errors, and two copies of the disabled
  algorithm response. The ordinary Cocos protobuf handlers had already
  omitted attributes. The reusable [logging middleware](../agent/api/logging.go)
  now emits the same method diagnostics as the agent. The standalone
  [module](../integrations/cocos/go.mod) uses that middleware. Its
  first pin was `37f52afd18e6e81e71f3d84ee3db6af21cdc11b9`.
* The stock VM receiver rejected a state immediately after successful
  stop. The [R5 controls](o09-cocos-ready-load.md#controlled-result-and-repair)
  reproduced two ordering defects. The standalone pin at
  `d24250260beccf6d34a58c4ebbfc865763395d1a` includes the synchronous
  handoff and a stricter test of the separate legacy constructor. That
  test previously accepted a context deadline as a transition error.
* A later [failed Ready and signed read](o09-cocos-ready-load.md#diagnosis-and-verification)
  identified a pipe wait error even after the warning and ledger append.
  The Linux runner joins both local copies and distinguishes a finite
  tail from an open descriptor. Nonzero worker exits, short writes and
  genuine I/O failures remain failures.

## Replay

Use a clean checkout, Linux amd64, Go 1.26.12, CGO, GNU sync, a cached
module graph and an ordinary unprivileged account. The first two Go test
commands also reproduce the two earlier failures at their respective
commits. Run the [binary and authorized S3 checks](o08-o09-application-evidence.md#reproduce-offline-on-linux)
and the [coordination controls](o09-coordination-recovery-scope.md#reproduction-and-expected-controls)
separately. The CI check requires all named cases from the
[reference list](../scripts/check-asb-linux-reference.py), including the
tagged offline fixture. Skipped, missing or duplicate required cases fail.

```sh
export GOENV=off GOTOOLCHAIN=local GOTELEMETRY=off GOPROXY=off
git show -s --format='%H %T'
go test -race -count=1 ./test/cocos -run '^TestO09ResultObservers$'
go test -race -count=1 ./agent ./agent/api -run '^TestO09(Read|Worker)LogBoundary$'
go test -race -count=1 ./internal/runtime/grpcstats ./test/cocos ./cmd/computation-runner ./cmd/log-forwarder
go vet -tags=cocos_vm ./test/cocos
(cd integrations/cocos && GOWORK=off go test -race -count=1 ./cmd/agent)
go test -race -count=1 ./cmd/asb-human -run '^TestPreview(BinaryRecovery|BinaryOutputControls|OutputControls|RecoveryOutput)$'
python3 -B -m unittest discover -s scripts -p test_check_asb_linux_reference.py
```

The [VM commands](o09-cocos-ready-load.md) require the pinned Debian
package cache. Use only the disposable guests for the guest test. The
[Linux job](../.github/workflows/aws-s3-linux.yaml) runs the installed
systemd test on a disposable runner. Keep the actual job result, source
tree and binary identity together. The Cocos handoff preserves the legal
state sequence and changes when it is committed. The Quint checks cover
the queue, ingress, local handoff and output copies. They do not prove
information flow.
No ASB authorization or cryptographic operation changed.
