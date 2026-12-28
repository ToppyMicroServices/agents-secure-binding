# O08 and O09 application evidence

These identifiers come from the [earlier proposal in PR #109](https://github.com/ToppyMicroServices/agents-secure-binding/blob/f7f691d0859db9771ef1fe4d8fd79f862a9b3628/drafts/draft-okutomi-session-bound-agent-identity-09.xml#L1811-L1816).
[Public SBAIP-09](ietf-draft-alignment.md) uses different sections and a
different Appendix B. These checks exercise the experimental least-privilege
application and Linux S3 Preview. Direct-Agent v1 wire bytes, verification APIs
and replay domains are unchanged. Neither a model result nor a successful
fixture qualifies a deployment.

## O08

[Admission and recovery](https://github.com/ToppyMicroServices/agents-secure-binding/blob/f7f691d0859db9771ef1fe4d8fd79f862a9b3628/drafts/draft-okutomi-session-bound-agent-identity-09.xml#L945-L952)
requires an independent observation at the effect boundary. The
[read fixture from #111](https://github.com/ToppyMicroServices/agents-secure-binding/pull/111)
tracks dispatch by operation ID. The [mutation fixture](../pkg/leastprivilege/asbbinding/effect_boundary_linux_test.go)
adds an isolated `counter.increment` operation over loopback mTLS and the
actual SQLite admission store. Each dispatch increments a separate counter
before validation. Each committed increment appends and syncs one line in a
second file with the operation ID and exact request digest. No deduplication
in this sink can conceal another dispatch.

| Case | Observation required |
| --- | --- |
| Revoke or change the policy after authorization | Execution denied, zero dispatches, no new line and no execution record. |
| Allow the increment | One dispatch and one line. The HTTP receipt agrees with SQLite and the digest of that line. |
| Commit and lose the reply | Keep `UNKNOWN` without outcome evidence, even after recreating the handler, TLS session and SQLite connection. An exact retry leaves one line. |
| Change the request digest under a second valid mandate | Reject both execution and reconciliation under the same operation ID. No new dispatch or lookup at the sink. |
| Wrong-purpose proof or caller-supplied outcome | Reject before downstream lookup. |
| First authorized lookup unavailable, next lookup succeeds | Remain unresolved until the trusted sink confirms the exact operation. Return the same terminal result on further requests, with one increment total. |

This covers a single authority with trusted local keys, policy, clock and
storage. The restart is orderly. Physical power loss, independent hosts,
partitioned writers, external fencing and an actual remote mutating provider
remain outside this exercise. The counter is test-only. S3 uses read-only
`s3:GetObject` and registers no reconciler.

## O09

The proposal's [privacy restriction](https://github.com/ToppyMicroServices/agents-secure-binding/blob/f7f691d0859db9771ef1fe4d8fd79f862a9b3628/drafts/draft-okutomi-session-bound-agent-identity-09.xml#L925-L926)
covers both execution evidence and fields derived from it. The checks extend
[the diagnostic fixtures from #114](https://github.com/ToppyMicroServices/agents-secure-binding/pull/114).
See [the reference acceptance criteria and replay](o09-acceptance.md) for
the integrated Linux check, including Human Preview and Cocos.

| Observation point | Required result and limits |
| --- | --- |
| [Diagnostics writer](../internal/s3product/o09_linux_test.go) | Compare paired synthetic receipts after lost acknowledgements. A fixed transport error proves capture. The loopback variant also requires shutdown. Missing, duplicate, unknown or altered fields fail. Only canonical UTC time and the order of independently arriving events may vary. |
| [Authorized server](../internal/s3product/authorized_diagnostics_linux_test.go) | Use fresh proofs with a synthetic executor for success, failure and lost reply. Count one dispatch each. Compare protected HTTP and `inspect` records. A lost reply stays `UNKNOWN` across retry and `/reconcile`. Only shutdown reaches the writer. |
| [HTTP recovery](o09-reconciliation-diagnostics.md) | The test-only counter checks a synced increment with and without acknowledgement, and a synced refusal. Require exact TLS diagnostics, denial after revocation and [complete output in eight child processes](../pkg/leastprivilege/asbbinding/recovery_process_linux_test.go). |
| [Queue pressure](../internal/s3product/diagnostic_pressure_linux_test.go) | Vary the protected outcome while blocking the writer. Require the same complete diagnostics and one ordinary suppression once the writer resumes. The separate blocked-sink check bounds shutdown. A return from Close alone does not prove delivery. |
| [Actual binary and systemd](../internal/s3product/qualification_linux_test.go) | A dummy STS refusal and shutdown are positive controls. Read back the same ID and request digest under success and failure on separate copies of a stopped synthetic store. Each must produce only shutdown, with the matching protected receipt and no new CLI call. Direct child stdout must be empty. The installed unit check observes the service messages in its journal namespace. |
| [Fake CLI and HTTP transport](../pkg/leastprivilege/awsiam/driver_test.go) | Repeat a fixed request with identical and different IDs, fixed signing time, fabricated credentials and varied results. Require distinct random-format STS names, reject the old operation hash, compare other CLI arguments and verify the GET target, headers and empty body. No provider is contacted. |

Direct completion of a copied SQLite record only prepares a test fixture.
The shipped product cannot turn an unresolved read into a confirmed outcome
without evidence. See the [operator procedure](least-privilege-s3-product.md#restore-and-uncertainty).

### Ordinary Linux path

- [Serve](../internal/s3product/server_linux.go) connects the HTTP error
  writer and adapter to [bounded stderr diagnostics](../internal/s3product/diagnostics_linux.go).
  The [unit](../packaging/s3/asb-s3.service) and
  [Debian example](../packaging/debian/asb-s3.service.example) set
  `LogNamespace=asb-s3` and inherit the manager's output defaults. The
  [namespace configuration](../packaging/s3/journald-asb-s3.conf) sets
  retention and rate limits. It specifies no forwarder. A site can override
  routing and reader access.
- Review the route table and dependencies together. The ordinary Go 1.26.12
  Linux amd64 build lists 224 packages. Standard-library tracing support
  is present. This server wires no application metrics or trace exporter.
  A TLS client missing ASB proof must receive a fixed 403 on recovery.
  The tests also require 405 on GET `/metrics` and 404 on POST to
  `/metrics` or `/v1/traces`. They check the complete header set, body and
  absence of trailers. Endpoint rejection alone cannot exclude outbound
  traffic. Unconnected collectors remain untested.
- Protect the SQLite store, backups, inspection commands, authorized HTTP
  responses and any retained audit artifacts. Keep them out of telemetry.
  The [systemd observation](../internal/s3product/systemd_live_linux_test.go)
  checks bounded message bodies. For the two retained outcomes the
  [envelope check](../internal/s3product/journal_envelope_linux_test.go)
  requires two distinct live invocation IDs and one shutdown record for
  each. It checks the unit, executable and arguments, transport, priority,
  PID and user/group identity against the unit and runner. It compares
  the field sets and invariant values, validating clock, instance, stream
  and cursor bookkeeping before normalization. Missing required fields,
  duplicates, arrays, unknown keys, incomplete captures and captures over
  65,536 bytes fail. The [reader](../internal/s3product/journal_capture_linux_test.go)
  distinguishes size, read and command failures without logging their data.
  Site readers, overrides, forwarding, external instrumentation, timing,
  CloudTrail, live AWS and provider-side acknowledgement loss remain open.

## Reproduce offline on Linux

Use a clean checkout and the Go toolchain in `go.mod`. The tag exposes the
local signing helpers. Keep the selection anchored to these offline tests.

```sh
git rev-parse HEAD
go version
go list -deps ./cmd/asb-s3
go test -race -count=1 ./pkg/leastprivilege/asbbinding ./pkg/leastprivilege/awsiam ./internal/s3product \
  -run '^(TestO08AdmissionAtEffectBoundary|TestUncertainEffectNeedsAuthoritativeReconciliation|TestO09[A-Za-z0-9]+|TestJournalCaptureReasons|TestProductServerRequiresMutualTLSAndASBProof)$'
bin="$(mktemp -d)/asb-s3"
go build -buildvcs=true -trimpath -o "$bin" ./cmd/asb-s3
go version -m "$bin"
ASB_QA_BINARY="$bin" go test -race -tags awsiam_live -count=1 ./internal/s3product \
  -run '^(TestO09AuthorizedServeDiagnostics|TestOfflineProductO09Diagnostics)$'
```

The [ASB S3 Linux workflow](../.github/workflows/aws-s3-linux.yaml) additionally
installs the unit on a disposable Ubuntu runner. Require the
[Linux reference check](github-linux-reference-qualification.md) for the same
source and binary. A local process capture alone leaves journald untested.
The reference check rejects absent cases and missing or duplicated journal
observations. The optional live workflow is a separate decision.
