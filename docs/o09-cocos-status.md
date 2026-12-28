# O09 application status, receipts and ordinary diagnostics

## Scope and recipient policy

Base [0e6a06d](https://github.com/ToppyMicroServices/agents-secure-binding/tree/0e6a06d37493e8d80a0f3303b8c0acad7bc96d7e).
This application test follows [SSOT §§19 and 23](SSOT.md) and the
[review proposal §§24 and 25.1, Appendix B O09](https://github.com/ToppyMicroServices/agents-secure-binding/blob/f7f691d0859db9771ef1fe4d8fd79f862a9b3628/drafts/draft-okutomi-session-bound-agent-identity-09.md#L867-L915).
The proposal is distinct from the [published draft](ietf-draft-alignment.md).
No separate Cocos subscriber SRS or FRD was identified here. Application
owners must keep outcome evidence and derived fields out of ordinary logs,
metrics, traces and exports. This test changes no protocol or runtime policy.

| Recipient | Allowed use and evidence required |
| --- | --- |
| Cocos lifecycle subscriber | A current grant for the computation and status audience would permit the necessary state and status, origin, timestamp and scoped routing ID. Preserve such notifications. No result, evidence digest, free-form failure detail or downstream access follows from that grant. Subscriber authorization remains unverified. |
| Cocos result consumer | Require the [manifest consumer role](../agent/auth/auth.go) and [method-bound proof](../agent/api/grpc/interceptors.go) before [result consumption](../agent/service.go). This does not grant status subscription. |
| S3 authorized requester | Use the bound actor, mandate, mTLS peer, fresh proof for each method and capability for execution. Permit the operation receipt on authenticated HTTP responses. A conflict on an unresolved read must carry no receipt. |
| Local S3 operator | Permit the exact protected record via [inspect](../internal/s3product/command_linux.go) using the operation ID and request digest. Private store access is assumed. This check cannot establish deployment reader ACLs. |
| Ordinary diagnostic reader | In the bounded S3 scenario require exactly the fixed shutdown event below. Exclude any operation-correlated status, ID, payload, digest, derived label, count difference or other field. Preserve the benign diagnostic. |

### Cocos applicability

[Agent](../agent/service.go#L1094-L1175) reports computation lifecycle.
Failure can also arise during preparation, the RPC or result packaging. Its
[ordinary request logs](../agent/api/logging.go) and
[runner failure log](../agent/runner/service/service.go) can depend on worker
state even when error text is fixed. A computation ID can link records.
Neither observation establishes provenance from an external effect receipt.
The [Agent](../integrations/cocos/cmd/agent/main.go) and
[forwarder](../cmd/log-forwarder/main.go) carry both events and logs toward
the [CVMS adapter](../agent/cvms/api/grpc/server.go). Peer authentication
cannot establish downstream grants. The [test consumer](../test/cvms/main.go)
supplies no production subscriber policy.

No binding from these Cocos states to a §25.1 effect record, or separate
subscriber authorization and distribution policy, was identified at this
revision. The Cocos comparison is unsupported. No CVMS event is exempted
by assuming an authorized audience. A future check needs the real operation
binding and delivery counts at status-only, results-only, unrelated and
revoked subscribers. See the later checks for [local result readers](o09-cocos-result-separation.md),
[shutdown](o09-cocos-shutdown.md), [delivery under load](o09-cocos-ready-load.md)
and [read telemetry](o09-acceptance.md). These exercise a configured peer
and local instrumentation. They cannot establish an external subscriber ACL.

## Fixed test criteria before implementation

Use one connected application path, the [S3 handler and ordinary stderr
writer](../internal/s3product/server_linux.go) through loopback mTLS.
Extend the [authorized server fixture](../internal/s3product/authorized_diagnostics_linux_test.go).
The adapter is synthetic. No AWS, live credentials, Cocos bridge, installed
unit, message authorization or state transition changes. This read-only
fixture measures delivery of four synthetic bytes, not a provider mutation.

- Hold worker program, requested range, operation, request digest, policy,
  principal, key material and initial SQLite image fixed. Use independent
  copies and fresh challenges. The synthetic authority accepts or explicitly
  refuses the same read. Require normal child exit and empty child stderr in
  every case. A worker error, absent capture or skipped case cannot pass.
- Observe a non-deduplicating append ledger independently of the HTTP result.
  Require one dispatch bound to the exact ID and digest, one synced decision
  and exact delivered bytes or zero delivery. Check again after authenticated
  retry and reconciliation. Require protected inspection with matching state
  and evidence digest for a known result. Verify the two known digests differ.
- A1 serves the read once and returns SUCCEEDED. A2 records explicit refusal,
  serves zero reads and returns FAILED. Require HTTP 200 on execute, exact
  retry and fresh reconcile, with the same stored receipt in each case.
- B2 serves the same read as A1 but drops the effect acknowledgement before
  the executor records completion. Require UNKNOWN with no evidence digest,
  HTTP 409 on all three calls and one delivery total. The S3 service
  registers no reconciler. Transition to SUCCEEDED via fresh authoritative
  lookup is outside this path. Loss of a client response after durable
  success instead requires replay of the stored success, as checked by the
  A1 retry. See [separate recovery coverage](o08-o09-application-evidence.md#o08).
- Require the whole ordinary stream for each case after server stop. Exactly
  one newline-terminated JSON record must contain a canonical UTC time in
  the observation window, stage `shutdown` and code `draining`. Compare
  complete bytes after normalizing only that time. Reject missing capture,
  unknown or duplicate fields, an outcome-dependent extra event and an
  invalid timestamp. No claim about timing, prolonged drain, deployments,
  journald metadata, metrics, traces, forwarding or other sinks.

## Offline replay

On Linux with Go 1.26.12, a populated module cache, a race-enabled build
environment, `/bin/sh` and file-scoped GNU `sync`, run from the repository
root. Keep the anchored selection. The tag exposes the local proof helpers.

```sh
export GOPROXY=off GOTOOLCHAIN=local GOWORK=off GOFLAGS=-mod=readonly
go test -race -count=1 -v ./internal/s3product -run '^TestO09CaptureControls$'
go test -race -count=1 -tags awsiam_live -v ./internal/s3product -run '^TestO09AuthorizedServeDiagnostics$'
```

The second command must run all three states. It observes the real encoder
via the writer supplied to `serveConfigured`. The synthetic child appends
separate dispatch, decision and delivery files in a private temporary
directory. Its private reply goes to the test adapter. No provider or
installed unit participates. The [separate binary control](o08-o09-application-evidence.md#reproduce-offline-on-linux)
checks process stdout and stderr with a dummy credential failure and copied
terminal records. Those copies cannot demonstrate recovery of a lost
acknowledgement.
