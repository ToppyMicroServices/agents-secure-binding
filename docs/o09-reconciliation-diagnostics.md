# O09 diagnostics during authoritative recovery

## Frozen scope and inputs

This is one observation of the existing [O08 HTTP counter](../pkg/leastprivilege/asbbinding/effect_boundary_linux_test.go)
on Linux. No new operation, production reconciler, authorization rule or
protocol transition is proposed. The IDs below are local acceptance checks
under [O08 and O09](o08-o09-application-evidence.md). The repository
[SSOT](SSOT.md) §§17, 19 and 23 requires independent outcome determination,
limits correlation and preserves actionable diagnostics.

- Base `1c32699f9faee08098f92e57abda92d104eeb2e8`. The counter's test
  configuration registers an executor and a trusted ledger reader. It uses
  the real ASB HTTP handler, loopback mTLS, fresh challenges and SQLite.
  The ledger is a separate synced file with no deduplication.
- [#111](https://github.com/ToppyMicroServices/agents-secure-binding/pull/111)
  at `0de48e2c913f44cdf8b89bd2aaa37cf91198df61` has a service test with
  an in-memory ledger. Its service_test.go already matches this base and
  [#125](https://github.com/ToppyMicroServices/agents-secure-binding/pull/125)
  at `a4ff5a02e7d36a1c418b6bad386f8543ed7596d3`. The Linux HTTP counter
  is present on this base and #125, absent from #111. Reuse it.
- [S3 Serve](../internal/s3product/server_linux.go) registers an executor
  only. [Service.Reconcile](../pkg/leastprivilege/asbbinding/service.go)
  can return an authorized stored result. A missing external reader leaves
  an uncertain result unresolved. The #125 S3 fixture cannot resolve that
  case. There is no production registration of this counter. The HTTP
  fixture's server error logger normally writes to a discard sink.

## Acceptance criteria fixed before the test change

1. **O08-A admission.** Existing revoked and changed-policy scenarios must
   deny execution with HTTP 403, zero dispatches, no ledger line and no
   execution record. The acknowledged case must dispatch once, commit once
   and return a matching terminal receipt. Require zero downstream lookups
   after terminal readback.
2. **O08-R recovery.** In the lost-reply case the authority syncs one exact
   operation ID and request digest before withholding the acknowledgement.
   Require HTTP 409 and UNKNOWN with no stored evidence digest. Reopen the
   store and recreate the server. An exact retry must leave dispatches at
   one and lookups at zero. Retain all current refusal checks. A first
   authorized but unavailable lookup and another retry must keep UNKNOWN.
   A fresh authorized second lookup must confirm the exact single line,
   yielding HTTP 200, SUCCEEDED and its receipt digest in SQLite. Further
   execute and reconcile calls must return the same receipt with one
   dispatch, one line and two downstream queries total.
3. **O09-D diagnostics.** Capture the existing Go HTTP server ErrorLog for
   the entire scenario, including both servers across restart. Require a
   real benign missing-client-certificate diagnostic before the first
   authorized request and after the last request in each case. Both probes
   must be refused. Require exactly two complete newline-terminated records
   in probe order, each matching the fixed Go 1.26.12 handshake failure
   text and the independently observed loopback address and port of that
   probe. Only those endpoint values may vary. No additional bytes, fields,
   events, outcome labels, IDs or derivatives. Check missing, duplicated,
   extra, changed, wrong-peer and truncated captures against the same oracle.
   Retain no raw private data in failure messages.
4. **O09-P process observation.** Run each named HTTP case separately in
   the race-enabled test binary. Require exit zero, empty stderr and only
   the exact expected Go test lifecycle on stdout, allowing test durations.
   No skip, absent case or additional text qualifies. Separate test harness
   output from the HTTP diagnostic stream, private ledger, SQLite and
   authorized response. A failed or absent capture is never a pass.

These are fixed per-scenario output checks. Credentials, namespaces and
transport endpoints are generated locally. The comparison makes no claim
of identical private inputs across scenarios. Trust the test policy, keys,
clock and local storage. This is an orderly restart and a deterministic
availability change. No claim about crashes, deployment readers, timing,
metrics, tracing, forwarding, S3 recovery, other providers or Cocos ACLs.
There is no change to a state machine, cryptography or message verification.
No new Quint or Tamarin result is claimed.

## Specification boundaries

The [#109 review text §§24 and 25.1](https://github.com/ToppyMicroServices/agents-secure-binding/blob/f7f691d0859db9771ef1fe4d8fd79f862a9b3628/drafts/draft-okutomi-session-bound-agent-identity-09.xml#L925-L952)
assigns the effect-controlling application responsibility for authoritative
outcomes. It prohibits using evidence or derivatives for telemetry and
exporting them to telemetry pipelines. Its Appendix B supplies O08 and O09.
[Public -09](ietf-draft-alignment.md) §§19–20 covers log minimization,
fresh authorization, exact-operation recovery and no uncertain redispatch.
The [unpublished working -10](../drafts/draft-okutomi-session-bound-agent-identity-10.xml#L450-L466)
also identifies the enforcing component, preserves attribution on readback
and distinguishes duplicate suppression from progress. Neither text carries
the proposal's O09 identifier or its explicit derivative-telemetry clause.

## Additional criteria from pre-implementation peer review

This addendum precedes implementation and execution of the extra paired
outcomes. The original four scenarios, including the two-query lost reply,
remain mandatory. The initial baseline and #111 comparison used their
unmodified checkouts.

- **O08-P paired decisions.** Also run two lost acknowledgements against
  copies of the same closed empty SQLite image, same operation, original
  mandate, keys and request digest. Hold the diagnostic schedule fixed.
  Require one dispatch each. The independent authority must record exactly
  one synced increment or one explicit synced refusal with zero increments.
  Absence alone can never establish refusal. Require the original digest
  after restart. Recovery must read the recorded decision independently of
  the chosen test case. Require distinct evidence digests and agreement
  among the file, SQLite and authorized HTTP receipt.
- **O08-Q lookup controls.** For each additional case require denial of the
  wrong mandate/digest, wrong-purpose proof, caller outcome and reuse of
  a consumed challenge, without additional lookup. Require four authorized
  queries in sequence. Unavailable, empty and conflicting observations
  must leave UNKNOWN with no digest and no repeat dispatch. Only a new
  recovery proof and an unambiguous lookup may return SUCCEEDED or FAILED.
  Subsequent authorized calls must add neither a dispatch nor a query.
- **O09-D and O09-P** also apply to both new cases. Validate every transport
  log byte, including both observed peer addresses. This sink has no time
  field. Ports vary and are checked against the socket, so there is no claim
  of raw equality across different connections. Check refusal of extra
  fields and derived labels. The logger is synchronous and both HTTP
  servers must close before checking. S3's separate queued writer and its
  one-second Close bound are absent from this path and stay unverified.
