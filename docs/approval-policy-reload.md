# O08 current policy on restart of the Linux S3 Preview

This [#110 follow-up](https://github.com/ToppyMicroServices/agents-secure-binding/issues/110#issuecomment-8271580104)
starts from `65748b2832f58577dd0ec54bcdce8e39302c93c5`. Score it separately from
[the pilot](approval-burden.md) and the [same-process file-journal test](approval-journal-revocation.md).

## Which authority supplies policy?

The generic [execution service](least-privilege-execution.md#current-policy-and-recovery)
requires its application to supply current policy after restart.
[Policies](../pkg/leastprivilege/asbbinding/service.go#L47-L112) holds it in memory.
The [file journal](../pkg/leastprivilege/durable_store.go#L61-L68) used for
`reports.read` stores uses and execution records. No shipped loader for that
fixture was found. Reopening the directory or calling `Put` in a test cannot
establish a trusted restart path for it.

The [S3 Preview](least-privilege-s3-product.md#mandates-and-agent-interaction)
has its own SQLite journal. The operator controls the private configuration
and its parent directories. [serve --config](../internal/s3product/command_linux.go#L58-L64)
[reads](../internal/s3product/config_linux.go#L93-L121) the complete active set from
`mandates_file` on each start. [Startup](../internal/s3product/server_linux.go#L46-L113)
checks the namespace, takes the authority lock, builds the in-memory policy
and [synchronizes omissions](../pkg/leastprivilege/sqlite_policies_linux.go#L13-L57)
before serving. [The policy guard](../pkg/leastprivilege/asbbinding/service.go#L330-L360)
can deny before proof verification or admission. A retained SQLite receipt
does not authorize its caller. The SQLite revocation flag is a separate
observation from the HTTP denial.

## Frozen expectations

Use one synthetic operator, one committed read, one journal and two ordered
exact retries. Never reissue the capability, copy the database or seed a result.

1. In the test process run the existing configuration loader and server with
   only the effect replaced by the [local read authority](../internal/s3product/authorized_diagnostics_linux_test.go#L224-L315).
   Require real loopback mTLS, one authorization, HTTP 200 SUCCEEDED, one
   dispatch, four delivered bytes and a synced decision bound to the expected
   request and evidence digests. Stop and join the server.
2. Start and reap a fresh `asb-s3 serve` OS process for each row below.
   Verify the binary and distinct PIDs. Keep the original config path, profile,
   keys, namespace, journal file identity, operation, arguments and unexpired
   capability. Use a fresh channel, challenge and proof each time. Replace
   only the private mandate bundle atomically while stopped. Observe the
   original row still active after replacement and before starting again.

| Operator bundle | SQLite revoked after startup | Exact /execute reply | Extra synthetic deliveries |
| --- | ---: | --- | ---: |
| Original single mandate | 0 | 200, identical original receipt | 0 |
| Empty array | 1 | 403, only `authorization_denied` | 0 |

3. Check the full HTTP bodies. Independently read the SQLite mandate, operation
   and application-use records and compare the protected CLI `inspect` result
   after shutdown. Keep one original receipt and one linked use throughout.
   Fresh identity reservations may change. Check every ledger byte and count.
   The real retry processes use the offline fixture's denying local CLI.
   Prove its call marker works separately and require no calls during retries.
   Never supply cloud credentials or enable a provider request.
4. Require failures in disposable test copies for an omitted bundle update,
   missing or duplicated delivery, a changed receipt observation and an extra
   CLI marker. A skip, unobserved retry or missing process is inconclusive.

[O08](o08-o09-application-evidence.md#o08) covers the application effect.
This control measures terminal readback after orderly restart, with trusted
local files and a surviving test client. It does not establish persistence of
generic policy, rejection of a later rollback, revocation during dispatch,
first use after restart, recovery from a crash, distributed enforcement or
provider behavior. No product state, trust rule or protocol change is proposed.
[ReplayCommit](../formal/quint/ReplayCommit.qnt#L4-L8) abstracts policy checks
and does not model this loader or these effects.
