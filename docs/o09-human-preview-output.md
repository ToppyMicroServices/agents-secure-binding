# Human Preview recovery and output checks

[O09 scope](https://github.com/ToppyMicroServices/agents-secure-binding/pull/131)
at source base `1c32699f9faee08098f92e57abda92d104eeb2e8`. This is the local
[approval application](local-human-approval.md#trust-and-storage-limits).
Its setting, decision and original response commit in one SQLite transaction.
A lost client reply leaves a durable decision recoverable. There is no external
executor acknowledgement to infer, and no TaskCoord or HumanRelay registration.

## Expected behavior before execution

- Use temporary credentials, the real Human core handler over loopback TLS
  1.3 with mandatory client certificates, the gateway client and the built
  `agent`, `resume` and `inspect` commands. Keep the proposal, receipt path,
  command IDs for mutations, credentials and initial state fixed. Give each
  case a fresh database and each attempt fresh authentication.
- Cross APPROVE and DECLINE with delivery and loss of the first gateway
  decision response. Only withhold a successful response after the handler
  returns. An exact retry must recover the same bytes. Compare the actual
  setting and independently recorded SQLite writes before and after retry.
  Each case requires one terminal decision. Approval changes the setting once
  (false/0 to true/1), refusal leaves it unchanged. A repeated authenticated
  request is allowed. Another setting write or decision is a failure.
- Keep a test-only write history using triggers and a separate SQL reader.
  This is independent of the command response but shares the database's
  failure domain. It witnesses committed rows, not rolled-back attempts,
  physical durability, or a remote effect.
- Exercise response loss separately on a live Agent status read after the
  decision. Require the original pending response on resubmission, one
  actionable unknown-outcome message and no fabricated terminal result.
  Fresh inspection and resumption must return the persisted terminal state.
  A mismatched digest must yield no result. Do not retry a new mutation.

## Observers and failure conditions

1. The submitting user gets `proposal_saved`, the receipt and the original
   proposal on stdout. Authorized status output includes the decision.
   Check these against the database and expected operation. The gateway's
   authenticated retry must preserve original command identity.
2. The [documented CLI recovery advice](local-human-approval.md#recover-an-interrupted-proposal)
   uses JSON stderr with a quoted path. Its default filename embeds a
   pre-submission operation ID and can link records. Check the whole message
   against the independently known path and fixed error. Report linkability
   separately from evidence provenance. Keep both caller streams private.
3. Require two real HTTP server diagnostics per case, bracketing recovery.
   Compare the complete log with the fixed TLS refusal lines for the two
   independently observed local peers. No recovery fields, identifiers or
   extra events are allowed. Reject missing, duplicated, altered, truncated
   and additional output. Compare CLI streams in full within each command
   and delivery condition. No time or field filtering is allowed.

An absent test, skip, lost capture or missing positive control cannot qualify
the route. Only a reproduced product defect warrants a behavior change.
This is a synthetic local check. It excludes downstream collection, reader
permissions, timing, browser presentation and power loss. The #130 transcript
automation and file sync controls remain separate.

## O09 on the built Linux server

The [application evidence rule](o08-o09-application-evidence.md#o09) also
applies to ordinary output during [recovery](local-human-approval.md#recover-an-interrupted-proposal).
The earlier handler test uses a test HTTP server and disables logger timestamps.
The following separate check requires the actual unmodified `asb-human serve`
process, its default logger and a fresh synthetic store for each case.

1. Cross the same APPROVE and DECLINE decisions with receipt and loss of the
   first decision reply. Use identical proposal, local identities and mutation
   IDs. A loopback-only test connection must observe server bytes after a
   decision becomes visible through a separate SQLite reader. Forward or
   withhold those bytes without terminating TLS or recording wire contents.
   Missing observation, a premature failure or a timeout fails the check.
2. On loss the gateway must report an unavailable response and return no
   result. On delivery its bytes must match the persisted result. Require the
   exact retry under fresh authentication and a fresh agent inspection to
   agree with that result. Require one decision, one update on approval and
   zero on refusal before and after recovery. The SQLite observations have
   the same limits as above.
3. Capture process output through clean shutdown. Require exactly one ready
   record and the startup instructions with the actual private login path.
   Verify both complete TLS diagnostics against independently recorded peers
   and valid UTC log times inside the run. Reject missing, duplicate, altered,
   added or truncated output. Do not infer a leak from private caller output
   or from an identifier generated before the decision.

Run on Linux with cached dependencies and a Go toolchain matching `go.mod`.

```sh
GOWORK=off GOPROXY=off go test -race -count=3 -v ./cmd/asb-human \
  -run '^TestPreviewBinary(Recovery|OutputControls)$'
```

The first boundary is the built core's reply to the authenticated gateway
client. Browser delivery, external dispatch, collection after stderr and
physical durability require separate observations.
