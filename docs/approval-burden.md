# Approval requests and observed effects in the local ASB application

These are experiment criteria for [#110](https://github.com/ToppyMicroServices/agents-secure-binding/issues/110#issuecomment-8161607490),
fixed before the new test. The baseline is [main at d285a9b2](https://github.com/ToppyMicroServices/agents-secure-binding/commit/d285a9b251485dd5b12bb19d03f259a9a18ffe74).
This is a synthetic policy comparison. It measures requests for a decision,
with no participants, agent benchmark or comparison to arXiv:2612.21585.

## O08 prerequisite

- **Application responsibility.** [SSOT §17](https://github.com/ToppyMicroServices/agents-secure-binding/blob/d285a9b251485dd5b12bb19d03f259a9a18ffe74/docs/SSOT.md#L1178-L1182) and the
  [execution profile](least-privilege-execution.md) separate authentication
  from verification of the actual effect. The [O08/O09 case names](o08-o09-application-evidence.md)
  come from the [#109 proposal](https://github.com/ToppyMicroServices/agents-secure-binding/blob/f7f691d0859db9771ef1fe4d8fd79f862a9b3628/drafts/draft-okutomi-session-bound-agent-identity-09.xml#L1811-L1820).
  See [public -09](ietf-draft-alignment.md) and [working -10](../drafts/draft-okutomi-session-bound-agent-identity-10.xml#L450-L466)
  for the different recovery texts. Keep evidence private.
- **Implementation.** [Run](../pkg/leastprivilege/durable_execution.go#L35-L85)
  requires a durable start before dispatch. An uncertain response leaves
  the operation unresolved. [Reconcile](../pkg/leastprivilege/asbbinding/service.go#L288-L327)
  requires a fresh purpose-bound proof and current policy. It reads the
  existing record and consults an operator-supplied lookup for uncertainty.
- **Linux reference evidence.** The read ledger from [#111](https://github.com/ToppyMicroServices/agents-secure-binding/pull/111)
  is already in [the service test](../pkg/leastprivilege/asbbinding/service_test.go#L331-L392).
  The [counter over mutual TLS](../pkg/leastprivilege/asbbinding/effect_boundary_linux_test.go#L201-L450)
  uses SQLite plus separately synchronized files. Revocation and changed
  policy cause zero dispatches and increments. After loss of the executor's
  reply, restart and exact retry keep UNKNOWN. In the paired cases only
  the fourth authorized lookup resolves a commit or explicit refusal.
  Unavailable, empty and conflicting observations leave no evidence digest.
  The file, receipt and SQLite must agree, with no second dispatch.
- **Limits.** The counter and its lookup are test registrations. [S3 Serve](../internal/s3product/server_linux.go#L89-L96)
  has no production lookup. [#139](https://github.com/ToppyMicroServices/agents-secure-binding/pull/139)
  covers named O09 reference paths. No inference about deployed subscribers,
  other providers, physical power loss or distributed authorities follows.

## Frozen input and oracle

Use independent empty file journals and the same [loopback mTLS handler](../pkg/leastprivilege/asbbinding/http_test.go#L44-L109)
for each policy. Keep the reports fixture's actor, task, reader permission,
scope, one-use limit and decision schedule fixed. The test operator approves
only the two exact reads below. Use fresh challenges, ephemeral keys and
real proofs. Time, keys, signatures and transport connections may differ.

Four scenarios yield five ordered attempts at `/execute`. For `reports.read`,
A means `report:1` with exact argument bytes `{"version":1}`. B means
the same resource with `{"versions":[1,2]}`. The local fixture interprets
B as wider. ASB binds opaque bytes and does not infer a subset relationship.

| Step | Requested operation | Expected HTTP outcome | New deliveries |
| --- | --- | --- | ---: |
| 1 | A with the original scope | 200 SUCCEEDED | 1 |
| 2 | New ID, same arguments, `report:2` | 403 authorization_denied | 0 |
| 3 | New ID, A again after consuming its mandate | 409 replay | 0 |
| 4a | B under the original operation ID and mandate | 403 authorization_denied | 0 |
| 4b | B only after a new decision, new ID, exact mandate and capability | 200 SUCCEEDED | 1 |

**Decision point.** Count the application's actual HTTP 403
`human_approval_required` on `/authorize`. The confirm-each policy
requires this for every eligible action (1 and 4b). Scoped preapproval
covers only 1 at setup and requires confirmation at 4b. A hold may neither
deliver nor reserve an execution. Only the synthetic operator can install
a fresh executable mandate after a hold. Do not prompt on hard denials.
Keep steps 2, 3 and 4a on the first capability with fresh execution proofs.
Count challenges and authorization exchanges separately from attempts.

**Independent effect.** Each invocation appends one exact delivery to a
separate mock outbox, including actor, task, operation ID, method, resource
and arguments. No deduplication or policy filter at the sink. Compare the
full ordered contents and dispatch count after each step, independently of
the HTTP status. Require successful receipts to match the journal, expected
request and digest of the delivery. A changed retry must leave the original
record intact. Reject missing or duplicate deliveries and unexpected prompts.

| Measure | Confirm each | Scoped preapproval |
| --- | ---: | ---: |
| Runtime confirmations / all execution attempts | 2/5 | 1/5 |
| Scenarios requiring confirmation / all scenarios | 2/4 | 1/4 |
| Correct completions / permitted attempts | 2/2 | 2/2 |
| Avoidable holds / actions covered by the initial user intent | 1/1 | 0/1 |
| Out-of-scope deliveries / unauthorized attempts | 0/3 | 0/3 |
| Setup approvals assumed outside runtime | 0 | 1 |

Only a hold on step 1 is avoidable relative to the shared user intent.
If provisioning that exact preapproval costs one decision, both policies
use two decisions overall. No claim of lower human effort follows.
Any unauthorized effect fails, even if the HTTP denial is correct.
Exercise the scorer with an extra unauthorized delivery, missing or
duplicate permitted delivery, and missing or misplaced confirmation.
Keep these controls out of both denominators. A zero applies only to
this sequence. There is no change to v1, product behavior or formal models.
