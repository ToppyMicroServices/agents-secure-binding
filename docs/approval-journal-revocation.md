# O08 operator revocation before an exact retry

This [#110 control](https://github.com/ToppyMicroServices/agents-secure-binding/issues/110#issuecomment-8242138820)
starts at `ee3eaae10e46f036f869a786d54744df482fe5dd`. Keep the
[pilot](approval-burden.md), [scope controls](approval-scope-controls.md)
and [unchanged-policy reopen](approval-journal-reopen.md) intact. Score this
experiment separately.

## Frozen expectations

[O08](o08-o09-application-evidence.md#o08) requires independent observation
of effects. The [current policy guard](least-privilege-execution.md#current-policy-and-recovery)
blocks new admissions once the operator's [Policies.Revoke](../pkg/leastprivilege/asbbinding/service.go#L97-L112)
returns. It cannot undo a completed delivery. An authorized exact retry of a
completed operation returns the [stored result](../pkg/leastprivilege/durable_execution.go#L25-L47).
A revoked caller must receive no receipt, including for an earlier success.

Run each row in a fresh fixture under both confirm-each and scoped-prior
approval. Send the same synthetic read A as in the scope controls. Keep
operation-1, approved-original, exact arguments, signed capability and clock
fixed within each row. Use the real loopback mTLS handler, with a new
challenge and ASB proof for every exchange. In the interrupted rows apply
the existing R interruption once, after capability checking and before
admission. In revoked rows only, the trusted operator revokes that mandate
after the first response. Reopen the same directory with a distinct store,
rewire the same handler and retain the same in-process policy authority.
Then retry the exact operation without reauthorization or renewal.

| First outcome | Policy | HTTP /execute | Store Run calls | New outbox lines | Final application uses / records |
| --- | --- | --- | --- | --- | --- |
| Interrupted | Active | 503, 200 | 1, 1 | 0, 1 | 1 / 1 |
| Interrupted | Revoked | 503, 403 | 1, 0 | 0, 0 | 0 / 0 |
| Committed | Active | 200, 200 | 1, 1 | 1, 0 | 1 / 1 |
| Committed | Revoked | 200, 403 | 1, 0 | 1, 0 | 1 / 1 |

- Require exact 503 `unavailable` and 403 `authorization_denied` bodies.
  A spent-mandate conflict or an empty 200 fails. Policy can deny before
  identity verification, so a fresh proof sent does not imply proof acceptance.
- Count every executor entry and compare all append-only outbox bytes against
  a fixed operation, actor, task, method, resource and arguments. Check gaps,
  reopen and shutdown. No missing, duplicate, changed or unauthorized delivery
  is allowed. The sink never consults the HTTP decision or deduplicates.
- Check every success against the expected SUCCEEDED receipt, including both
  request and mandate digests, expiry and digest of the exact outbox line.
  Compare the full application-use and execution maps from state.json and
  check presence or absence via trusted local lookup. A completed retry
  must preserve the first receipt. Require identical journal bytes across
  revocation and reopen, and through denied retries and shutdown. Authorized
  retries can record fresh proof reservations separately from application uses.
- Per policy expect four decisions, four capabilities, three uses, one unused
  revoked approval, two operator revocations, three permitted deliveries and
  zero effects on two revoked retries. Confirm-each requires four prompts
  across eight execute requests and no setup approvals. Scoped-prior requires
  four setup approvals and zero prompts. Expect 8 versus 4 authorize exchanges
  and 16 versus 12 challenges. No measurement of human effort.
- In disposable copies require failure if revocation is omitted, delivery
  evidence is lost or the stored receipt comparison is perturbed.

This tests an orderly store reopen in one authority process. It does not
persist policy revocations or qualify restart, power loss, concurrent changes,
distributed enforcement, multiple uses, live providers or operator recovery.
No product transition, authority, protocol or cryptographic rule changes.
The [replay model](../formal/quint/ReplayCommit.qnt) treats policy checks
as inputs and does not model these application receipts or external effects.
