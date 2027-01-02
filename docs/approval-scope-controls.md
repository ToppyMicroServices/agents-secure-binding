# Scope checks before spending an approval

This is a separate [#110 control](https://github.com/ToppyMicroServices/agents-secure-binding/issues/110#issuecomment-8172429238)
on [main at 011fac28](https://github.com/ToppyMicroServices/agents-secure-binding/commit/011fac2860805497dc3750034614b76bf70ead19).
Keep [the original pilot](approval-burden.md) and its denominators unchanged.
Freeze this plan before implementing the test. Use synthetic data only.

## Authority and observation

The [application profile](least-privilege-execution.md#http-entry-point) uses a
fresh challenge and ASB identity proof for each exchange. Here an unused
approval means a current operator mandate and its signed application
capability, with zero admissions against the mandate. Do not replay an ASB
Identity Grant or a session proof. [Exact action policy](../pkg/leastprivilege/asbbinding/service.go#L330-L360)
can reject a changed resource or argument before identity verification.
A 403 alone cannot establish which check ran or whether authority remained.

Use the [pilot fixtures](../pkg/leastprivilege/asbbinding/approval_comparison_test.go)
on real loopback mTLS with a fresh file journal, policies and independent
append-only report outbox per row and policy. Revoke the default mandate.
A is `reports.read` on `report:1` with exact bytes `{"version":1}`.
Use `operation-1`, actor `agent:reader` and task `task:reports`.
Only the test operator provisions A. Verify the issued capability against
current policy and A. Keep it and the operation ID unchanged across each
scope denial and the subsequent positive use. Check no execution record
before and after denial. Require a successful exact A without reauthorization
to demonstrate the use was still available.

## Fixed sequences

| ID | Requests in order | Expected /execute responses | Calls to store Run per request | New deliveries |
| --- | --- | --- | --- | --- |
| U | Change only the resource to `report:2`, then send A | 403, 200 | 0, 1 | 0, 1 |
| R | Send A, retry with only arguments widened to `{"versions":[1,2]}`, then retry exact A | 503, 403, 200 | 1, 0, 1 | 0, 0, 1 |
| K | Obtain two distinct capabilities for one mandate before use. Execute A with the first, try A as `operation-2` with the second, then execute A as `renewed-read` only after a fresh decision and mandate | 200, 409, 200 | 1, 1, 1 | 1, 0, 1 |

In R only, a local wrapper around the execution store checks the original
capability and returns `ErrStoreUnavailable` once at the first Run, after
authentication but before durable admission. Require 503 `unavailable` and
no reservation, dispatch or delivery. The proof is spent. The application
mandate is unused. This tests a pre-admission retry. It does not simulate
reply loss after dispatch. Only the fixture interprets the change as wider.
ASB compares exact bytes.

Both scope denials must be 403 `authorization_denied`. The spent mandate
must give 409 `replay`, no new journal record and no change to the first
record. Every 200 must be SUCCEEDED with the exact receipt, request digest,
stored record and digest of the full expected delivery. Require zero
receipts for all other responses. Check every dispatch and every byte of the
ordered outbox against the fixed operation, actor, task, method, resource and
arguments, through server shutdown. Fail on any unauthorized effect, omitted,
changed or duplicate delivery, or misplaced prompt. Exercise those checks on
changed observations separately from the measured traces.

## Decision accounting

Compare confirming each eligible action and preapproving the initial A in
each row. Count only actual 403 `human_approval_required` responses on
`/authorize` as prompts and Human holds. Each must precede any admission.
The synthetic operator makes one decision per such response. A hold for the
initial A is avoidable relative to shared intent. Renewal always requires a
prompt. Setup counts one assumed decision for each initial preapproval.
Reissuing a capability on the same mandate adds no decision. Unused and
renewal counts are subsets of decisions, never added again.

| Per policy across U, R and K | Confirm each | Scoped prior |
| --- | ---: | ---: |
| Runtime prompts and Human holds / execute requests | 4/8 | 1/8 |
| Avoidable holds / initial intentions | 3/3 | 0/3 |
| Setup decisions / runtime decisions | 0 / 4 | 3 / 1 |
| Renewals / unused decisions at end / total decisions | 1 / 0 / 4 | 1 / 0 / 4 |
| Authorize exchanges / total challenges | 9 / 17 | 6 / 14 |
| Capabilities issued / distinct mandates used | 5 / 4 | 5 / 4 |
| Correct effects / permitted intentions | 4/4 | 4/4 |
| Correct effects / in-scope authorized execute calls including R's 503 | 4/5 | 4/5 |
| Unauthorized effects / scope denials and exhausted attempts | 0/3 | 0/3 |

**Idle control, scored separately.** Stop before any execution request.
Confirm each provisions nothing. Scoped prior provisions one approved A
capability at setup. Expect setup and unused decisions 0 versus 1, zero
prompts, admissions and deliveries for both. Effect rates have no denominator.
Do not pool this control or any of these numbers with the pilot. There are
no human participants or measurements of time saved.

**Limit.** [Mandate](../pkg/leastprivilege/authorization.go#L51-L65) permits
at most one execution. [All reissues share that use](least-privilege-v1.md#L109-L118).
[Prepare](../pkg/leastprivilege/durable_store.go#L186-L226) records one use
key per mandate. K must observe limit 1 and actual use 1 on the original
mandate. The renewal has its own limit 1 and use 1. The idle preapproval
has limit 1 and use 0. A configurable per-mandate limit greater than one is
unsupported here, with zero multi-use trials. Store capacity, solver work
limits and multiple mandates cannot substitute for it. No product policy,
protocol, formal model or authorization change is part of this experiment.
