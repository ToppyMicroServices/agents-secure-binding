# Direct acceptance in Tamarin

This non-normative symbolic model covers the direct acceptance order in
[SSOT §§10, 12, 17 and 22](../../docs/SSOT.md). It originated with draft PR #109 at
`ecdf6ce49d12b7c362fb6aaff87b7ecb3abcf8d9` (§13.2 channel binding, §15
acceptance, §16 freshness/replay, and the abstract request context of §18).
It is not a refinement proof for Go, a wire-format test, or a proof of -09.

One honest issuer and holder are modeled per verifier namespace. Each namespace
uses a fixed scope and trusted static expected contexts. Setup supplies the
authenticated association between a symbolic fresh channel and its exporter.
The exporter term is public in this abstraction. The signed binding covers
the exact grant hash, that channel, nonce and the abstract task/target/request
tuple. The network may reorder and duplicate messages. Signatures and hashes
are symbolic, and issuer and holder keys are distinct and uncompromised.
The grant has a fixed scope. Task-specific authority is outside this model.
Argument encoding, TLS/PKI, key compromise, scope-set computation,
expiry/revocation, the distributed replay store, gateways/delegation,
Human coordination, effects and telemetry are not checked here.

## Reproduce

Use Tamarin 1.12.0 with Maude 3.5.1 on PATH. From the repository root:

```sh
formal/tamarin/run.sh
```

| Lemma | Result |
| --- | --- |
| `acceptance_has_exact_provenance` | Verified, 30 steps |
| `nonce_single_commit_within_namespace` | Verified, 20 steps |
| `nonce_single_use_within_namespace` | Verified, 12 steps |
| `honest_acceptance` | Witness found, 10 steps |
| `concurrent_checks_before_commit` | Witness found, 16 steps |
| `two_distinct_tasks_on_same_channel` | Witness found, 19 steps |

The challenge precedes holder signing. Two successful checks can precede one
commit. The linear `Unused` fact assumes atomic reservation, and a linear
`Reserved` fact ties the return to that exact commit. A second task on the
same channel can succeed with a fresh nonce and the same grant.

The runner checks the final summary for every expected lemma and quantifier.
Missing, falsified or incomplete results fail the check. Step counts describe
proof search with `--stop-on-trace=SEQDFS`. They do not bound protocol runs.
The model SHA-256 is
`af90d1acde5af9a20e8ed6ac32296a2660eff38ec0ecdefec07405d2f2c38ca2`.
