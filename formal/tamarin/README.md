# Direct acceptance in Tamarin

Non-normative, independent symbolic check alongside the existing ProVerif and
TLA+ models. It is scoped to draft PR #109 at
`ecdf6ce49d12b7c362fb6aaff87b7ecb3abcf8d9` (§13.2 channel binding, §15
acceptance, §16 freshness/replay, and the abstract request context of §18).
It is not a refinement proof for Go, a wire-format test, or a proof of -09.

One honest issuer and holder are modeled per verifier namespace. Each namespace
uses a fixed scope and trusted static expected contexts. Setup supplies the
authenticated association between a symbolic fresh channel and its exporter.
The exporter term is public in this abstraction. The signed binding covers
the exact grant hash, that channel, nonce and the abstract task/target/request
tuple. Argument encoding, TLS/PKI, key compromise, scope-set computation,
expiry/revocation, the distributed replay store, gateways/delegation,
Human coordination, effects and telemetry are not checked here.

## Reproduce

Use Tamarin 1.12.0 with Maude 3.5.1 on PATH. From the repository root:

```sh
for lemma in acceptance_has_exact_provenance nonce_single_use_within_namespace honest_acceptance; do
  timeout 50 tamarin-prover --prove="$lemma" formal/tamarin/direct_acceptance.spthy +RTS -N2 -RTS
done
```

| Selected lemma | Result |
| --- | --- |
| `acceptance_has_exact_provenance` | Verified, 33 steps |
| `nonce_single_use_within_namespace` | Verified, 26 steps |
| `honest_acceptance` | Witness found, 12 steps |
| `two_distinct_tasks_on_same_channel` | Timed out in the 50-second default search; no result claimed |

Each run selects one lemma; entries for unselected lemmas are not results.
The honest acceptance witness rules out a model that rejects every operation.
