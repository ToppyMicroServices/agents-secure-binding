# Formal assurance

This directory contains non-normative formal models supporting narrow security
claims. The repository source of truth remains `docs/SSOT.md`.

The [inference comparison](../docs/ietf-draft-alignment.md#inference-and-session-continuity)
distinguishes the three inference extensions below from SBAIP-09 and the local
SBAIP-10 proposal. Their Quint and Tamarin results concern the SSOT
contracts under the listed assumptions.

- [Composite attestation](MODEL_MAP.md#composite-attestation) is an
  optional Direct-Agent v1 inference gate. Quint checks the target at
  input, submission and output. Tamarin checks both evidence origins,
  the authenticated channel peer and the pinned invocation. These are
  contracts for a deployment with trusted runtime enforcement.
- [Session-bound inference KV cache](MODEL_MAP.md#session-bound-inference-kv-cache)
  is an optional backend contract. Quint checks concurrent use, deadlines,
  invalidation and cleanup. Tamarin checks operation binding and authenticated
  completion. The [managed llama.cpp tests](../pkg/llmruntime/llama_integration_test.go)
  observe one slot after cleanup. They cannot confirm destruction of
  every copy as required by the full profile.
- [Conditional KV handoff](MODEL_MAP.md#conditional-kv-handoff) checks
  one optional reconnect on the same backend. Quint covers exclusive
  ownership, expiry and purge across the old and new channel identities.
  This model assumes authenticated decisions. It does not establish
  composition with the composite attestation profile.
- [Quint](quint/README.md) checks one-shot replay decisions under contention,
  store failures and expiry. The production model adds replica acknowledgements,
  primary loss and a verifier observing key disablement.
- [Tamarin](tamarin/README.md) checks the origin of direct bindings and the
  order of challenge, proof, check, replay commit and acceptance. A separate
  theory checks conditional provenance when a role's signing key is exposed.
  [Routed delegation](tamarin/README.md#routed-human-delegation) checks
  both gateway roles and an independent permit before child creation.
- `proverif/binding_acceptance.pv` models the current core binding acceptance
  contract at a symbolic protocol level. `MODEL_MAP.md` records the intended
  correspondence to current packages.
- `proverif/human_ingress_acceptance.pv` models the gateway-asserted-for-Human
  ingress profile, exact semantic and realm separation, and injective proof
  correspondence across fresh verifier sessions.
- `tla/DurableGate.tla` is a generic target contract for an application that
  adds durable replay, revocation, lease, audit-outbox, crash-recovery, and
  logical-time state. The current Go tree does not implement that complete
  state machine.
- `tla/HumanIngressCommitRetry.tla` and `tla/HumanRelayDispatch.tla` are finite
  target contracts for unknown Human-ingress outcomes and relay
  dispatch/reconciliation. Production adapters do not yet refine them.
- [Additional TLC checks](tla/README.md#distributed-state-and-coordination) cover
  replay recovery, revocation visibility, external effects and delegated
  operations through two gateway roles. Each has explicit controls for
  reachability or assumptions that affect the result.

Passing a model proves only the queries or invariants stated in that model
under its assumptions. It does not prove TLS, X.509, JWT parsing, filesystem
semantics, the Go implementation, or semantic correctness of an Agent's work.

`HUMAN_COORDINATION_MAP.md` records the Human model-to-Go and requirement map,
compromise assumptions, and unmodeled boundaries. Application privacy and
Human-factors claims remain outside this directory.

## Direct acceptance checks

The [formal workflow](../.github/workflows/asb-formal.yaml) runs Quint,
Tamarin, ProVerif and TLC in independent jobs. The
[core](../.github/workflows/asb-core.yaml) and
[production](../.github/workflows/main.yaml) jobs run the Go tests separately.

Every PR targeting main and every main push enters formal verification.
The SSOT check always runs. Only a nonempty diff confined to the four
model directories can exclude unaffected model jobs. The
[Discovery workflow](../.github/workflows/discovery-linux.yaml) enters on
all PRs and its configured branch pushes. It can skip the Linux tests
only for changes confined to `formal/`, Markdown under `docs/`, and the root
`README.md`, `CHANGELOG.md` and `CONTRIBUTING.md`. Both selectors compare the
unique merge base to the PR head or the before and after commits on push.
Manual runs, empty or uncertain comparisons, and unclassified paths keep
all checks. Run `python3 -I scripts/test_ci_scope.py` to test selection.

With the tools listed in the linked READMEs on `PATH`, run from the root

```sh
formal/quint/run.sh
formal/tamarin/run.sh
sh formal/proverif/test-results.sh
sh formal/proverif/run.sh
sh formal/proverif/run_human_ingress.sh
TLA2TOOLS_JAR=/path/to/tla2tools.jar sh formal/tla/run.sh
TLA2TOOLS_JAR=/path/to/tla2tools.jar sh formal/tla/run_human.sh
TLA2TOOLS_JAR=/path/to/tla2tools.jar sh formal/tla/run_boundaries.sh
sh interop/direct-v1/check-releases.sh
GOWORK=off go test -race -count=1 ./pkg/clients -run '^TestVerifySessionIdentityJWTV2'
GOWORK=off go test -race -count=1 ./pkg/production ./examples/protected-change-consumer
```

See the [V2](MODEL_MAP.md#direct-v2-acceptance) and
[production v1](MODEL_MAP.md#production-direct-agent-v1) mappings for
requirements, implementation observations and assumptions.
The [draft comparison](../docs/ietf-draft-alignment.md) distinguishes the
public documents from the earlier repository proposal.
