# O09 scope for TaskCoord and HumanRelay recovery

Source baseline `1c32699f9faee08098f92e57abda92d104eeb2e8`, Linux amd64, Go 1.26.12.
This check follows [#110](https://github.com/ToppyMicroServices/agents-secure-binding/issues/110#issuecomment-8083263248).
The [#130](https://github.com/ToppyMicroServices/agents-secure-binding/pull/130) counter uses a test-only reconciler.

## Decision rule

Count a route only if a shipped entry point connects current authorization,
an authoritative effect lookup and an observable ordinary diagnostic sink.
The source paths below do not establish such a connection. A newly discovered
caller or a missing build invalidates this inventory until reviewed. Zero routes
means **unverified** for O09, even if every control below passes.

[SSOT](SSOT.md#L1178-L1182) assigns uncertain effects to the application.
The [review proposal](https://github.com/ToppyMicroServices/agents-secure-binding/blob/f7f691d0859db9771ef1fe4d8fd79f862a9b3628/drafts/draft-okutomi-session-bound-agent-identity-09.xml#L925-L926)
limits evidence to outcome verification, recovery and authorized security audit.
It prohibits telemetry use and export of evidence and its derivatives.
[Sections 24 and 25.1 and O08/O09](ietf-draft-alignment.md#L22-L38)
refer to that proposal. Public -09 uses §§19–20. The
[working -10](../drafts/draft-okutomi-session-bound-agent-identity-10.xml#L450-L477)
requires fresh disclosure decisions and no repeat of indeterminate effects.
It describes coarse diagnostics without repeating the proposal's exact O09 rule.
This check introduces no protocol requirement.

## Which component owns each observation?

| Path | What it can establish | Where the connection stops |
| --- | --- | --- |
| [Human Preview](../cmd/asb-human/main.go#L274-L296) | The [local core](../internal/humanapp/transport.go#L192-L237) verifies a command. [Status](../internal/humanapp/store.go#L371-L378) reads the operation bound to the proposal digest. | [Inspect stdout](../cmd/asb-human/main.go#L606-L620) is caller output. [Command errors](../cmd/asb-human/main.go#L72-L99) go to stderr. [Serve](../cmd/asb-human/main.go#L681-L734) opens its own approval database. The indirect [Redis adapter import](../pkg/production/redis_taskcoord.go#L20-L61) explains the TaskCoord core dependency without selecting its recovery API. |
| [TaskCoord delegation](../pkg/taskcoord/leastprivilegebinding/durable.go#L19-L101) | The caller owes a separate current authorization check. A matching immutable delegation can complete the journal as succeeded. Missing evidence leaves the result unknown. | [Direct tests](../pkg/taskcoord/leastprivilegebinding/durable_test.go#L24-L100) supply a store. No command calls this pair. Missing evidence cannot serve as an authoritative refusal. |
| [Human ingress](../pkg/taskcoord/asbbinding/ingress.go#L393-L446) | The optional `/v1/human-operations/recover` path checks the caller and digest before returning original transaction bytes. [Delegation](../pkg/taskcoord/asbbinding/ingress.go#L527-L541) commits directly. | [HTTP errors](../pkg/taskcoord/asbbinding/ingress_http.go#L169-L186) are protocol responses. The [server constructor](../pkg/taskcoord/asbbinding/tls_server.go#L38-L60) leaves ErrorLog unset. Default HTTP diagnostics remain possible. [Test wiring](../pkg/taskcoord/asbbinding/durable_sqlite_test.go#L242-L290) does not establish a shipped listener or external lookup. |
| [Internal relay worker](../pkg/humanrelay/reconcile.go#L11-L89) | The worker takes a trusted provider per call. [File storage](../pkg/humanrelay/file_store_linux.go#L139-L151) can record a matching ACK. Missing history preserves DISPATCHING. | [Cloudflare SDK Lookup](../pkg/humanrelay/cloudflare/dispatcher.go#L277-L315) reads only a local journal. Loss before local persistence leaves remote delivery unknown. A provider ACK establishes transport state only. [Worker calls](../pkg/humanrelay/cloudflare/integration_linux_test.go#L202-L226) are in tests. |
| [Human example](../examples/human-coordination-e2e/scenario.go#L333-L367) | An in-memory worker dispatches to a local sink and reads it directly. | The [debug report](../examples/human-coordination-e2e/main.go#L23-L51) is explicit example output. No worker reconciliation runs. |

[ASB-HC-HTTP-001/006/007/009 and ASB-HC-RLY-004/005/007/008](human-coordination-conformance-v1.md#L167-L185)
separate disclosure, dispatch and transport status. Read the broad adapter
absence statements in [the relay notes](agent-to-human-relay-v1.md#L265-L276)
and [production profile](human-coordination-production-v1.md#L143-L169) alongside
the [SDK scope](asb-cloudflare-notifications.md#L141-L149). The SDK exists.
A configured relay service and authenticated remote history remain unestablished.

## Reproduction and expected controls

Use a clean tree with cached dependencies. Inspect each command's transitive
imports, including packages introduced through production adapters. Check the
example as a positive control for detecting relay imports. Require the Human
binary to match the clean source revision and [build settings](../.github/workflows/human-approval.yaml#L97-L111).

```sh
set -eu
export GOENV=off GOWORK=off GOTOOLCHAIN=local GOPROXY=off GOTELEMETRY=off
export GOFLAGS=-mod=readonly GOOS=linux GOARCH=amd64 GOAMD64=v1 CGO_ENABLED=0
go list -f '{{.ImportPath}} {{join .Deps " "}}' ./cmd/... ./examples/human-coordination-e2e
git grep -nE 'ReconcileDelegation|DelegateAndCommit|ReconcileDispatch|\.Reconcile\(|NewWorkerWithClock|NewTLSServer\(' -- '*.go'
out="$(mktemp -d)"
go build -trimpath -buildvcs=true -o "$out/asb-human" ./cmd/asb-human
go version -m "$out/asb-human"
"$out/asb-human" self-test
rc=0
"$out/asb-human" >"$out/out" 2>"$out/err" || rc=$?
test "$rc" = 1 && test ! -s "$out/out" && test -s "$out/err" || exit 1
cat "$out/err"
export CGO_ENABLED=1
go test -race -count=1 -v ./pkg/taskcoord/leastprivilegebinding -run '^TestDurableDelegation(ReconcilesActualCommittedEffect|MissingEffectStaysUnknown)$'
go test -race -count=1 -v ./pkg/taskcoord/sqlitestore -run '^TestSQLiteAuthorityAndRelayUnknownReconciliation$'
go test -race -count=1 -v ./pkg/taskcoord/asbbinding -run '^TestSQLiteHumanIngressLostResponsesRecoverAllOperationKinds$'
```

- Require the exact [no-argument JSON diagnostic](../cmd/asb-human/main.go#L72-L99) once,
  with no extra fields. [Self-test](../cmd/asb-human/selftest.go#L83-L189) must
  exit zero with its four simulated states, unchanged revision 1 on reopen,
  and empty stderr. This checks delivery and local approval separately.
- Require two delegation cases (commit then ACK loss, missing commit), one
  [relay store case](../pkg/taskcoord/sqlitestore/relay_integration_linux_test.go#L66-L124)
  with one callback across restart, and four [ingress cases](../pkg/taskcoord/asbbinding/durable_sqlite_test.go#L66-L178)
  with exact response recovery. The relay provider uses a test flag.
  An ingress reply lost after commit differs from losing the executor's ACK.
  Missing cases, skips, race reports and failed checks are inconclusive or failures.

If a product caller appears, hold operation and authority fixed across independently
recorded commit and refusal. Require one dispatch per case, zero redispatches,
fresh authorized readback matching the ledger and no disclosure on denied access.
Require delivery of a fixed normal diagnostic on both sides. Compare full envelopes
and counts, and reject missing, duplicate, added, derived or outcome-dependent
fields or events. Assess joinability separately. No deployment, downstream reader,
timing, forwarding, metrics or trace claim follows from the controls here.
The [integrated counter checks](o09-acceptance.md) now include the
eight-process transcript and successful-sync versus lost-ACK controls
for #130. They do not register a product reconciler here.
