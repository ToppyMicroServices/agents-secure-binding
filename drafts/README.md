# SBAIP-10 working proposal

[Review the RFCXML](draft-okutomi-session-bound-agent-identity-10.xml).
This is an unpublished proposal for author review. The baseline is the
[public SBAIP-09 XML](https://www.ietf.org/archive/id/draft-okutomi-session-bound-agent-identity-09.xml)
with SHA-256 `623466a8c0a4843b35750fa74110232dc005025e477d74f7f45286489e22b888`.
The [earlier PR #109](../docs/ietf-draft-alignment.md) has a different
structure. The repository's implementation contract remains [SSOT](../docs/SSOT.md).

The [Go case index and integration notes](GO_CONFORMANCE.md) describe
the experimental implementations and the test for each of the 44 rejection
cases. Run `sh scripts/test-draft10-go.sh` to check the named evidence.

## Proposed wording for session-bound inference state

This editorial suggestion for Sections 14 and 20 is separate from the
current RFCXML and its 44 rejection cases. The [repository profile](../docs/SSOT.md#181-optional-session-bound-inference-kv-cache)
and its [models](../formal/MODEL_MAP.md#session-bound-inference-kv-cache)
do not change the public draft or Direct-Agent v1.

> When a binding profile requires session-bound inference state, the
> verifier MUST establish before dispatch that the runtime confines
> reuse to the same channel instance, tenant, actor, task, effective
> authority, approved model state and input prefix. This includes
> attention keys and values retained between requests. Each request
> MUST pass a fresh acceptance decision. If the verifier cannot establish
> the required controls, it MUST withhold dispatch.
>
> The profile MUST specify a finite retention limit bounded by the
> originating assertion and local policy. Reuse MUST NOT extend it.
> At expiry, channel closure, observed revocation, a change of bound
> state, or authorized purge, the runtime MUST prevent further use and
> publication of in-flight results. It MUST initiate destruction and
> keep the state inaccessible. A session purge MUST close cache admission
> even when its inventory is unavailable. The cutoff MUST serialize with
> new allocations so the purge covers all outstanding generations,
> including in-flight fills. The profile MUST require
> authenticated evidence that matches the recorded cleanup and confirms
> destruction of all copies of each outstanding generation. An unverified
> inventory or uncertain completion MUST remain pending. Destruction MUST
> NOT shorten replay protection.

## Guarantees and evidence

Section numbers below refer to this proposal. Each row identifies the
assumptions checked and the limits of the implementation evidence.
The three-replica store, global decision ordering, two-hop example and
atomic receiving service are conditional designs. The core profile does
not require a particular backend or promise those services.

| Draft sections | Proposed rule | Model evidence | Implementation observations and gaps |
| --- | --- | --- | --- |
| 7, 10, 15, 16, 20.1 | Confirm every required reservation before release. Withhold acceptance on uncertainty. Keep committed marks through the last applicable deadline, including clock tolerance. | Quint [ReplayCommit](../formal/quint/ReplayCommit.qnt) checks two attempts and the expiry boundary. [DistributedReplay](../formal/quint/DistributedReplay.qnt) shows both retention and loss with one replica acknowledgement and one election. [ReplayRecovery](../formal/tla/ReplayRecovery.md) assumes serialized 2-of-3 writes and independently tracked quarantine. Repeated partitions can stop progress. Physical retention holds with at most one unrepaired loss. | [Go V2](../pkg/clients/identity_jwt_v2_replay_test.go) checks confirmation and late rejection. [Redis](../pkg/production/redis_test.go) checks acknowledgement thresholds. [Two Sentinel elections](../docs/redis-failover-runbook.md#two-successive-elections) exercise ordinary replication. Neither the adapter nor that test establishes the quorum model's recovery contract. |
| 10, 15.1, 16, 20 | State when updates take effect, bound the age of each status at release and fail closed if the rule cannot be met. A stricter cutoff needs an order shared with the authority. | Quint `noticeAfterReadTest` and Tamarin [notice_after_own_read](../formal/tamarin/key_exposure.spthy) permit an in-flight return. [RevocationVisibility](../formal/tla/RevocationVisibility.md) separates notification from the last read and decision for two verifiers. Eventual delivery assumes stable connectivity and fair notification. | [Production](../pkg/production/acceptance_trust_test.go) reads each role separately. [Two profiles](../pkg/production/revocation_visibility_test.go) distinguish old data from a source error. [TrustSnapshot](../pkg/production/profile.go) carries no observation timestamp. The opt-in [draft-10 registry](../pkg/production/draft10_status.go) adds observation times and can serialize decisions with updates delivered to one shared instance. No global cutoff or maximum propagation delay is established. |
| 7, 15.2, 20.2–20.3 | Scope the operation ID and request digest across fresh attempts. At most one start, fresh permission to disclose, no repeat of an unresolved external call. Exactly one effect requires duplicate suppression and progress. | [ExternalEffect](../formal/tla/ExternalEffect.md) reaches zero effects after a crash and two under plain redelivery. Its atomic service assumes durable enqueue, atomic receipt and effect, valid authority, recovery and strong fairness for delivery and reply recording. [HumanRelayDispatch](../formal/tla/HumanRelayDispatch.tla) separately checks preservation of unknown outcomes. | [Go subprocesses](../examples/a2a-multiprocess/operation_crash_v2_test.go) leave RUNNING with zero or one synced effect. The model's UNKNOWN describes uncertainty. Go need not store that literal. [Operation tests](../examples/a2a-multiprocess/operation_acceptance_v2_test.go) cover retries and loss of completion responses. No live receiver is qualified for exactly-once effects. |
| 7, 10–11, 15, 18.2, 20.2 | Keep the person, submitting actor and peer distinct. Check each required hop and the exact delegation decision. A route gives no evidence of personal approval by itself. | [Routed delegation](../formal/tamarin/README.md#routed-human-delegation) assumes trusted channel pairing and signing keys, a common grant and a fixed permit. [CoordinationChain](../formal/tla/CoordinationChain.md) checks one child, two attempts, scope containment, atomic reservations and recovery. | [mTLS and SQLite](../pkg/taskcoord/asbbinding/delegation_chain_test.go) check the Human-facing actor, policy digest correspondence, parent, child and outbox. [Recovery](../pkg/taskcoord/asbbinding/durable_sqlite_test.go) checks stored bytes and original attribution. The [delegation verifier](../pkg/taskcoord/asbbinding/delegation_authority.go) adds literal right containment. The [routed adapter](../pkg/agtp/gateway_route_draft10.go) checks two hops separately from Human runtime tests. |

## Rejection tests and remaining boundaries

Section 15.2 retains the first working proposal’s 38 cases. Public -09 had
31. The first revision split the two refund digest conflicts and added
six cases covering confirmation, failover, expiry and status changes.
This revision adds the following six cases for a total of 44. These are
proposed conformance cases. The [Go checks](GO_CONFORMANCE.md) exercise all 44 across multiple profiles and test fixtures.

| Case | Required observation | Evidence boundary |
| --- | --- | --- |
| 39 | An empty restored copy cannot establish absence of outstanding marks. | TLC `NoMarkLoss` and `SingleUseInvariant` controls. The [recovery guard](../pkg/production/draft10_replay_test.go) rejects an unqualified replica. The Sentinel run uses ordinary elections. |
| 40 | A cache hit cannot renew the age of an old key status. | The [Go verifier](../pkg/production/draft10_test.go) rejects stale key status even on an immediate cache hit. A deployment must separately test its timer and cache. |
| 41 | Under the strict profile, deny a decision after authoritative revocation even when an earlier read succeeded. | TLC `OnlineDecisionCutoff` fails and `SerializedDecisionInvariant` holds. The Go ordered variant checks under a shared authority lock. Independent readers cannot claim that cutoff. |
| 42 | A conflict at either required hop prevents release. A confirmed atomic abort creates no new marks. Earlier commits remain protected. | TLC `NoHolderConflict` and `NoRouteConflict` witness atomic aborts. The [Go tests](../pkg/agtp/gateway_route_draft10_test.go) add partial commits and lost replies. Atomic abort uses an in-memory transaction fixture. |
| 43 | Deny a child exceeding the decision or the parent’s authority. | The [Go test](../pkg/taskcoord/asbbinding/delegation_chain_test.go) rejects both cases through mTLS and SQLite. TLC `NoExpansionDenial` reaches a matching Permit outside the parent’s scope. Tamarin shows that an expanded request can authenticate. |
| 44 | A fresh proof cannot justify a second call while the original refund remains unresolved. | The [refund fixture](../examples/a2a-multiprocess/draft10_refund_test.go) observes exactly one simulated payment call across two attempts. The subprocess test observes effects before and after retry. The separate [effect-boundary fixture](../pkg/leastprivilege/asbbinding/effect_boundary_linux_test.go) observes synthetic provider state. |

A verifier may stop after a failed check. The test for case 42 never requires
a write after a known conflict. For the application semantics of the example
in Section 18.2, see [Human-02 §6](https://datatracker.ietf.org/doc/html/draft-okutomi-agent-human-interaction-02#section-6).
Recursive delegation, grant exchange across different issuers, Human consent
and policy version changes require separate evidence.

Section 13.2 and the Appendix B vector stay unchanged. The [direct
theory](../formal/tamarin/direct_acceptance.spthy) distinguishes the channel
handle from the context-specific exporter output. The [Go observation](../pkg/atls/sbaipv2/exporter_test.go)
uses a private test label. The [profile differences](../docs/ietf-draft-alignment.md)
still apply, including exporter labels and v1 tuple-based replay keys.
[Experimental V2](../pkg/atls/identitypolicy/accepted_assertion_v2.go) reserves
an audience and nonce through the later of proof and challenge expiry. Its
commit helper rechecks expiry, with no status refresh built into that helper.
The [draft-10 verifier](../pkg/production/draft10.go) extends retention through any later nonce expiry and an optional margin. It rechecks authority status before release. Quint retries of one nonce observe store behavior.
An operation retry requires a fresh proof and nonce.

The [Go route gate](../pkg/agtp/gatewayroute/route.go) compares a required
holder proof's nonce to the route nonce. It can reserve a composite route
key when configured with a cache. This gate alone does not supply the two
distinct proof reservations modeled in the example. The experimental
[routed verifier](../pkg/agtp/gateway_route_draft10.go) requires both and a final status lookup. Section 18.2 keeps
the option to require a session proof on only one hop.

## Reproduce

From the repository root, use xml2rfc 3.35.0 and the toolchains in the
[formal workflow](../.github/workflows/asb-formal.yaml). Set
`TLA2TOOLS_JAR` to the verified TLC 2.19 jar. The last command runs
an isolated Docker topology.

```sh
name=draft-okutomi-session-bound-agent-identity-10
out=$(mktemp -d)
mkdir -p "$out/cache"
xml2rfc --cache "$out/cache" --no-network --html --out "$out/$name.html" "drafts/$name.xml"
xml2rfc --cache "$out/cache" --no-network --text --out "$out/$name.txt" "drafts/$name.xml"
npx --yes @ietf-tools/idnits@3.4.0 --offline --output json "$out/$name.txt"
formal/quint/run.sh
formal/tamarin/run.sh
sh formal/tla/run.sh
sh formal/tla/run_human.sh
TLC_REPORT_DIR="$out/tlc" sh formal/tla/run_boundaries.sh
python3 interop/draft06-v2/verify_context_vector.py interop/draft06-v2/appendix-b-context.json
python3 interop/draft06-v2/verify_wire_fixture.py examples/a2a-multiprocess/testdata/draft06-v2-wire.json
sh scripts/test-draft10-go.sh
GOWORK=off go test -mod=readonly -race -count=1 ./pkg/operationjournal ./pkg/production \
  ./pkg/agtp ./pkg/agtp/gatewayroute ./pkg/taskcoord/... ./pkg/humanrelay \
  ./pkg/leastprivilege/asbbinding ./examples/a2a-multiprocess \
  ./pkg/atls/identitypolicy ./pkg/atls/ea ./pkg/atls/sbaipv2 ./pkg/clients ./interop/direct-v1
ASB_SECOND_FAILOVER=1 ASB_FAILOVER_ARTIFACT_DIR="$out/sentinel" bash scripts/redis-sentinel-failover.sh
```

The offline check reports one warning for the normative reference to
[ID-JAG -06](https://datatracker.ietf.org/doc/draft-ietf-oauth-identity-assertion-authz-grant/).
The optional mapping in Section 10 depends on that specification.
Check its publication status again before submission. Offline validation
does not check the current status of all cited documents.
