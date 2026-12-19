# Go checks for the draft-10 proposal

The [working XML](draft-okutomi-session-bound-agent-identity-10.xml) defines
the 44 rejection cases in §15.2. Run the following from the module root
with Go 1.26.12, a C toolchain for the race detector and Python 3.

```sh
sh scripts/test-draft10-go.sh
```

The [case index](../scripts/check-draft10-go.py) lists the required tests
and subtests by exact Go package and name. The gate requires a successful
uncached run, a complete JSON event stream and all mapped results. It
fails on skipped tests, missing controls or package failure. Each numbered
row is one draft scenario, even where several checks are required. The
index covers several complementary profiles and fixtures. A passing row
does not certify an arbitrary deployment or an entire wire protocol.

## What each case exercises

| Cases | Verification and observable outcome |
| --- | --- |
| 1–9 | [Direct JWT](../pkg/clients/draft10_direct_test.go) and [V2 ordering](../pkg/clients/identity_jwt_v2_test.go) reject an exporter mismatch, missing proof, reserialized grant, metadata-only service, different actor, role, interaction, task, resource or operation. No replay insertion precedes these denials. |
| 10 | [Exported authenticators](../pkg/atls/ea/draft10_test.go) succeed on their own TLS connection and fail in both cross-connection directions. The EA API is a separate profile. |
| 11–12 | Signed appraisal with missing or incorrect binder and channel-only proof under required attestation fail before acceptance. |
| 13–14 | [Appraisal checks](../pkg/production/draft10_evidence_test.go) require invocation enforcement or a link from the prediction to the producing run and verified updates. Checkpoint evidence alone fails. |
| 15–16 | [Direct verification](../pkg/production/draft10_test.go) bounds the request by local permission and the grant. Grant surplus cannot authorize an update. A new proof ID cannot reuse a nonce. |
| 17–18 | [Refund example](../examples/a2a-multiprocess/draft10_refund_test.go) distinguishes a signed digest mismatch from a fresh, correctly signed request conflicting with a stored operation ID. |
| 19–21 | [TLS and signed JWTs](../pkg/production/draft10_test.go) reject omission of a parent invocation, a parent proof on a new channel and continuation without a new proof. Two valid replacements carry forward the earlier expiry. |
| 22–23 | Derived authority requires evidence for the exact child grant and parent. Every inherited condition needs preservation or a separately authorized replacement. A correct parent task reference alone fails. |
| 24–27 | An audit JWT cannot replace a grant. Required external prerequisites and human approval must be verified for the same scope. V2 always refuses a creator-isolation requirement because its proof supplies no such evidence. |
| 28–31 | [Replay guard](../pkg/production/draft10_replay_test.go) and store fixtures check unavailable storage, missing confirmation, short acknowledgement and recovery during an outstanding write. Unknown results remain protected. |
| 32–35 | [Commit and release checks](../pkg/production/draft10_test.go) withhold the assertion on expiry, key disablement or excessive grant status age. Previously committed marks remain. The transport's early-data indicator blocks authentication even after handshake completion. |
| 36–38 | [Routed JWT](../pkg/agtp/gateway_route_draft10_test.go) requires explicit routed mode, separate peer and actor, signed holder and route linkage, and a binding to the verifier's current mTLS connection. |
| 39 | A stale restore is ineligible without evidence covering outstanding marks. This is a controlled recovery fixture. |
| 40–41 | A fast cache hit cannot refresh the authoritative observation. The ordered variant rechecks the exact tokens in a decision serialized with key changes. A later notification cannot undo an earlier decision. |
| 42 | Conflicts on either hop prevent release. Sequential writes retain confirmed marks. A simulated atomic abort adds none. Loss of confirmation after commit leaves both marks. |
| 43 | [mTLS and SQLite](../pkg/taskcoord/asbbinding/delegation_chain_test.go) check a request exceeding the verified decision and a matching decision exceeding the parent. Both leave state unchanged. A permitted subset commits and survives reopening. |
| 44 | The refund example starts one simulated payment, loses the reply and rejects a second call even after fresh authentication. Known success permits result recovery. |

## Direct-Agent integration

[Draft10Profile.Verify](../pkg/production/draft10.go) is opt-in. The
supported v1 API and wire format retain their existing semantics. The
experimental profile uses the repository's V2 JWT validators and
[context encoding](../pkg/atls/sbaipv2/context.go) with private profile
choices. Its protocol ID is `urn:asb:direct:jwt:draft-10`. Its TLS exporter
label is `EXPERIMENTAL ASB Direct JWT draft-10`, with 32 output octets.

* Supply a verified TLS 1.3 connection, the peer's actual TLS role, a
  locally selected interaction type and a pin for the peer leaf SPKI.
  The receiving transport must identify requests that arrived as early
  data. Only certificate-based peer roles are supported on this path.
* Supply a verifier-issued nonce from `NewDraft10Nonce` and keep its
  original deadline in trusted attempt state. This profile omits attempt
  IDs. Never reconstruct expected values from peer claims. The application
  authenticates parent and continuation state, preserves constraints and
  derives canonical request bytes and the D6 target from the same operation.
* [Binding](../pkg/production/draft10_binding.go) uses unsigned 32-bit
  big-endian byte lengths for each component of the task and target.
  The task tuple starts with application task bytes and the request kind.
  Reverse, checkpoint and callback requests add direction, parent invocation
  and parent task. A reverse operation adds its authorized name. A
  continuation appends the authenticated session reference. The target
  tuple holds application target bytes and Go JSON encoding of the typed
  requested authorization in declared field and supplied list order.
* All D3–D7 checks apply. `Policy.ExpectedAuthorization` is the local
  ceiling. `RequestedAuthorization` comes from the canonical request.
  All constrained dimensions must be present. Only the validated request
  reaches effective authorization. Provision separate issuer-, audience-,
  role- and algorithm-scoped key sets. Use EdDSA with Ed25519 or ES256
  with P-256 and stable key ID to key mappings through credential expiry.
  Do not share key material between authority, holder and endpoint roles.
* [Evidence](../pkg/production/draft10_evidence.go) is a trusted adapter
  boundary. It authenticates sources, enforces policy and returns the
  earliest supporting deadline for this actor, grant, operation and
  channel. Model use additionally requires a channel-bound appraisal.
  Reappraise the same result after commit. When rollback protection is
  selected, independently obtain the current approval generation on
  each check. The tests simulate the providers. They do not measure
  hardware isolation, inspect a real training run or establish consent.
* [Draft10Replay](../pkg/production/draft10_replay.go) starts closed.
  Call `BeginRecovery`, wait for a nonzero epoch and independently establish
  authoritative ownership and coverage of all possible outstanding marks
  before calling `Qualify`. Close admission before changing backends.
  External fencing, fault detection and durable recovery are deployment
  obligations. Every accepting process must share the authoritative
  audience and nonce namespace. Never remove an uncertain reservation.
* Expiries are exclusive. Nonce and challenge deadlines both limit the
  assertion. Retain the nonce through the latest of proof, challenge
  and nonce expiry plus the configured nonnegative retention margin.
  The margin never extends token validity. Status age limits are inclusive.
  [Status](../pkg/production/draft10_status.go) records observation times
  for the grant and its issuer key, proof and holder key, and TLS peer.
  Cached reads must preserve those times. The default decision uses the
  final read. `RequireOrderedDecision` needs a shared decision authority
  that orders the decision with every effective revocation in its scope.
  The included registry orders only updates delivered to the same
  in-process instance. Delivery and decision can occur at different times.

## Other integration boundaries

The [routed adapter](../pkg/agtp/gateway_route_draft10.go) retains legacy
JWT envelopes. It trusts the gateway's signed observation for the remote
hop, verifies the exact holder proof and the gateway's local mTLS binding,
then checks fresh status for three JWT roles and both endpoints. It uses
per-source final reads. The application supplies canonical operation bytes,
maps them to the required scope and obtains independent challenges.
[Sequential reservations](../pkg/agtp/gatewayroute/reservations.go) work
with a qualifying single-key store. A transactional backend must provide
its own two-key commit and abort semantics.

[NewDraft10DelegationVerifier](../pkg/taskcoord/asbbinding/delegation_authority.go)
adds containment of explicit rights in a single policy version to an
existing decision verifier. Eligibility, current policy, inherited
conditions and any replacement authorization remain deployment checks.
The human, route and delegation tests exercise separate boundaries.

For non-idempotent operations, derive the scoped ID and request digest
from canonical application data. Use [Draft10TaskContext](../pkg/operationjournal/draft10.go)
in the proof and the identical tuple in the durable operation journal.
Check fresh permission before starting work or disclosing a result.
The refund test uses real signed JWTs and a file journal with synthetic
channel inputs and a simulated payment service. External exactly-once
effects require separate durable coordination with the receiver and
progress assumptions. See the [model limits](README.md).
