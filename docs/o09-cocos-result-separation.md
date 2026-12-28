# O09 — Cocos result readers and the CVMS peer

Frozen against `ee8991fd959e69efddc2c205e98e971b0da15031`. This test concerns
one configured notification peer and a successful worker's private output.
[The shutdown check](o09-cocos-shutdown.md) varied worker exit status.

## Authority and observation points

* [SSOT](SSOT.md#L151) treats legacy CoCos as implementation experience.
  [O09](o08-o09-application-evidence.md#o09) belongs to the application.
  The [review proposal](https://github.com/ToppyMicroServices/agents-secure-binding/blob/f7f691d0859db9771ef1fe4d8fd79f862a9b3628/drafts/draft-okutomi-session-bound-agent-identity-09.xml#L925-L926)
  restricts telemetry use of external execution evidence and derived fields
  and requires authorized result recovery (lines 940, 947–950).
  The [working -10](../drafts/draft-okutomi-session-bound-agent-identity-10.xml#L450-L466)
  distinguishes fresh status/result decisions and external effects.
  Neither text defines a CoCos subscriber ACL. No separate Cocos SRS/FRD
  was identified for that boundary. The local checks below do not change v1,
  retry state, proof rules or cryptography. No new Quint or Tamarin claim.
* `agent/service.go:1174–1177` → `agent/events/events.go` →
  `integrations/cocos/cmd/agent/delivery.go` → log.sock →
  `agent/log/service/service.go:32–70` acknowledges queue admission.
  `cmd/log-forwarder/main.go` sends typed notifications and ordinary logs
  on the same Process stream. The peer is a trusted synthetic destination
  explicitly selected for both. TLS is configured for this fixture, not
  inferred from defaults. `agent/cvms/api/grpc/server.go:50–110` hands the
  message to incoming and supplies peer authentication to Run separately.
  Stream completion alone says nothing about per-message durable receipt.
* `agent/cvms/cvms.proto:12–14,39–75,87–100` has no subscriber registration.
  The server registrations found at this base are the printing sample
  `test/cvms/main.go:325–352` and `cmd/log-forwarder/main_test.go`.
  `cmd/manager/main.go:152` registers another service. No downstream product
  subscriber, ACL or durable receipt implementation was identified here.
* The manifest supplies result consumer keys via
  `agent/cvms/api/grpc/client.go:298–302`. Ingress mTLS terminates before
  `agent/cvms/server/cvm.go:66–91` installs the RPC checks.
  `agent/api/grpc/interceptors.go:48–54` calls
  `agent/auth/auth.go:165–199` for a fresh consumer proof.
  `agent/service.go:1027–1049` checks the consumer index. The first
  successful read triggers ResultsConsumed. A peer trusted to provision
  the manifest is assumed honest in that role. No test of manifest changes.

## Frozen acceptance criteria

1. **O09-C1**. Use two fresh NIC-less Linux guests, only loopback and local
   sockets, standalone Cocos agent, runner and forwarder. Same worker bytes,
   run ID, roles, configuration and exit 0. Vary only the private synthetic
   result value (different content and length). Keys, proofs and clocks
   are fresh. Each worker independently appends one record. Check it before
   and after the reads. No duplicate work. Require one exact ZIP member
   matching the selected result. This is a local result, not proof of an
   external operation or its authoritative outcome.
2. **O09-C2**. Authenticate the agent and forwarder separately at the
   configured mTLS receiver. Require exactly 3 control replies from the
   agent (one accepted run, ConsumingResults, Complete). On the same
   authenticated ingress connection require fresh Result proofs signed
   by the CVMS peer key and provider key to return Unauthenticated and zero
   data before the listed consumer succeeds. Consumer proof is separate
   from the fixture's dual-use TLS identity. No premature consumption.
3. **O09-C3**. Require 7 exact forwarded events with canonical times, run
   ID, origin, type, status and empty details. Expect the agent's
   ReceivingAlgorithm/InProgress, Running/Starting, Running/InProgress,
   Running/Completed, ConsumingResults/Ready and Complete/Completed, plus
   the runner's AlgorithmRun/Warning. Require 24 forwarded log envelopes
   (21 agent and 3 runner), including one fixed worker diagnostic, three
   State and one Result completion, and both shutdown notices. Match all
   producer stdout records (message, level, ID, original timestamp) to
   the wire, and all stderr mirrors to their messages. Forwarder stdout
   has only INFO start and shutdown, stderr empty. Check after exit and
   stream closure. Reject unknown, extra, missing and duplicate fields
   or records. Preserve the pre-execution run ID even though it can link
   status to logs. Validate complete records against a fixed schema and
   compare multisets across guests. Only asynchronous ordering, validated
   clocks and the two exact InitComputation/Algo elapsed-time slots may
   vary. No deletion of other values. Reject raw or derived result values
   through this fixed output contract. Require failing controls for loss,
   duplication, extra fields, changed IDs and substituted result or digest.
4. **O09-C4**. Missing capture, unexecuted guest or failed functional control
   cannot pass. Scope excludes timing, transport metadata, fixture-side
   server logs, attestation, deployment, other workers, trace/metric export,
   external recipients and retention. Keep authenticated notifications
   and role-gated results distinct. No application protocol change.
