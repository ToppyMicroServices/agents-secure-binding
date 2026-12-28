# O09 — Cocos result readers and the CVMS peer

Frozen against `ee8991fd959e69efddc2c205e98e971b0da15031`. This test concerns
one configured notification peer and a successful worker's private output.
[The shutdown check](o09-cocos-shutdown.md) varied worker exit status.

## Authority and observation points

* [SSOT](SSOT.md) line 151 treats legacy CoCos as implementation experience.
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

## Reproduce on an offline Linux amd64 host

From the root of a clean checkout, use Go 1.26.12, make, Python 3, dpkg-deb,
a populated Go module cache and the local Debian packages listed in
[the manifest](../test/cocos/debian-packages.tsv). The argument is a flat
directory with each archive named by its Debian basename or `PACKAGE.deb`.
The harness checks the listed SHA-256 values. No install, KVM, host mounts,
network card or host privileges are needed.

```sh
export GOTOOLCHAIN=local GOPROXY=off GOTELEMETRY=off
go test -race -count=1 -v ./test/cocos
go vet -tags cocos_vm ./test/cocos
(cd integrations/cocos && GOWORK=off go test -race -count=100 -run '^(TestSetupDiagnosticID|TestDiagnosticLifetime)$' ./cmd/agent)
python3 test/cocos/run.py /path/to/deb-cache
```

The Go controls check the parser with a valid transcript in two
orders and 17 rejected mutations. Only the Python command builds and exercises
the three binaries in disposable guests. Do not run the guest test on the
host. It uses real service socket paths and requires UID 1000 in /fixture.
The agent uses the nested Makefile with GOWORK=off. The original v2
dependency was `474d9955ffbc`. The [integrated checks](o09-acceptance.md)
use `37f52afd18e6`. The runner, forwarder and CVMS server use
the checked-out workspace. The synthetic CVMS service receives messages
through the repository server. Its test callback supplies the configuration.
No subscriber is installed. A single ephemeral certificate has both server
and client usages so the very same peer key can be checked at ingress.

The [checker](../test/cocos/transcript_test.go) checks typed fields after
protobuf decoding. It checks the original producer timestamps and durations
against their local copies and permits JSON whitespace differences.
Only after exact validation does it compare the normalized 24-log fingerprints.
It checks typed events, control replies and the two local forwarder lines
against fixed values separately. This does not classify lifecycle status as
execution evidence. Fixed diagnostics and the existing ID can be correlated.
A different workload could itself write private output to stderr. The test
does not promise general output sanitization or prove a subscriber policy.

## Setup ordering and failure reporting

The guest waits for RunRes and both automatic-download diagnostics before
writing the worker input and uploading any program. The asynchronous
ReceivingAlgorithm action could log before the original InitComputation
middleware set the shared handler ID. See `agent/service.go:260–265,462–473,545`,
`agent/api/logging.go:43–48`, `integrations/cocos/cmd/agent/delivery.go:41–62`
and `integrations/cocos/internal/logger/protohandler.go:109–112`.
Independent replay at `e20dfef8` found both IDs absent in one guest of
each of two pairs. A separate four-pair replay observed the same failure
in the third pair. These messages preceded worker input, so
the discrepancy alone does not establish private result disclosure.

The standalone agent now binds the computation ID on its synchronous
`ReceivingAlgorithm/InProgress` notification under the existing diagnostics
lock. This action follows the service's computation lifetime check and
precedes both setup messages. The local InitComputation wrapper binds
the same ID on success if it runs first. Startup logs before the action keep their existing
behavior. This changes no event, authorization rule or queue operation.
The ID remains a possible link between ordinary logs and lifecycle status.

`TestSetupDiagnosticID` forces each order and a previous binding at the
handler boundary. It also checks that unrelated events and an empty ID
cannot select a new group. `TestDiagnosticLifetime` uses the actual Cocos
diagnostic and metrics wrappers with synthetic service replies. It checks
local stdout and the producer queue across a successful initialization,
a failed stop, a successful stop, a rejected initialization and the next
successful computation. A failed stop retains the association. A successful
stop logs under the old ID and then clears it before returning to CVMS.
An initialization warning still describes the attempted ID in its message
without binding the rejected ID to later logs. These are component checks.
The paired guests each run a single job and do not exercise a live reset.

Both IDs remain mandatory. Five additional controls check either or both
missing IDs and concurrent output discrepancies. A setup-only diagnosis
requires all other fields and local mirrors to match. No failed capture
receives a passing log fingerprint. The harness reports both guests, never
retries a failed case, and fails the pair if either fails.
