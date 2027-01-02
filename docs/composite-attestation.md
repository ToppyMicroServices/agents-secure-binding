# Composite attestation for one CUDA inference

The [Go controller](../pkg/llmruntime/composite) implements the signed
appraisal option of [SSOT §11.3](SSOT.md#113-optional-composite-attestation-profile).
It admits one invocation on one NVIDIA GPU. Choose a local Transformers
worker or the [guarded llama.cpp build](../integrations/llama/README.md).
Ordinary GGUF, remote APIs and the debug lab do not select the profile.

**Deployment status.** ASB checks two signed appraisal results, runs a
private worker and checks its observed CUDA target. A deployment must
provide platform appraisal and a live driver-backed allocation through
`Config.Pin`. This repository has no native TDX, SEV-SNP, NVIDIA report
or SPDM verifier for this path. A missing integration denies inference.
The synthetic tests do not qualify hardware.

## Relationship to SBAIP

[Public SBAIP-09 and the local -10 proposal](ietf-draft-alignment.md#inference-and-session-continuity)
both cover operation-bound appraisal when policy constrains model state
(§14). This controller uses the attested **production v1** path. The server
checks that the caller's proof binds the authenticated client key and
this TLS channel. The Agent's grant-authorized proof-signing key can
differ from its mTLS client key. The controller verifies separate signed
appraisals of the serving TEE and GPU. The client receives
only the text response. If model policy applies when a later operation
uses that response, it needs separate evidence linking the prediction to
the producing run. The experimental
[`Draft10Profile`](../drafts/GO_CONFORMANCE.md) is a separate verifier.

## Connecting an application

Choose the profile in the measured service's local configuration before
authentication. Do not offer an alternate provider on failure.

1. Terminate TLS 1.3 with `composite.Accept(ctx, raw, cert, clientRoots)`.
   Keep the serving key, controller, worker, driver, scheduler and any
   plaintext inside the approved guest. Use a dedicated connection with
   bounded framing and no read-ahead. Validate the serving endpoint before
   entrusting it with plaintext. This API assumes the controller already
   holds the request. It cannot protect earlier delivery to a proxy.
2. Use `composite.Begin(cfg, channel, request)` for Transformers or
   `composite.BeginLlama(cfg, channel, request)` for GGUF with required attested
   production v1, expected service, tenant, Agent, task and an authorized
   generation capability. Keep the policy immutable. Change its revision
   on any policy change and invalidate active leases. Supply a trusted
   clock and current authority and attestation trust sources.
3. Send the exact action bytes and nonce from `attempt.Challenge()` to
   the Agent over `channel.Conn()`. The Agent must check its intent before
   signing the normal production v1 proof. The application transports the
   proof on the same channel. Stop all other reads and writes by the
   application before calling `attempt.Execute(ctx, proof)`.
4. Execute derives the binding locally, verifies v1 including the caller
   attestation and reserves replay once. It launches the worker, obtains
   the lease, and refreshes trust and the live path before each use. On
   success the peer receives one newline-terminated JSON object with a
   single `Text` string on the original connection. The controller closes
   the transport. The application closes abandoned connections.
5. Treat a disconnect, partial response or unconfirmed cleanup as an
   uncertain outcome. Never redispatch automatically. Quarantine a device
   on `ErrCleanup`. Output may already have arrived. Cancelled attempts
   and consumed reservations stay consumed.

The action is Go `encoding/json.Marshal` of an ordered record with string
fields `Profile, Revision, Operation, Service, Tenant, Agent, Task,
Capability, Endpoint, DeviceKey, Runtime, Python, Model, Input`.
`Operation` is `generate`. `Input` hashes the Go JSON encoding of
`llmruntime.Request{System, Input}`. `Endpoint` hashes the server leaf's
DER SubjectPublicKeyInfo. `DeviceKey` identifies the authenticated GPU
channel key. Runtime, interpreter and bundle manifest digests pin the
approved stack. Digests here use `sha256:` and lowercase hexadecimal.
For llama.cpp, `Python` is empty. A final `Llama` object contains
`Profile` (`llama.cpp/cuda-slot-v1`), `Server` (executable digest) and
`Device` (expected GPU UUID), in that order. The Agent must check the
entire object. The existing Transformers action omits it.
No v1 token, exporter input format or replay domain changes.

## Supplying the platform integration

Use independent, pinned Ed25519 appraiser keys. `Challenge.Attempt` commits
to the profile, exact grant hash, audience, caller result ID and production
binding, including the action hash, nonce, requester key, exporter hash
and attestation binder. `Challenge.Work` adds the child PID, fresh generation,
device UUID, live CUDA context, model, runtime and interpreter or
llama.cpp server digest. Keep these
references private. Never send tokens, raw exporters or prompts to a verifier.

- Have the CPU and GPU attest to `CPUNonce()` and `GPUNonce()` respectively.
  These 32-byte digests use distinct roles over the same challenge. Verify
  native chains, endorsement validity, fresh collateral, TCB, revocations,
  authorized measurements and production mode with debug disabled. Sign
  the exact typed `CPU.SigningBytes()` and `GPU.SigningBytes()` only after
  independent verification. Cap both Unix-second expiries by collateral,
  policy and allocation validity.
- The CPU appraisal must establish that the measured guest controls this
  mTLS key and this worker. Independently authenticate the peer on the
  active protected CPU-to-GPU association, for example through SPDM.
  Bind its key, unique link generation, exclusive allocation and effective
  device fence to the observed execution. Compare that peer with both
  the NVIDIA CC-On appraisal and local policy. A common nonce, a PCIe bus
  address or a matching UUID cannot establish link protection.
- `Lease.Acquire` must read the actual path under its invalidation lock.
  Never echo the challenge. Hold the allocation immutable until the child
  exits and work drains. `Lease.Lifetime` must be cancellable. Include the
  earliest external cutoff and monitor trust, policy, channel, reset and
  ownership changes. On loss of assurance synchronously fence device
  transfers and execution, cancel the lifetime and retire keys. `Close`
  must confirm drain and isolation before any reassignment.
- For llama.cpp, supply a separate `Lease.Quarantine` to persist the
  prohibition on reuse and drain the device on uncertain cleanup. It
  replaces `Close` in that case. A controller crash or a failed retirement
  call must leave the allocation isolated by default. Release requires
  an independent platform decision. The controller has no recovery daemon.
- Go serializes each permission and the final response with the path lock.
  The worker rechecks CUDA after each wait, immediately before tensor
  transfer and generation, and synchronizes before reporting completion.
  The lock does **not** extend into CUDA kernels. Only a functioning
  device fence can close the interval between a permit and its physical
  use. Process cancellation alone cannot guarantee this. Check already
  queued work and loss of path assurance on real hardware before deployment.

## Supported boundary

For Transformers use a verified local [Safetensors bundle](llm-model-bundles.md) with an
optional pinned LoRA, an approved Python interpreter and measured
dependencies. Set `Device` to `cuda` and expose exactly one GPU with
CUDA context ID, device UUID and allocation owner queries. The measured
runtime must protect its code, libraries and model state against changes.
The worker loads weights to create the execution context **before** the
appraisals. Set `AllowPublicPreload` only for public weights and adapters
approved for this placement. Keep confidential weights, remote loading,
multi-GPU transfers, streaming and batching out of this path.

For llama.cpp use a local GGUF bundle, the same public preload and
single-device restrictions, and the
[native integration and build instructions](../integrations/llama/README.md).
The native guard and private slot readback must both confirm cleanup
before the final path check and response. A failure after that write
(for example, a failed lease close) cannot recall delivered bytes.

Neither worker reuses KV across requests. Even if the application
[continues the same task](ietf-draft-alignment.md#what-can-survive-a-reconnect),
a new connection requires fresh execution checks. The optional
[KV-02 rule](SSOT.md#181-optional-session-bound-inference-kv-cache) gives
that connection a new cache partition. Any future transfer profile would
need separate authorization for the state and transfer path, a fresh
destination appraisal, revocation and purge checks, and the original
retention ceiling.

## Reproduce the synthetic controls

```sh
go test -race -count=1 ./pkg/llmruntime/... ./pkg/production
python3 -I -S -B -m unittest discover -s pkg/llmruntime -p '*_test.py'
sh interop/direct-v1/check-releases.sh
```

The tests use real mTLS over in-memory connections, signed synthetic appraisals
and synthetic CUDA observations. `TestCompositeWorkerProtocol` runs the
private pipe protocol and real generation wrapper in a child process with
mock tensors and model. An independent file records both transfer and
generation on success. A context change after transfer must suppress
generation and all response bytes. Additional tests cover mismatched
peers, stale reports, worker substitution, concurrent reuse, cancellation,
time bounds and retained replay reservations. See the [formal mapping](../formal/MODEL_MAP.md#composite-attestation)
for assumptions and remaining deployment checks.

For llama.cpp, `TestLlamaComposite` and `TestLlamaReleaseBarrier` run the
public entry point with the real socket, child, pipes, mTLS and signed
synthetic appraisals. A fixture records permitted work and slot operations.
`TestLlamaNativeBridge` uses the actual C++ guard with host observations.
The Python suite checks the guard's events and effects independently.
Use the [CPU controls](../integrations/llama/README.md#local-controls) to
exercise ordinary cleanup and rejection of an unmodified server.
