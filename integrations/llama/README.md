# Single-request llama.cpp on a protected NVIDIA path

Use [SSOT §11.3.1](../../docs/SSOT.md#1131-single-request-llamacpp-on-nvidia)
only with **both** the guarded server below and a measured guest supplying
[platform enforcement](../../docs/composite-attestation.md#supplying-the-platform-integration).
The Go application never negotiates down to CPU inference. Stock
`llama-server`, CUDA flags or a successful slot erase cannot enable this mode.

## Build the private server

Use a trusted Linux build environment. The reviewed upstream input is
[llama.cpp at d0a75b3](https://github.com/ggml-org/llama.cpp/tree/d0a75b311e636c2aee571ba7ef0b555a60370523).
Set `LLAMA_CPP` to a local Git checkout containing that commit. Use a new
private destination. [prepare.py](prepare.py) checks out the pinned
revision into it, verifies the integration points and installs the guard.
It leaves the original checkout alone. The example targets SM90 and
requires the NVIDIA CUDA 12.9 toolkit with CUDA driver and NVML headers
and link libraries, CMake 3.31 and a compatible host compiler and libc.

```sh
out=$(mktemp -d)
python3 -I -B integrations/llama/prepare.py "$LLAMA_CPP" "$out/src"
cmake -S "$out/src" -B "$out/build" -DCMAKE_BUILD_TYPE=Release \
  -DBUILD_SHARED_LIBS=OFF -DLLAMA_BUILD_SERVER=ON -DLLAMA_BUILD_APP=OFF \
  -DLLAMA_BUILD_TESTS=OFF -DLLAMA_BUILD_EXAMPLES=OFF -DLLAMA_OPENSSL=OFF \
  -DLLAMA_BUILD_UI=OFF -DLLAMA_USE_PREBUILT_UI=OFF -DGGML_NATIVE=OFF \
  -DGGML_OPENMP=OFF -DGGML_CCACHE=OFF -DFETCHCONTENT_FULLY_DISCONNECTED=ON \
  -DGGML_CUDA=ON -DGGML_CUDA_NCCL=OFF -DGGML_CUDA_GRAPHS=OFF \
  -DCMAKE_CUDA_ARCHITECTURES=90-real
cmake --build "$out/build" --target llama-server -j3
sha256sum "$out/build/bin/llama-server"
```

Approve the executable, runtime and dependencies through your own build
and measurement policy. The executable digest alone does not cover
dynamic libraries. Resolve the real NVIDIA libraries from a trusted
system installation in the guest. The controller passes an empty
environment, so development paths and linker stubs cannot supply the
runtime. Never use the synthetic tests to mint a production appraisal.

## Select and enforce

1. Follow the [Direct-Agent v1 application flow](../../docs/composite-attestation.md#connecting-an-application).
   Select `composite.BeginLlama(cfg, channel, request)` before signing.
   Use `cfg.Worker.Device = "cuda"`, absolute `ServerPath`, trusted
   `ServerSHA256` and a [local GGUF manifest](../../docs/llm-model-bundles.md#files-and-manifest)
   with optional pinned GGUF LoRA. Leave Python fields and manifest CID
   empty. Only approved public weights and adapters may load before
   appraisal. The profile pins one visible GPU, full repeating and output
   layer assignment to CUDA0, no splitting, auto-fit or warmup, one slot,
   no prompt-cache checkpointing and one request. The measured CPU TEE
   still handles the input layer, host operations and sampling.
2. Supply `Config.Pin` and a cancellable, exclusive `composite.Lease`.
   The platform must independently establish production CPU TEE and
   NVIDIA CC-On, protected channel peer and generation, integrity,
   confidentiality and replay protection of transfers, actual process,
   execution context and model, and a device fence for pending work.
   Follow [NVIDIA's platform trust assumptions](https://docs.nvidia.com/confidential-computing/virtual-machines/threat-model).
   A UUID and an NVML mode check cannot authenticate a channel. ASB
   validates signed appraisals and live observations. Platform attestation,
   channel establishment, encryption and device fencing are deployment
   responsibilities. Without them the application must refuse this profile.
3. Use `attempt.Challenge()` and `attempt.Execute(ctx, proof)` on the
   original dedicated channel. Production v1 acceptance and one committed
   replay reservation precede startup. The controller checks the Unix
   peer PID at every dial. Prompt writes, tensor transfers, graph
   submission and final release recheck the same live association under
   the platform lock. The lock covers enqueue. The independent device
   fence must stop later execution on expiry, trust loss, reset or reassignment.
4. On an ambiguous cleanup, `Lease.Quarantine` must keep the allocation
   unavailable, even after restart. Never redispatch. Successful retirement
   uses `Lease.Close` after stopping the worker. A late close error cannot
   recall a response already sent. A separate operational decision is
   required before using an isolated device again.

## Observations and limits

[The controller](../../pkg/llmruntime/composite/llama.go) creates two
inherited pipes. Only this child uses them. The [native guard](guard.cuh)
checks production CC mode with DevTools off, a single device, CUDA UUID
and context ID. An initial synchronized empty-slot probe emits `ready`.
Each guarded operation emits one `upload`, `compute` or `download` message
on FD 3, waits for an eight-byte big-endian Unix millisecond cutoff on
FD 4, rechecks the target and deadline, and emits `queued` after the
operation is submitted. Messages are newline-delimited JSON objects with
only `stage`, `device` and `context`. Keep these pipes private. One graph
permission covers its internal CUDA operations. It does not observe every
physical bus transaction.

Before releasing a result the controller requires a completed transfer,
compute and download sequence. The server synchronizes the context, calls
`llama_memory_clear(mem, true)` and requires a nonempty CUDA buffer zero-fill
with successful stream synchronization during that call. It checks the
empty sequence positions, synchronizes again and emits `cleared` on the
same device and context, then closes FD 3. The controller also checks
positive pre-erase occupancy, the exact erase receipt and a fresh idle zero
[slot readback](../../docs/SSOT.md#251-managed-llamacpp-slot-erasure).
Neither a pipe event nor the HTTP response alone allows release. These
observations do not read every VRAM byte, prove physical sanitization or
implement the cross-session cache contract of §18.1.

## Local controls

```sh
go test -race -count=1 ./pkg/llmruntime/composite -run '^TestLlama(Composite|ReleaseBarrier|Target|NativeBridge)$'
python3 -I -S -B -m unittest discover -s pkg/llmruntime -p 'llama_guard_test.py'
```

The first command uses synthetic appraisals, a private fixture process,
an independent effect log and actual mTLS response bytes. With a C++
compiler, `TestLlamaNativeBridge` loads the guard into the fixture process
and checks the real pipe protocol, including context change and a missing
device wipe. The second
compiles the guard with host stand-ins for CUDA and NVML. For an unmodified
CPU build first run the [real slot test](../../docs/llm-model-bundles.md#local-slot-test).
Keep the same four fixture variables in the same shell and run

```sh
ASB_TEST_LLAMA_STOCK_CPU=1 go test -race -count=1 ./pkg/llmruntime/composite -run '^TestLlamaStockCPU$'
```

The ordinary server must pass the slot test and fail protected admission.
These controls cannot qualify a physical GPU. Before deployment use
independent platform observations to verify the real CC path and device
work, including reset and cancellation while queued, KV buffer clear and
drain, and zero application output when any required confirmation is lost.
