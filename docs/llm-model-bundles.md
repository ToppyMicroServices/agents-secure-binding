# Approved model bundles

The `llm-conversation` workflow supports local GGUF and Safetensors models,
with one optional LoRA adapter. A pinned manifest approves the complete base
model and adapter combination. ASB checks every declared file's size and
SHA-256 while copying it into a private directory, then starts the selected
runtime using those copies.

The verifier must approve the manifest independently before use. This can
exclude an unapproved fine-tuned model or adapter whose bytes differ from the
approved set. It does not identify harmful training or prove that an approved
model will follow safe instructions. Computing a new expected digest from the
files under test during startup would bypass that approval decision.

## Inference cache boundaries

The optional [session-bound KV profile](SSOT.md#181-optional-session-bound-inference-kv-cache)
requires control of retained inference state. None of the current ASB
launchers or external providers has been qualified for that profile.
Approval of model files alone establishes no cache guarantee.

[Conditional KV handoff](SSOT.md#182-optional-kv-handoff-on-reconnect)
is a separate, disabled-by-default profile. It requires one authorized,
in-place ownership change on reconnect. No current launcher implements
that operation. The single-use slot API below is unchanged.

- [OpenAI prompt caching](https://developers.openai.com/api/docs/guides/prompt-caching)
  supports explicit mode on the Responses API for models such as GPT-6.2
  Sol. With no breakpoints, explicit mode avoids prompt cache reads and
  writes for that request. It cannot erase previous entries. Cache keys,
  accounting and lifetime settings cannot confirm a session purge. ASB's
  [public constructor](../pkg/llmruntime/openai.go) still rejects external
  endpoints. Its internal client uses the chat completions format for
  local servers.
- [Claude prompt caching](https://platform.claude.com/docs/en/build-with-claude/prompt-caching)
  has provider-specific isolation and refresh rules. A workspace and a
  refreshable lifetime do not identify one live ASB channel or confirm
  destruction at its end.
- [llama.cpp slot erasure](https://github.com/ggml-org/llama.cpp/blob/d0a75b311e636c2aee571ba7ef0b555a60370523/tools/server/README.md#L1357-L1366)
  uses `POST /slots/{id_slot}?action=erase`. In that version, the
  [server](https://github.com/ggml-org/llama.cpp/blob/d0a75b311e636c2aee571ba7ef0b555a60370523/tools/server/server-context.cpp#L6304-L6330)
  requires `--slot-save-path` for slot actions. ASB sets a private
  directory and uses only the erase action. An erased-token count
  covers one slot. The [C API](https://github.com/ggml-org/llama.cpp/blob/d0a75b311e636c2aee571ba7ef0b555a60370523/include/llama.h#L791-L806)
  distinguishes sequence removal from clearing the entire memory's data
  buffers. Never clear a shared context on behalf of one tenant.

These are interface observations as of 21 December 2026. No live provider
or physical erasure test underlies them. A deployment requiring the profile
must refuse dispatch when it cannot verify the backend's guarantees.

## Managed llama.cpp slot cleanup

For protected CPU-to-GPU inference on NVIDIA, select
[`composite.BeginLlama`](composite-attestation.md#connecting-an-application)
with the [guarded build](../integrations/llama/README.md) and independent
platform enforcement. The ordinary managed constructors below verify
slot cleanup only. A device flag does not select SSOT §11.3.

The single-GGUF and GGUF bundle launchers use one exclusive slot per
private server. They set `--parallel 1 --slots --cache-ram 0 --ctx-checkpoints 0`
and never enable the disk prompt cache. Startup verifies the slot API over
the private Unix socket before sending a prompt. A binary without these
options or responses cannot serve this workflow. Transformers and external
endpoints receive no slot commands.

The existing `ManagedGGUF.Generate` call scopes the slot to one generation.
The A2A example uses this path for both agents. In particular, Agent B can
outlive the TLS connection. ASB erases the slot before returning the text,
even if the channel stays open. No cached prefix passes to a second request.
Concurrent admissions to an occupied server fail. Use separate managed
instances for concurrent work.

For explicit control, a trusted local application can call
[`managed.BeginKVSession(sessionCtx)`](../pkg/llmruntime/kv_session.go)
after its ASB checks, with a context cancelled at the end of the accepted
session. Keep the returned object local to that owner. It supports one
`session.Generate(ctx, request)`. Call `session.Purge(ctx)` for manual
erasure or `session.Close()` for normal termination. Either ends admission.
Cancellation of the session context also starts cleanup. Check the returned
error from `Close` to wait for confirmation, including after cancellation.
A cancelled purge waiter leaves cleanup running. No remote peer can select
a slot or request a purge through the v1 wire protocol.

ASB fences the lease, drains or cancels work and suppresses late output.
For a completed generation it checks the idle slot's token count, sends
`POST /slots/0?action=erase`, verifies the exact slot and erased count,
then reads `GET /slots` again. The only slot must be idle with
`n_prompt_tokens` equal to zero. A never-used slot can omit the count and
task ID together. Startup exercises the same erase and readback.

On `llmruntime.ErrKVUnconfirmed`, withhold the result. A failed readback
can be retried with `Purge` on the same session. An ambiguous generation
or erase delivery prevents reuse of the server. Close that runtime and
investigate the unconfirmed cleanup before replacing it. A stale session
cannot clear a later owner's slot.

Confirmation concerns llama.cpp's logical prompt state. It assumes the
pinned server and host report truthfully. It cannot establish physical
zeroization, crash recovery or destruction of every copy under SSOT §18.1.

### Local slot test

The loopback workflow tests use a mock server. To exercise a real CPU
server, use the llama.cpp revision linked above, a self-contained pinned
binary, and Python with NumPy and the dependencies of its `gguf-py`
package. The [fixture generator](../scripts/make-llama-slot-fixture.py)
creates a one-block GGUF with a deterministic two-token completion.
Set `ASB_TEST_LLAMA_SERVER` to the absolute executable path and
`ASB_TEST_LLAMA_SERVER_SHA256` to its trusted `sha256:` digest.

```sh
out=$(mktemp -d)
PYTHONPATH="$LLAMA_CPP/gguf-py" python3 -B scripts/make-llama-slot-fixture.py "$out/model"
export ASB_TEST_LLAMA_GGUF="$out/model/tiny.gguf"
export ASB_TEST_LLAMA_GGUF_SHA256=sha256:bb541631ae5f46244c831f948e0fc026660a20936a13acee3bce358bccdd4bc4
go test -race -count=1 -v ./pkg/llmruntime -run '^TestManagedLlamaSlotIntegration$'
```

## Files and manifest

Stage regular files under fixed `model/` and optional `adapter/` directories:

```text
agent-a/
  manifest.json
  model/
    config.json
    model.safetensors
    tokenizer.json
    tokenizer_config.json
  adapter/
    adapter_config.json
    adapter_model.safetensors
```

Bundle inputs and the local manifest must use absolute, canonical paths with
no symlink components. Materialize files from a Hugging Face cache into a
separate directory; cache snapshot symlinks are rejected. On macOS, resolve
aliases such as `/tmp` to `/private/tmp`. Do not mutate the staged files while
preparing a bundle.

The manifest uses `asb.model-bundle/v1`. This example shows a Safetensors model
with a PEFT LoRA. Digests and sizes below are placeholders to replace with
reviewed values; the manifest must not exceed 64 KiB.

```json
{
  "schema": "asb.model-bundle/v1",
  "format": "safetensors",
  "model": {
    "files": [
      {"path": "config.json", "sha256": "sha256:<64 lowercase hex>", "size": 100},
      {"path": "model.safetensors", "sha256": "sha256:<64 lowercase hex>", "size": 1000},
      {"path": "tokenizer.json", "sha256": "sha256:<64 lowercase hex>", "size": 100},
      {"path": "tokenizer_config.json", "sha256": "sha256:<64 lowercase hex>", "size": 100}
    ]
  },
  "adapter": {
    "format": "peft-lora",
    "files": [
      {"path": "adapter_config.json", "sha256": "sha256:<64 lowercase hex>", "size": 100},
      {"path": "adapter_model.safetensors", "sha256": "sha256:<64 lowercase hex>", "size": 1000}
    ]
  }
}
```

Paths are relative to their component directory. Every file the runtime needs
must appear in `files`, including tokenizer configuration, special-token data,
and chat templates. Undeclared source files are not copied. Missing files,
hash or size mismatches, traversal, duplicate paths, and case collisions stop
startup. The SHA-256 of the exact manifest bytes binds all these files together;
changing the base or adding, replacing, or removing an adapter needs a newly
approved manifest digest. Omit `adapter` entirely for an unadapted model.

The manifest contains no repository or revision fields. Keep the exact source
repositories, immutable commits, review evidence, and approval decision in the
verifier's policy or release record. The loader does not contact Hugging Face
to establish provenance during inference.

## Supported formats

For Safetensors, include `config.json` and either `model.safetensors` or
`model.safetensors.index.json` plus every referenced shard. The index's
`weight_map` must cover exactly the declared Safetensors shards. See the
[Hugging Face shard format](https://huggingface.co/docs/transformers/main/big_models).
The native loader must populate the model without missing, unexpected, or
mismatched weights. Pickle checkpoints, custom model code, and model
quantization configurations are rejected by this path.

The tokenizer must have a self-contained, pinned `tokenizer.json` and
`tokenizer_config.json`. Include a pinned `chat_template.jinja`, or a chat
template in `tokenizer_config.json`; a named template list must contain one
`default` entry. Include `special_tokens_map.json` when needed. The runtime
uses `PreTrainedTokenizerFast` and does not load custom tokenizer classes or
follow alternate file paths from tokenizer metadata. Models that need a
different tokenizer implementation are outside this initial support.

A PEFT adapter requires `adapter_config.json` and
`adapter_model.safetensors`. Its type must be `LORA`, for causal language
modeling, with ordinary additive LoRA weights. DoRA, adapter biases, saved
full modules, layer replication, aLoRA, QALoRA, trainable-token extensions,
and special initialization modes such as PiSSA are rejected. After loading,
ASB checks the adapter's active name, tensor keys, and tensor values against
the verified checkpoint. The adapter's `base_model_name_or_path` is descriptive;
the runtime applies it to the base model already loaded from the approved
bundle. See the [PEFT checkpoint format](https://huggingface.co/docs/peft/main/developer_guides/checkpoint).

For GGUF, set the top-level `format` to `gguf`. The `model` component needs an
`entrypoint`, such as `base.gguf`, and exactly that one file in `files`. An
optional adapter uses `format: "gguf"`, its own `.gguf` `entrypoint`, and one
file. ASB passes it to the pinned `llama-server` with `--lora`. Safetensors PEFT
adapters cannot be attached directly to the GGUF runtime. A converted or
merged model is a different artifact and needs its own approval.

## Run with local manifests

For two Safetensors bundles, first approve their manifest digests and the
Python executable digest. The variables below contain only their 64 lowercase
hexadecimal characters:

```sh
make a2a-test
./build/asb-a2a-test --debug-simple \
  --workflow llm-conversation \
  --prompt-file ./prompt.txt \
  --python-path /absolute/path/to/resolved-python \
  --python-sha256 "sha256:${PYTHON_SHA256}" \
  --python-site-packages /absolute/path/to/trusted/site-packages \
  --transformers-device cpu \
  --llm-request-timeout 2m \
  --agent-a-model-dir /absolute/path/to/agent-a \
  --agent-a-model-manifest /absolute/path/to/agent-a/manifest.json \
  --agent-a-model-manifest-sha256 "sha256:${AGENT_A_MANIFEST_SHA256}" \
  --agent-b-model-dir /absolute/path/to/agent-b \
  --agent-b-model-manifest /absolute/path/to/agent-b/manifest.json \
  --agent-b-model-manifest-sha256 "sha256:${AGENT_B_MANIFEST_SHA256}"
```

The trusted package directory must provide compatible PyTorch, Transformers,
PEFT, Safetensors, and tokenizers installations. Use the resolved Python binary,
not a virtual environment's symlink. ASB copies and hashes the executable;
its standard library and native dependencies must still resolve from the
copy's location. The `-I -S` launch ignores inherited Python configuration and
`.pth` startup files, then explicitly adds the supplied package directory.
That package directory, the standard library, native libraries, and OS remain
trusted dependencies whose bytes are not covered by the executable digest.

CPU is the default device. `--transformers-device cuda` and `mps` select those
devices when supported by the installed runtime and model; device selection
does not establish hardware compatibility. The runtime uses local files and
an isolated, offline Hugging Face cache. Remote code and external inference
APIs are disabled.

`--llm-request-timeout` bounds each model generation request. It defaults to
20 seconds for compatibility; CPU models may need a longer value such as
`2m` or `5m`. The accepted range is greater than zero and at most 10 minutes.
Server startup has a separate five-minute limit.

For a GGUF bundle, supply `--llama-server-path` and
`--llama-server-sha256` instead of the Python options. Each agent selects its
own model bundle. The existing `--agent-a-gguf-*` and `--agent-b-gguf-*`
single-file paths remain supported, but cannot be combined with bundle
settings for the same agent.

## Fetch the manifest through IPFS

Publish the already-approved manifest as a raw block, for example with
`ipfs block put --pin manifest.json`. Replace that agent's local
`--agent-a-model-manifest` option with:

```sh
--agent-a-model-manifest-cid "$APPROVED_MANIFEST_CID" \
--agent-a-model-manifest-sha256 "sha256:${AGENT_A_MANIFEST_SHA256}" \
--kubo-api-url http://127.0.0.1:5001
```

Keep `--agent-a-model-dir` pointing to the staged local files. Agent B uses
the corresponding `--agent-b-*` flags. Exactly one local manifest or CID is
required per agent. The CID must be raw CIDv1 with SHA-256 matching the
independently approved manifest digest. Kubo must listen on a literal loopback
address. Only the manifest is fetched through IPFS; model files stay local.
The [existing IPFS guide](llm-gguf-ipfs-manifest.md) explains DHT discovery and
the trust boundary. Its `asb.huggingface-gguf/v1` schema remains supported by
the legacy single-GGUF flags.

## Verification scope

The Go tests exercise private copying, file and manifest tampering, shard
coverage, adapter approval, and local/mock-Kubo acquisition. Python unit tests
exercise the loader contract with mocked dependencies. They run in the existing
CI package job without installing PyTorch or adding a runner.

On 2026-10-15, a local macOS arm64 CPU test loaded and generated text with a
tiny synthetic Llama checkpoint in single-file, nine-shard, and LoRA forms.
Missing or extra base tensors and a missing adapter tensor were rejected.
An A2A round trip used the sharded model for Agent A and the LoRA model for
Agent B, with simulated attestation. The tested environment was Python 3.14.6,
PyTorch 2.14.1, Transformers 5.19.0, PEFT 0.21.2, Safetensors 0.8.0, and
tokenizers 0.23.3. That run did not cover pretrained checkpoints or CUDA/MPS.

On 2026-10-16 JST, a real SmolLM2-135M-Instruct checkpoint and a locally trained
PEFT LoRA passed two A2A round trips and eleven artifact-rejection cases on a
Mac CPU. See the [real-model validation record](real-model-lora-cpu-validation.md)
for source pins, training evidence, results, and reproduction steps. CUDA/MPS
execution remains untested.

To reproduce this test with those dependencies installed in a virtual environment:

```sh
/path/to/venv/bin/python -B scripts/test-llm-safetensors.py \
  --output /absolute/path/to/new-test-directory --run --run-a2a
```

The script creates small local fixtures without downloading model weights,
checks that its nonzero LoRA changes the logits, and writes `evidence.json`
with dependency versions, test results, and hashes. The A2A run also writes a
report and log. These fixtures test loading and integration, not model safety.

These checks verify the selected local artifacts under the stated host and
runtime assumptions. They do not attest a peer's running weights, determine
whether instructions learned during fine-tuning are appropriate, or prove
which weights an external API uses. The expected manifest digest must be
controlled by the verifier, separately from the agent being checked.
