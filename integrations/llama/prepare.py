#!/usr/bin/env python3
# Copyright (c) 2026 ToppyMicroServices OÜ
# SPDX-License-Identifier: Apache-2.0

"""Build-time integration for one reviewed llama.cpp revision. No network."""

import argparse
import hashlib
from pathlib import Path
import subprocess


REVISION = "d0a75b311e636c2aee571ba7ef0b555a60370523"
CUDA = "ggml/src/ggml-cuda/"
SERVER = "tools/server/"
FILES = {
    "src/llama-model.cpp": "5cedec1e308b2347e131a2dcf75774bd2625f8f7c7fd852dfe0ed6c2e8423670",
    CUDA + "ggml-cuda.cu": "30f26a91f75f7f7d8d7f6cfbb7d5607807d66fced123fda8d8800428b81b2578",
    CUDA + "CMakeLists.txt": "2ded7ecb6f9aecc42621724c8a134a6ce0a1804a0bec2b9d738a319b64f734bb",
    SERVER + "server.cpp": "af189969b790f2a15a5990be796e197feb21bfff51b86a429aed42856be15e68",
    SERVER + "server-context.cpp": "96cdeda1aa5d7e974214db308bb60b0f2d86c40f8c9ca8bfd53355def8069f82",
}


def replace_once(text, old, new):
    if text.count(old) != 1:
        raise ValueError("unexpected integration point")
    return text.replace(old, new)


def patch_model(text):
    # Keep the upstream CPU input layer. Only accept CUDA0 for model
    # layers and the output, without the optional CPU weight fallback.
    fallback = """        // add CPU buffer types as a fallback
        buft_list.insert(buft_list.end(), pimpl->cpu_buft_list.begin(), pimpl->cpu_buft_list.end());
"""
    text = replace_once(text, fallback, "")
    point = "    pimpl->dev_output = get_layer_buft_list(n_layer_all);"
    check = """
    if (devices.size() != 1 || split_mode != LLAMA_SPLIT_MODE_NONE ||
        n_layer_all <= 0 || act_gpu_layers != n_layer_all + 1 ||
        ggml_backend_dev_type(devices.front().dev) != GGML_BACKEND_DEVICE_TYPE_GPU ||
        std::string(ggml_backend_dev_name(devices.front().dev)) != "CUDA0") {
        throw std::runtime_error("unsupported accelerator assignment");
    }"""
    return replace_once(text, point, point + check)


def patch_cuda(text):
    # Uniform authorization at synchronous, async, batched and 2D tensor
    # entry points. No CUDA code can be used as a CPU simulation fallback.
    for op, stage in (("set", "upload"), ("get", "download")):
        for buf, suffix in (("buffer_", ""), ("buffer_", "_2d"), ("buffer_", "_n"),
                            ("", "_async"), ("", "_2d_async")):
            sig = "static void ggml_backend_cuda_" + buf + op + "_tensor" + suffix + "("
            start = text.index(sig)
            end = text.index("\n}", start)
            fn = text[start:end]
            if buf:
                point = "ggml_cuda_set_device(ctx->device);"
            else:
                point = 'GGML_ASSERT(buf->buft == ggml_backend_cuda_buffer_type(cuda_ctx->device) && "unsupported buffer type");'
            gated = replace_once(fn, point, point + '\n    asb::Permit permit("' + stage + '");')
            text = replace_once(text, fn, gated)
    graph = "static enum ggml_status ggml_backend_cuda_graph_compute("
    start = text.index(graph)
    end = text.index("\n}", start)
    fn = text[start:end]
    point = "ggml_cuda_set_device(cuda_ctx->device);"
    gated = replace_once(fn, point, point + '\n    asb::Permit permit("compute");')
    text = replace_once(text, fn, gated)
    point = """    CUDA_CHECK(cudaMemsetAsync(ctx->dev_ptr, value, buffer->size, cudaStreamPerThread));
    CUDA_CHECK(cudaStreamSynchronize(cudaStreamPerThread));"""
    text = replace_once(text, point, point + "\n    asb::zeroed(value, buffer->size);")
    return '#include "asb-guard.cuh"\n' + text


def patch_server(text):
    mark = "    routes.update_meta(ctx_server);"
    return 'extern "C" void asb_loaded();\n' + replace_once(text, mark, "    asb_loaded();\n" + mark)


def patch_slot(text):
    mark = "                    auto res = std::make_unique<server_task_result_slot_erase>();"
    clear = """                    // ASB owns the entire single-slot context.
                    auto mem = llama_get_memory(ctx_tgt);
                    if (slots.size() != 1 || id_slot != 0 || ctx_dft || !mem) {
                        std::_Exit(125);
                    }
                    llama_synchronize(ctx_tgt);
                    asb_begin_wipe();
                    llama_memory_clear(mem, true);
                    llama_synchronize(ctx_tgt);
                    if (llama_memory_seq_pos_min(mem, 0) != -1 ||
                        llama_memory_seq_pos_max(mem, 0) != -1) {
                        std::_Exit(125);
                    }
                    asb_cleared(n_erased == 0);
"""
    pre = "                    // Erase token cache"
    text = replace_once(text, pre, "                    asb_before_clear();\n" + pre)
    prefix = """#include <cstdlib>
extern "C" void asb_before_clear();
extern "C" void asb_begin_wipe();
extern "C" void asb_cleared(bool);
"""
    return prefix + replace_once(text, mark, clear + mark)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path, help="local upstream Git checkout")
    parser.add_argument("destination", type=Path, help="new private build tree")
    args = parser.parse_args()
    root = args.destination.resolve()
    root.mkdir(mode=0o700)
    subprocess.run(["git", "clone", "--no-hardlinks", "--no-checkout", "--quiet",
                    str(args.source.resolve()), str(root)], check=True)
    subprocess.run(["git", "-C", str(root), "checkout", "-q", "--detach", REVISION], check=True)
    sources = {}
    for name, expected in FILES.items():
        data = (root / name).read_bytes()
        if hashlib.sha256(data).hexdigest() != expected:
            raise ValueError("unexpected upstream source: " + name)
        sources[name] = data.decode("utf-8")
    sources["src/llama-model.cpp"] = patch_model(sources["src/llama-model.cpp"])
    sources[CUDA + "ggml-cuda.cu"] = patch_cuda(sources[CUDA + "ggml-cuda.cu"])
    sources[SERVER + "server.cpp"] = patch_server(sources[SERVER + "server.cpp"])
    sources[SERVER + "server-context.cpp"] = patch_slot(sources[SERVER + "server-context.cpp"])
    sources[CUDA + "CMakeLists.txt"] += "\ntarget_link_libraries(ggml-cuda PRIVATE CUDA::cuda_driver CUDA::nvml)\n"
    for name, data in sources.items():
        (root / name).write_text(data, encoding="utf-8")
    (root / CUDA / "asb-guard.cuh").write_bytes(Path(__file__).with_name("guard.cuh").read_bytes())


if __name__ == "__main__":
    main()
