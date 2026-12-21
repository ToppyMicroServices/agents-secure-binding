#!/usr/bin/env python3
# Copyright (c) 2026 ToppyMicroServices OÜ
# SPDX-License-Identifier: Apache-2.0
"""Write a tiny deterministic GGUF for TestManagedLlamaSlotIntegration.

Use NumPy and the gguf-py package from the tested llama.cpp source tree.
The single block has zero attention and feed-forward weights. Its output
projection emits A after the prompt suffix, then EOS. No weights are fetched.
"""

import argparse
from pathlib import Path

import gguf
import numpy as np


def write_model(path):
    writer = gguf.GGUFWriter(path, "llama")
    writer.add_name("ASB local synthetic fixture")
    writer.add_context_length(1024)
    writer.add_embedding_length(32)
    writer.add_block_count(1)
    writer.add_feed_forward_length(64)
    writer.add_head_count(1)
    writer.add_head_count_kv(1)
    writer.add_rope_dimension_count(32)
    writer.add_layer_norm_rms_eps(1e-5)
    writer.add_tokenizer_model("llama")
    tokens = ["<unk>", "<s>", "</s>"] + [f"<0x{i:02X}>" for i in range(256)] + ["A", "▁"]
    writer.add_token_list(tokens)
    writer.add_token_scores([0.0] * len(tokens))
    writer.add_token_types([2, 3, 3] + [6] * 256 + [1, 1])
    writer.add_unk_token_id(0)
    writer.add_bos_token_id(1)
    writer.add_eos_token_id(2)
    writer.add_add_bos_token(True)
    writer.add_chat_template("{% for message in messages %}{{ message['content'] }}{% endfor %}{{ '!' }}")

    marker = tokens.index("A")
    embedding = np.zeros((len(tokens), 32), dtype=np.float32)
    embedding[:, 0] = 1
    embedding[marker, :2] = [0, 1]
    output = np.zeros_like(embedding)
    output[marker, 0] = 32
    output[tokens.index("</s>"), 1] = 32
    writer.add_tensor("token_embd.weight", embedding)
    writer.add_tensor("output.weight", output)
    for name in ["output_norm", "blk.0.attn_norm", "blk.0.ffn_norm"]:
        writer.add_tensor(name + ".weight", np.ones(32, dtype=np.float32))
    for name in ["attn_q", "attn_k", "attn_v", "attn_output"]:
        writer.add_tensor(f"blk.0.{name}.weight", np.zeros((32, 32), dtype=np.float32))
    for name in ["ffn_gate", "ffn_up"]:
        writer.add_tensor(f"blk.0.{name}.weight", np.zeros((64, 32), dtype=np.float32))
    writer.add_tensor("blk.0.ffn_down.weight", np.zeros((32, 64), dtype=np.float32))
    writer.write_header_to_file()
    writer.write_kv_data_to_file()
    writer.write_tensors_to_file()
    writer.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path, help="new fixture directory")
    args = parser.parse_args()
    args.directory.mkdir(mode=0o700)
    write_model(args.directory / "tiny.gguf")
