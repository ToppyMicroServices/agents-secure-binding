# Copyright (c) 2026 ToppyMicroServices OÜ
# SPDX-License-Identifier: Apache-2.0
"""Run the real private worker and ModelEngine with synthetic CUDA allocations."""

import importlib.util
from pathlib import Path
import sys
from unittest import mock


spec = importlib.util.spec_from_file_location(
    "asb_worker_fixture", Path(__file__).resolve().parents[2] / "composite_worker_test.py")
fixture = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fixture)


def run(audit):
    case = fixture.WorkerTests()
    case.setUp()
    tensor = case.prepare_transfer()
    transferred = object()

    def tokenize(messages, **kwargs):
        if messages != [{"role": "system", "content": "policy"},
                        {"role": "user", "content": "request"}]:
            raise ValueError("wrong inference input")
        return {"input_ids": tensor}

    # Observe effects at the tensor and model, independently of the frames.
    def transfer(device):
        print("transfer", file=audit, flush=True)
        if device != "cuda:0":
            raise ValueError("wrong CUDA placement")
        return transferred

    def generate(*, input_ids, generation_config):
        print("generate", file=audit, flush=True)
        if input_ids is not transferred or generation_config is not case.engine.generation_config:
            raise ValueError("wrong generation inputs")
        return [[1, 2, 3, 4, 5]]

    case.engine.tokenizer.apply_chat_template.side_effect = tokenize
    tensor.to.side_effect = transfer
    case.engine.model.generate.side_effect = generate
    case.engine.tokenizer.decode.return_value = "synthetic-output"
    with mock.patch.object(fixture.worker.ctypes, "CDLL", return_value=case.driver):
        fixture.worker.serve(case.engine, True, sys.stdin.buffer, sys.stdout.buffer)
        if sys.stdin.buffer.read(1):
            raise ValueError("unexpected reuse")


if __name__ == "__main__":
    try:
        with open(sys.argv[1], "a", encoding="ascii") as stream:
            run(stream)
    except Exception:
        sys.exit(1)
