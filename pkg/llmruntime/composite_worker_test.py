# Copyright (c) 2026 ToppyMicroServices OÜ
# SPDX-License-Identifier: Apache-2.0
"""Synthetic worker checks. No CUDA, PyTorch, network or third-party packages."""

import contextlib
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock


script = Path(__file__).with_name("composite_worker.py")
spec = importlib.util.spec_from_file_location("asb_worker", script)
worker = importlib.util.module_from_spec(spec)
spec.loader.exec_module(worker)

MESSAGES = [{"role": "user", "content": "synthetic"}]
FEED = json.dumps({"op": "feed", "messages": MESSAGES, "until": 100}).encode() + b"\n"
SUBMIT = b'{"op":"submit","until":200}\n'
TRANSFER = b'{"op":"transfer","until":200}\n'
GENERATE = b'{"op":"generate","until":200}\n'
RELEASE = b'{"op":"release","until":200}\n'
JOB = FEED + SUBMIT + TRANSFER + GENERATE
STAGES = ["ready", "loaded", "transfer", "generate"]


def store(pointer, value):
    pointer._obj.value = value
    return 0


class WorkerTests(unittest.TestCase):
    def setUp(self):
        self.now = 1
        self.context = 123
        self.uuid = bytes(range(16))
        self.driver = mock.Mock()
        self.driver.cuCtxGetCurrent.side_effect = lambda ptr: store(ptr, 7)
        self.driver.cuCtxGetId.side_effect = lambda ctx, ptr: store(ptr, self.context)
        self.driver.cuCtxGetDevice.side_effect = lambda ptr: store(ptr, 0)
        self.driver.cuDeviceGetUuid_v2.side_effect = self.write_uuid
        self.driver.cuPointerGetAttribute.side_effect = lambda ptr, kind, addr: store(ptr, 7)
        self.engine = mock.Mock(device="cuda:0")
        self.engine.torch.cuda.device_count.return_value = 1
        self.engine.torch.cuda.current_device.return_value = 0
        self.engine.complete.side_effect = self.complete
        self.weight = mock.Mock(device=SimpleNamespace(type="cuda", index=0))
        self.engine.model.training = False
        self.engine.model.parameters.return_value = [self.weight]
        self.engine.model.buffers.return_value = []
        self.engine.model.get_model_status.return_value = SimpleNamespace(
            enabled=True, active_adapters=["default"], merged_adapters=[])
        self.sink = io.BytesIO()

    @staticmethod
    def complete(messages, before_use):
        before_use("transfer")
        before_use("generate")
        return "response"

    def write_uuid(self, dest, device):
        dest._obj[:] = self.uuid
        return 0

    def serve(self, frames=JOB + RELEASE):
        with mock.patch.object(worker.ctypes, "CDLL", return_value=self.driver), \
                mock.patch.object(worker.time, "time_ns", side_effect=lambda: self.now * 1_000_000):
            worker.serve(self.engine, True, io.BytesIO(frames), self.sink)

    def replies(self):
        return [json.loads(line) for line in self.sink.getvalue().splitlines()]

    def test_one_pinned_job(self):
        self.serve(JOB + RELEASE + SUBMIT)
        self.engine.complete.assert_called_once_with(MESSAGES, before_use=mock.ANY)
        identity = {"device": "GPU-00010203-0405-0607-0809-0a0b0c0d0e0f", "context": "123"}
        self.assertEqual(self.replies(), [
            {"stage": "ready", **identity}, {"stage": "loaded", **identity},
            {"stage": "transfer", **identity}, {"stage": "generate", **identity},
            {"stage": "done", "text": "response", **identity},
            {"stage": "released", **identity}])

    def test_feed_never_starts_inference(self):
        for suffix in (b"", RELEASE, b'{"op":"submit","op":"submit","until":100}\n',
                       b'{"op":"submit","until":true}\n', SUBMIT.rstrip(),
                       b"x" * worker.MAX_FRAME + b"\n"):
            with self.subTest(size=len(suffix)), self.assertRaises(ValueError):
                self.serve(FEED + suffix)
        self.engine.complete.assert_not_called()

    def drift_at(self, operation):
        original = worker.read_command

        def changed(*args):
            result = original(*args)
            if result["op"] == operation:
                self.context += 1
            return result

        with mock.patch.object(worker, "read_command", side_effect=changed), self.assertRaises(RuntimeError):
            self.serve()

    def test_drift_after_loading_blocks_submission(self):
        self.drift_at("submit")
        self.engine.complete.assert_not_called()
        self.assertEqual([r["stage"] for r in self.replies()], ["ready", "loaded"])

    def test_drift_before_release_blocks_confirmation(self):
        self.drift_at("release")
        self.engine.complete.assert_called_once()
        self.assertEqual([r["stage"] for r in self.replies()], STAGES + ["done"])

    def prepare_transfer(self):
        # Run the actual ModelEngine sequencing against synthetic tensors.
        tensor = mock.Mock(shape=(1, 4))
        self.engine.input_limit = 32
        self.engine.tokenizer.apply_chat_template.return_value = {"input_ids": tensor}
        self.engine.torch.inference_mode = contextlib.nullcontext
        self.engine.complete = worker.server.ModelEngine.complete.__get__(self.engine)
        return tensor

    def test_model_engine_receives_both_permissions(self):
        tensor = self.prepare_transfer()
        self.engine.model.generate.return_value = [[1, 2, 3, 4, 5]]
        self.engine.tokenizer.decode.return_value = "ok"
        self.serve()
        tensor.to.assert_called_once_with("cuda:0")
        self.engine.model.generate.assert_called_once_with(
            input_ids=tensor.to.return_value, generation_config=self.engine.generation_config)
        self.assertEqual([r["stage"] for r in self.replies()], STAGES + ["done", "released"])
        self.assertEqual(self.replies()[4]["text"], "ok")

    def test_missing_generate_callback_cannot_yield_output(self):
        def incomplete(messages, before_use):
            before_use("transfer")
            return "no permission"

        self.engine.complete.side_effect = incomplete
        with self.assertRaisesRegex(RuntimeError, "missing CUDA operation"):
            self.serve()
        self.assertEqual([r["stage"] for r in self.replies()], STAGES[:3])

    def test_out_of_order_permission_blocks_transfer(self):
        tensor = self.prepare_transfer()
        with self.assertRaises(ValueError):
            self.serve(FEED + SUBMIT + GENERATE)
        tensor.to.assert_not_called()
        self.engine.model.generate.assert_not_called()

    def test_no_permission_blocks_generation(self):
        tensor = self.prepare_transfer()
        with self.assertRaises(ValueError):
            self.serve(FEED + SUBMIT + TRANSFER)
        tensor.to.assert_called_once_with("cuda:0")
        self.engine.model.generate.assert_not_called()

    def test_context_changes_while_waiting_for_transfer(self):
        tensor = self.prepare_transfer()
        self.drift_at("transfer")
        tensor.to.assert_not_called()
        self.engine.model.generate.assert_not_called()

    def test_context_changes_while_waiting_for_generation(self):
        tensor = self.prepare_transfer()
        self.drift_at("generate")
        tensor.to.assert_called_once_with("cuda:0")
        self.engine.model.generate.assert_not_called()

    def test_expired_after_tokenization_blocks_transfer(self):
        tensor = self.prepare_transfer()

        def tokenize(*args, **kwargs):
            self.now = 100
            return {"input_ids": tensor}

        self.engine.tokenizer.apply_chat_template.side_effect = tokenize
        with self.assertRaises(ValueError):
            self.serve()
        tensor.to.assert_not_called()
        self.engine.model.generate.assert_not_called()

    def test_changed_context_after_transfer_blocks_generation(self):
        tensor = self.prepare_transfer()
        tensor.to.side_effect = lambda device: setattr(self, "context", 456)
        with self.assertRaises(RuntimeError):
            self.serve()
        tensor.to.assert_called_once_with("cuda:0")
        self.engine.model.generate.assert_not_called()

    def test_foreign_buffer_blocks_ready(self):
        self.engine.model.buffers.return_value = [mock.Mock(device=SimpleNamespace(type="cpu", index=None))]
        with self.assertRaises(RuntimeError):
            self.serve()
        self.engine.complete.assert_not_called()
        self.assertEqual(self.replies(), [])

    def test_unknown_allocation_or_disabled_adapter_fails(self):
        self.driver.cuPointerGetAttribute.side_effect = lambda ptr, kind, addr: store(ptr, 8)
        with self.assertRaises(RuntimeError):
            self.serve()
        self.engine.model.get_model_status.return_value.enabled = False
        with self.assertRaisesRegex(RuntimeError, "adapter"):
            self.serve()
        self.assertEqual(self.replies(), [])

    def test_device_change_during_inference_suppresses_text(self):
        self.engine.torch.cuda.synchronize.side_effect = lambda index: setattr(self, "uuid", b"x" * 16)
        with self.assertRaises(RuntimeError):
            self.serve()
        self.engine.complete.assert_called_once()
        self.assertEqual([r["stage"] for r in self.replies()], STAGES)

    def test_refuse_expired_feed(self):
        self.now = 100
        with self.assertRaises(ValueError):
            self.serve()
        self.engine.complete.assert_not_called()

    def test_clock_rollback_during_inference_suppresses_text(self):
        self.now = 50
        self.engine.torch.cuda.synchronize.side_effect = lambda index: setattr(self, "now", 49)
        with self.assertRaises(ValueError):
            self.serve()
        self.engine.complete.assert_called_once()
        self.assertEqual([r["stage"] for r in self.replies()], STAGES)

    def test_later_command_cannot_extend_deadline(self):
        self.engine.torch.cuda.synchronize.side_effect = lambda index: setattr(self, "now", 100)
        with self.assertRaises(ValueError):
            self.serve()
        self.engine.complete.assert_called_once()
        self.assertEqual([r["stage"] for r in self.replies()], STAGES)

    def test_expiry_at_release_suppresses_confirmation(self):
        with self.assertRaises(ValueError):
            self.serve(JOB + b'{"op":"release","until":1}\n')
        self.assertEqual([r["stage"] for r in self.replies()], STAGES + ["done"])

    def test_worker_never_falls_back_or_emits_library_noise(self):
        with tempfile.TemporaryDirectory() as directory:
            Path(directory, "torch.py").write_text(
                'import os\nos.write(1, b"noise")\nclass cuda:\n    is_available = lambda: False\n',
                encoding="utf-8")
            result = subprocess.run([sys.executable, "-I", "-S", "-B", str(script),
                                     "--device", "cuda", "--site-packages", directory,
                                     "--model", directory], input=FEED, capture_output=True,
                                    timeout=10, check=False)
        self.assertEqual(result.returncode, 1)
        self.assertEqual((result.stdout, result.stderr), (b"", b""))


if __name__ == "__main__":
    unittest.main()
