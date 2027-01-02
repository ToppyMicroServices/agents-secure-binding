#!/usr/bin/python3 -I
# Copyright (c) 2026 ToppyMicroServices OÜ
# SPDX-License-Identifier: Apache-2.0

"""Synthetic private server. Record effects only after receiving a permit."""

from http.server import BaseHTTPRequestHandler
import json
import os
from pathlib import Path
from socketserver import UnixStreamServer
import sys
import time

root = Path("__ROOT__")
case = "__CASE__"
work = Path.cwd()
native = None
if case.startswith("native-"):
    import ctypes
    native = ctypes.CDLL(str(root / "guard.so"))
    native.test_probe.restype = native.test_step.restype = native.test_erase.restype = None

assert sys.argv[1:] == [
    "--model", str(work / "model" / "tiny.gguf"), "--alias", "asb-verified-model",
    "--host", str(work / "llama.sock"), "--no-webui", "--parallel", "1", "--slots",
    "--slot-save-path", str(work / "slots"), "--cache-ram", "0", "--ctx-checkpoints", "0",
    "--device", "CUDA0", "--split-mode", "none", "--gpu-layers", "all",
    "--fit", "off", "--no-warmup",
]
(root / "pid").write_text(str(os.getpid()))


def record(action):
    with (root / "effects").open("a") as out:
        print(action, file=out, flush=True)


def event(stage, context="123"):
    message = {"stage": stage, "device": "GPU-00010203-0405-0607-0809-0a0b0c0d0e0f", "context": context}
    os.write(3, (json.dumps(message) + "\n").encode())


def hold():
    until = time.monotonic() + 10
    while not (root / "resume").exists():
        if time.monotonic() > until:
            os._exit(3)
        time.sleep(0.005)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, data):
        body = json.dumps(data).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/health":
            return self.reply({"status": "ok"})
        assert self.path == "/slots"
        n = self.server.count
        if self.server.erases == 2:
            record("readback")
            if case in ("hold", "cancel", "expire"):
                hold()
            if case == "residual":
                n = 1
            if case == "missing-count":
                return self.reply([{"id": 0, "is_processing": False}])
        self.reply([{"id": 0, "is_processing": False, "n_prompt_tokens": n}])

    def do_POST(self):
        if self.path == "/slots/0?action=erase":
            assert self.headers.get("Content-Length", "0") == "0"
            n = self.server.count
            self.server.count = 0
            self.server.erases += 1
            if self.server.erases == 1:
                record("probe")
                if native:
                    native.test_probe(int(case == "native-drift"))
                elif case == "stock":
                    os.close(3)
                elif case != "silent":
                    event("ready")
            else:
                record("erase")
                if native:
                    native.test_erase(int(case == "native-unconfirmed"))
                    return self.reply({"id_slot": 0, "n_erased": n})
                if case != "no-clear":
                    event("cleared", "124" if case == "other-clear" else "123")
                if case == "duplicate":
                    event("cleared")
                if case != "open-pipe":
                    os.close(3)
                if case == "wrong-count":
                    n += 1
                if case == "lost-receipt":
                    return
                if case == "extra":
                    return self.reply({"id_slot": 0, "n_erased": n, "extra": "synthetic"})
            return self.reply({"id_slot": 0, "n_erased": n})

        assert self.path == "/v1/chat/completions" and self.server.erases == 1
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        assert body == {"model": "asb-verified-model", "messages": [{"role": "user", "content": "local fixture"}]}
        record("prompt")
        stages = ["upload", "compute", "download"]
        if case == "no-cuda":
            stages = []
        if case == "order":
            stages = ["compute"]
        if case == "repeated":
            stages *= 2
        if case == "unfinished":
            stages.append("upload")
        for stage in stages:
            if native:
                with (root / "effects").open("ab") as ledger:
                    native.test_step(stage.encode(), ledger.fileno())
                continue
            event(stage, "321" if case == "context" and stage == "compute" else "123")
            permit = os.read(4, 8)
            if len(permit) != 8 or int.from_bytes(permit, "big") <= time.time() * 1000:
                os._exit(2)
            record(stage)
            if case == "partial":
                os.write(3, b'{"stage":"queued"')
                os._exit(0)
            if case == "cancel-queue":
                os.read(4, 1)
                os._exit(0)
            event("queued")
        self.server.count = 0 if case == "empty" else 17
        self.reply({"choices": [{"index": 0, "message": {"role": "assistant", "content": "synthetic-output"}}]})


with UnixStreamServer(str(work / "llama.sock"), Handler) as server:
    server.count = server.erases = 0
    server.serve_forever()
