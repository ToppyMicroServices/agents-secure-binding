# Copyright (c) 2026 ToppyMicroServices OÜ
# SPDX-License-Identifier: Apache-2.0

"""Exercise the native guard with host-side CUDA and NVML stand-ins only."""

import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import time
import unittest


@unittest.skipUnless(sys.platform == "linux", "Linux CUDA controller")
class Guard(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        root = Path(tmp.name)
        for name in ("cuda.h", "nvml.h"):
            (root / name).touch()
        cls.binary = root / "guard"
        source = Path(__file__).resolve().parents[2] / "integrations/llama/testdata/guard_host.cpp"
        subprocess.run(["c++", "-std=c++17", "-Wall", "-Wextra", "-Werror", "-pthread",
                        "-I", tmp.name, str(source), "-o", str(cls.binary)], check=True, timeout=60)

    def test_observations(self):
        complete = "ready upload queued compute queued download queued"
        actions = b"uploadcomputedownload"
        cases = [(name, "", b"") for name in (
            "nvml", "query", "nonprod", "off", "debug", "two", "ordinal",
            "missing", "zero-id", "zero-uuid", "early", "wrong-pipe")]
        cases += [(name, "ready upload", b"") for name in ("context", "peer", "expired", "short")]
        cases += [("late", "ready upload", b"upload")]
        cases += [(name, complete, actions) for name in ("no-wipe", "nonzero", "empty", "sync", "lost-count")]
        cases += [(name, complete + " cleared", actions) for name in ("ok", "repeat")]
        for name, expected, effects in cases:
            with self.subTest(name=name):
                until = 1 if name == "expired" else int(time.time() * 1000) + 5000
                permits = struct.pack(">Q", until) * 3
                if name == "short":
                    permits = permits[:7]
                res = subprocess.run([self.binary, name], input=permits, capture_output=True, timeout=10)
                self.assertEqual(res.returncode, 0 if name == "ok" else 125)
                self.assertEqual(res.stderr, effects)
                self.assertEqual(res.stdout, b"".join(
                    (json.dumps({"stage": stage, "device": "GPU-00010203-0405-0607-0809-0a0b0c0d0e0f",
                                 "context": "123"}, separators=(",", ":")) + "\n").encode()
                    for stage in expected.split()))
