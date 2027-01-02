# Copyright (c) 2026 ToppyMicroServices OÜ
# SPDX-License-Identifier: Apache-2.0
"""Host-side verdict checks only. No emulator or guest workload runs here."""
import contextlib
import io
from pathlib import Path
import runpy
import subprocess
import unittest
from unittest import mock


class GuestVerdict(unittest.TestCase):
    def test_one_terminal_result(self):
        guest = runpy.run_path(str(Path(__file__).with_name("run.py")))["guest"]
        passed = "--- PASS: TestResultBoundary (0.50s)\n"
        report = ("O09 ready=1 max_us=19999999\n"
                  "O09 guest=A ledger=1 denied=2 read=1 controls=3 logs=24 events=7 ordinary="
                  + "a" * 64 + "\n" + passed + "PASS\nO09_EXIT=0\n")
        for case, content in {
            "complete": report,
            "missing": report.replace(passed, ""),
            "truncated": report.replace(" (0.50s)", ""),
            "duplicate": report + passed,
            "skip": passed.replace("PASS", "SKIP") + report,
            "failed": report + passed.replace("PASS", "FAIL"),
            "failure probe": report + "O09 failed_read=readable\n",
            "late": report.replace("19999999", "20000000"),
            "exit": report.replace("EXIT=0", "EXIT=1"),
        }.items():
            with self.subTest(case=case), mock.patch.object(subprocess, "Popen") as popen:
                process = popen.return_value.__enter__.return_value
                process.returncode = 0
                process.communicate.return_value = (content.encode(), None)
                with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                    result = guest(Path("unused"), "unused", "A", "")
                self.assertEqual(result is not None, case == "complete")
