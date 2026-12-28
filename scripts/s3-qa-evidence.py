#!/usr/bin/env python3
"""Summarize actual offline Linux QA evidence; missing/skipped gates fail closed."""

import hashlib
import json
import os
import re
import runpy
import sys
from pathlib import Path


# The summary and the later raw-evidence check use the same required cases.
# Only load the sibling script from the source tree, never the evidence directory.
REFERENCE = runpy.run_path(str(Path(__file__).with_name("check-asb-linux-reference.py")))


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def main():
    directory = Path(sys.argv[1] if len(sys.argv) > 1 else "evidence")
    checks = {"workflow_prior_steps": os.environ.get("ASB_QA_PRIOR_STATUS") == "success"}
    for name, tests in REFERENCE["OFFLINE_TESTS"].items():
        path = directory / name
        text = path.read_text() if path.is_file() else ""
        for test in tests:
            checks[test] = REFERENCE["single_pass"](text, test)
        if name == "qa-systemd.txt":
            checks["systemd:journal"] = all(text.count(marker) == 1 for marker in REFERENCE["JOURNAL_MARKERS"])
        checks[name + ":no_failure"] = "--- FAIL:" not in text and "panic:" not in text

    expected = REFERENCE["CORE_TESTS"]
    try:
        observed = REFERENCE["go_test_checks"]((directory / "tests.jsonl").read_bytes(), expected)
    except (OSError, ValueError):
        observed = {}
    checks["core:no_failure"] = bool(observed)
    for package, tests in expected.items():
        for name in tests:
            checks[name] = observed.get((package, name), False)
    source = directory / "source-commit.txt"
    commit = source.read_text().strip() if source.is_file() else ""
    checks["source_commit"] = bool(re.fullmatch(r"[0-9a-f]{40}", commit))
    stamp = directory / "vcs.txt"
    lines = stamp.read_text().splitlines() if stamp.is_file() else []
    checks["binary_vcs"] = len(lines) == 2 and set(lines) == {f"vcs.revision={commit}", "vcs.modified=false"}
    binary, manifest = directory / "asb-s3", directory / "binary.sha256"
    checks["binary_sha256"] = binary.is_file() and manifest.is_file() and digest(binary) == manifest.read_text().split()[0]
    hashes = {path.name: digest(path) for path in sorted(directory.iterdir()) if path.is_file() and not path.is_symlink() and path.name != "qa-result.json"}
    result = {
        "schema": "asb.s3-operational-qa/v1",
        "source_commit": commit,
        "status": "passed" if all(checks.values()) else "failed_or_incomplete",
        "checks": checks,
        "files_sha256": hashes,
        "real_aws": False,
        "container_boot_is_physical_reboot": False,
        "physical_power_loss_qualified": False,
        "organization_deployment_qualified": False,
        "long_term_leak_absence_proven": False,
    }
    (directory / "qa-result.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps({"status": result["status"], "checks": len(checks), "failed": [key for key, value in checks.items() if not value]}))
    return 0 if all(checks.values()) else 1


if __name__ == "__main__":
    sys.exit(main())
