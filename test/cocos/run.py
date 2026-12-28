#!/usr/bin/env python3
# Copyright (c) 2026 ToppyMicroServices OÜ
# SPDX-License-Identifier: Apache-2.0
"""Exercise Cocos result delivery in disposable NIC-less Linux guests."""
from concurrent.futures import ThreadPoolExecutor
import csv
import hashlib
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time

here = Path(__file__).resolve().parent
ENDURANCE_JOBS = 448
ENDURANCE_SECONDS = 3300
init = """#!/bin/sh
export PATH=/bin
mount -t devtmpfs devtmpfs /dev || exit 1
mount -t proc proc /proc || exit 1
mount -t sysfs sysfs /sys || exit 1
ip link set lo up || exit 1
cd /fixture || exit 1
chown 1000:1000 . /tmp /run/agents-secure-binding /var/lib/agents-secure-binding/agent || exit 1
umask 077
su -s /bin/sh fixture -c 'exec ./receiver.test -test.v -test.timeout=140s -test.run "^TestResultBoundary$"'
echo "O09_EXIT=$?"
poweroff -f
"""


def prepare(cache, work):
    root = work / "tools"
    with (here / "debian-packages.tsv").open() as manifest:
        for row in csv.DictReader(manifest, delimiter="\t"):
            path = cache / (row["package"] + ".deb")
            if not path.is_file():
                path = cache / Path(row["filename"]).name
            if hashlib.sha256(path.read_bytes()).hexdigest() != row["sha256"]:
                raise ValueError("wrong offline dependency: " + path.name)
            subprocess.run(["dpkg-deb", "-x", path, root], check=True)
    return root


def build(root, image):
    for name in ("dev", "proc", "sys", "bin", "etc", "tmp", "run/agents-secure-binding",
                 "var/lib/agents-secure-binding/agent", "fixture"):
        (image / name).mkdir(parents=True, mode=0o755)
    (image / "init").write_text(init)
    (image / "init").chmod(0o755)
    (image / "etc/passwd").write_text("root:x:0:0:root:/root:/bin/sh\nfixture:x:1000:1000::/fixture:/bin/sh\n")
    (image / "etc/group").write_text("root:x:0:\nfixture:x:1000:\n")
    busybox = image / "bin/busybox"
    busybox.write_bytes((root / "usr/bin/busybox").read_bytes())
    busybox.chmod(0o755)
    for applet in subprocess.check_output([busybox, "--list"], text=True).splitlines():
        if applet != "busybox":
            (image / "bin" / applet).symlink_to("busybox")
    files = image / "fixture"
    env = dict(os.environ, GOENV="off", GOFLAGS="-mod=readonly", GOWORK=str(Path("go.work").resolve()),
               GOTELEMETRY="off", GOTOOLCHAIN="local", GOPROXY="off", CGO_ENABLED="0")
    for cmd in [
        ["make", "-C", "integrations/cocos", "agent", f"BUILD_DIR={files}"],
        ["go", "build", "-o", str(files) + "/", "./cmd/computation-runner", "./cmd/log-forwarder"],
        ["go", "test", "-c", "-tags", "cocos_vm", "-o", files / "receiver.test", "./test/cocos"],
    ]:
        subprocess.run(cmd, env=env, check=True)


def pack(root, image, label, mode):
    # Scale only the overall process budget for the additional jobs.
    seconds = guest_budget(len(label))
    (image / "init").write_text(init.replace("140s", f"{seconds}s"))
    (image / "fixture/mode").write_text(mode)
    (image / "fixture/case").write_text(label)
    archive = image.parent / f"initramfs-{len(label)}-{label[:2]}"
    paths = [str(p.relative_to(image)) for p in sorted(image.rglob("*"))]
    with archive.open("wb") as output:
        subprocess.run([root / "usr/bin/cpio", "-o", "-H", "newc", "--owner=0:0", "--quiet"],
                       input=("\n".join(paths) + "\n").encode(), cwd=image, stdout=output, check=True)
    return archive


def guest_budget(jobs):
    return {1: 140, 2: 140, 16: 1120, ENDURANCE_JOBS: ENDURANCE_SECONDS}[jobs]


def guest(root, archive, label, mode):
    usr = root / "usr"
    cmd = [usr / "bin/qemu-system-x86_64", "-machine", "pc,accel=tcg", "-cpu", "max",
           "-m", "1536M", "-smp", "2", "-no-reboot", "-display", "none", "-nodefaults",
           "-no-user-config", "-nic", "none", "-serial", "stdio", "-monitor", "none",
           "-L", usr / "share/qemu", "-bios", usr / "share/seabios/bios-256k.bin",
           "-kernel", root / "boot/vmlinuz-6.12.117+deb13-cloud-amd64", "-initrd", archive,
           "-append", "console=ttyS0 quiet loglevel=3 panic=1 rdinit=/init"]
    with subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          env={"PATH": "/usr/bin:/bin", "LD_LIBRARY_PATH": str(usr / "lib/x86_64-linux-gnu")}) as proc:
        start = time.monotonic()
        try:
            output, _ = proc.communicate(timeout=guest_budget(len(label)) + 40)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.communicate()
            print("guest timeout", label, file=sys.stderr)
            return None
        end = time.monotonic()
        if proc.returncode:
            print("emulator failed", label, proc.returncode, file=sys.stderr)
            return None
    text = output.decode(errors="replace").replace("\r", "")
    relay = re.findall(r"^O09 relay calls=([0-9]{1,4}) replies=([0-9]{1,4})$", text, re.M)
    want_relay = [("1", "1")] if mode in ("ack", "slow-ack") else []
    waits = re.findall(r"^O09 ready=([0-9]{1,3}) max_us=([0-9]{1,8})$", text, re.M)
    batches = re.findall(r"^O09 batch_us=([1-9][0-9]{0,9})$", text, re.M)
    long_run = mode == "endurance"
    counts = {
        1: "ledger=1 denied=2 read=1 controls=3 logs=24 events=7",
        2: "ledger=2 denied=5 read=2 controls=8 logs=46 events=15",
        16: "ledger=16 denied=47 read=16 controls=78 logs=354 events=127",
        ENDURANCE_JOBS: "ledger=448 denied=1343 read=448 controls=2238 logs=9858 events=3583",
    }[len(label)]
    receipts = re.findall(r"^O09 guest=([AB]+) " + counts + r" ordinary=([0-9a-f]{64})$", text, re.M)
    verdicts = re.findall(r"^[ \t]*--- [A-Z]+: TestResultBoundary\b.*$", text, re.M)
    if (re.findall(r"^O09_EXIT=(.*)$", text, re.M) != ["0"] or len(receipts) != 1
            or "O09 failed_read" in text
            or relay != want_relay or text.count("O09 relay") != len(want_relay)
            or text.count("O09 ready") != 1 or len(waits) != 1 or int(waits[0][0]) != len(label)
            or int(waits[0][1]) >= 20_000_000
            or long_run != (len(label) == ENDURANCE_JOBS)
            or len(batches) != int(long_run) or text.count("O09 batch") != len(batches)
            or (long_run and int(batches[0]) > ENDURANCE_SECONDS * 1_000_000)
            or text.count("O09 guest=") != 1
            or receipts[0][0] != label or len(verdicts) != 1
            or not re.fullmatch(r"--- PASS: TestResultBoundary \([0-9]+(?:\.[0-9]+)?s\)", verdicts[0])):
        # Never print unvalidated guest data. Report fixed test locations.
        sites = re.findall(r"(?:guest|transcript)_test\.go:\d+", text)
        # The longest batch has 15,679 records. Never print a prefix of a longer number.
        reasons = re.findall(r"only unbound setup IDs at records \[(?:15|16|15 16)\]|"
                             r"missing or changed record [0-9]{1,5}(?![0-9])|CVMS handoff (?:closed|overflow|deadline)|"
                             r"(?:agent|runner|forwarder) stdout/stderr mismatch|bad elapsed slot|"
                             r"no authenticated CVMS stream|extra or changed envelope field|record count|single-use ingress reused", text)
        failure = re.findall(r"^O09 ready_failure job=[0-9]{1,3} reason=(?:deadline|overflow|closed|mismatch) "
                             r"records=[0-9]{1,5} ledger_match=(?:true|false) starting=[0-9]{1,4} running=[0-9]{1,4} "
                             r"completed=[0-9]{1,4} failed=[0-9]{1,4} warnings=[0-9]{1,4}$", text, re.M)
        private_check = re.findall(r"^O09 failed_read=(?:readable|partial|rpc|pipe-wait|not-ready|worker-exit|"
                                   r"execution|archive|other)$", text, re.M)
        print("failed guest", label, failure[:1], private_check[:1], relay[:1], sorted(set(sites)), sorted(set(reasons)), file=sys.stderr)
        return None
    name = f"{label[:2]}x{len(label)//2} batch_us={batches[0]}" if long_run else label
    print(f"guest {name}: {counts} ready={waits[0][0]} max_us={waits[0][1]} relay={relay} "
          f"ordinary={receipts[0][1]} elapsed={end-start:.3f}", flush=True)
    return receipts[0][1], start, end


def compare(outcomes):
    if any(x is None for x in outcomes):
        sys.exit("guest checks failed or missing")
    if len({x[0] for x in outcomes}) != 1:
        sys.exit("ordinary transcripts differ")


def load(tools, archives, mode):
    # Count only the intersection of all three observed QEMU intervals.
    # Each wave starts fresh processes. All jobs in a guest share them.
    overlap = 0.0
    waves = 0
    previous = None
    a, b = archives
    with ThreadPoolExecutor(max_workers=3) as pool:
        while True:
            guests = [pool.submit(guest, tools, archives[key], key, mode) for key in (a, b, a)]
            outcomes = [job.result() for job in guests]
            compare(outcomes)
            if previous is not None and previous != outcomes[0][0]:
                sys.exit("ordinary transcripts differ between waves")
            previous = outcomes[0][0]
            common = min(x[2] for x in outcomes) - max(x[1] for x in outcomes)
            if common <= 0:
                sys.exit("no concurrent guests")
            overlap += common
            waves += 1
            print(f"wave={waves} overlap_s={common:.3f} total_overlap_s={overlap:.3f}", flush=True)
            if mode in ("wave", "endurance") or (overlap >= 1800 and waves >= 2):
                return


if __name__ == "__main__":
    modes = ("--reuse", "--ack", "--slow-ack", "--wave", "--soak", "--endurance")
    if (Path.cwd() != here.parents[1] or
            not (len(sys.argv) == 2 or (len(sys.argv) == 3 and sys.argv[2] in modes))):
        sys.exit("Run python3 test/cocos/run.py DEB_CACHE [" + "|".join(modes) + "] at the repository root")
    mode = sys.argv[2][2:] if len(sys.argv) == 3 else ""
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        tools = prepare(Path(sys.argv[1]).resolve(), work)
        os.umask(0o022)
        image = work / "image"
        build(tools, image)
        if mode in ("wave", "soak", "endurance"):
            repeats = ENDURANCE_JOBS // 2 if mode == "endurance" else 8
            labels = ("AB" * repeats, "BA" * repeats)
            load(tools, {key: pack(tools, image, key, mode) for key in labels}, mode)
        else:
            labels = ("AB", "BA") if mode == "reuse" else ("A", "B")
            compare([guest(tools, pack(tools, image, key, mode), key, mode) for key in labels])
        print("Cocos result separation: PASS")
