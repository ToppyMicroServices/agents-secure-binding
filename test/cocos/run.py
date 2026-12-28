#!/usr/bin/env python3
# Copyright (c) 2026 ToppyMicroServices OÜ
# SPDX-License-Identifier: Apache-2.0
"""Exercise one or two Cocos computations per guest in two NIC-less guests."""
import csv
import hashlib
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

here = Path(__file__).resolve().parent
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


def guest(root, image, label, mode):
    (image / "fixture/mode").write_text(mode)
    (image / "fixture/case").write_text(label)
    archive = image.parent / "initramfs"
    paths = [str(p.relative_to(image)) for p in sorted(image.rglob("*"))]
    with archive.open("wb") as output:
        subprocess.run([root / "usr/bin/cpio", "-o", "-H", "newc", "--owner=0:0", "--quiet"],
                       input=("\n".join(paths) + "\n").encode(), cwd=image, stdout=output, check=True)
    usr = root / "usr"
    cmd = [usr / "bin/qemu-system-x86_64", "-machine", "pc,accel=tcg", "-cpu", "max",
           "-m", "1536M", "-smp", "2", "-no-reboot", "-display", "none", "-nodefaults",
           "-no-user-config", "-nic", "none", "-serial", "stdio", "-monitor", "none",
           "-L", usr / "share/qemu", "-bios", usr / "share/seabios/bios-256k.bin",
           "-kernel", root / "boot/vmlinuz-6.12.117+deb13-cloud-amd64", "-initrd", archive,
           "-append", "console=ttyS0 quiet loglevel=3 panic=1 rdinit=/init"]
    result = subprocess.run(cmd, timeout=180, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, env={"PATH": "/usr/bin:/bin",
                            "LD_LIBRARY_PATH": str(usr / "lib/x86_64-linux-gnu")}, check=True)
    text = result.stdout.decode(errors="replace").replace("\r", "")
    relay = re.findall(r"^O09 relay calls=([0-9]{1,4}) replies=([0-9]{1,4})$", text, re.M)
    want_relay = [("1", "1")] if mode in ("ack", "slow-ack") else []
    waits = re.findall(r"^O09 ready=([0-9]{1,3}) max_us=([0-9]{1,8})$", text, re.M)
    counts = ("ledger=1 denied=2 read=1 controls=3 logs=24 events=7" if len(label) == 1
              else "ledger=2 denied=5 read=2 controls=8 logs=46 events=15")
    receipts = re.findall(r"^O09 guest=([AB]+) " + counts + r" ordinary=([0-9a-f]{64})$", text, re.M)
    if (re.findall(r"^O09_EXIT=(.*)$", text, re.M) != ["0"] or len(receipts) != 1
            or relay != want_relay or len(waits) != 1 or int(waits[0][0]) != len(label)
            or text.count("O09 guest=") != 1
            or receipts[0][0] != label or "--- PASS: TestResultBoundary " not in text):
        # Never print unvalidated guest data. Report fixed test locations.
        sites = re.findall(r"(?:guest|transcript)_test\.go:\d+", text)
        reasons = re.findall(r"only unbound setup IDs at records \[(?:15|16|15 16)\]|"
                             r"missing or changed record [0-9]{1,2}|"
                             r"(?:agent|runner|forwarder) stdout/stderr mismatch|bad elapsed slot|"
                             r"extra or changed envelope field|record count|single-use ingress reused", text)
        failure = re.findall(r"^O09 ready_failure job=[0-9]{1,3} reason=(?:deadline|overflow|closed|mismatch) "
                             r"records=[0-9]{1,4} ledger_match=(?:true|false) starting=[0-9]{1,4} running=[0-9]{1,4} "
                             r"completed=[0-9]{1,4} failed=[0-9]{1,4} warnings=[0-9]{1,4}$", text, re.M)
        print("failed guest", label, failure[:1], relay[:1], sorted(set(sites)), sorted(set(reasons)), file=sys.stderr)
        return None
    print(f"ready={waits[0][0]} max_us={waits[0][1]} relay={relay}", flush=True)
    print(f"guest {label}: {counts} ordinary={receipts[0][1]}", flush=True)
    return receipts[0][1]


if __name__ == "__main__":
    mode = sys.argv[2][2:] if len(sys.argv) == 3 and sys.argv[2] in ("--reuse", "--ack", "--slow-ack") else ""
    reuse = mode == "reuse"
    if (len(sys.argv) != 2 and not mode) or Path.cwd() != here.parents[1]:
        sys.exit("Run python3 test/cocos/run.py DEB_CACHE [--reuse|--ack|--slow-ack] at the repository root")
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        tools = prepare(Path(sys.argv[1]).resolve(), work)
        os.umask(0o022)
        build(tools, work / "image")
        left = guest(tools, work / "image", "AB" if reuse else "A", mode)
        right = guest(tools, work / "image", "BA" if reuse else "B", mode)
        if left is None or right is None:
            sys.exit("guest checks failed or missing")
        if left != right:
            sys.exit("ordinary transcripts differ")
        print("Cocos result separation: PASS")
