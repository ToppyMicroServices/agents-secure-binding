# Copyright (c) 2026 ToppyMicroServices OÜ
# SPDX-License-Identifier: Apache-2.0
"""One private CUDA invocation on a staged ASB Transformers bundle.

Only the measured worker and its Go controller share these pipes. CUDA
observations identify the execution target. CC and protected-channel
evidence must be appraised independently by the controller.
"""

import argparse
import ctypes
import importlib.util
import itertools
import json
import os
from pathlib import Path
import sys
import time
import uuid


# -I -S excludes the script directory. Load exactly the staged sibling.
spec = importlib.util.spec_from_file_location(
    "asb_transformers_server", Path(__file__).with_name("transformers_server.py"))
server = importlib.util.module_from_spec(spec)
spec.loader.exec_module(server)

MAX_FRAME = 2 * 1024 * 1024
CU_POINTER_ATTRIBUTE_CONTEXT = 1
CUuuid = ctypes.c_ubyte * 16


def checked(function, *args):
    if function(*args) != 0:
        raise RuntimeError("CUDA observation failed")


class Target:
    """Check the current context and the allocations used by this model."""

    def __init__(self, engine, adapter):
        self.engine = engine
        self.adapter = adapter
        self.driver = ctypes.CDLL("libcuda.so.1")
        self.driver.cuCtxGetCurrent.argtypes = [ctypes.POINTER(ctypes.c_void_p)]
        self.driver.cuCtxGetId.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint64)]
        self.driver.cuCtxGetDevice.argtypes = [ctypes.POINTER(ctypes.c_int)]
        self.driver.cuDeviceGetUuid_v2.argtypes = [ctypes.POINTER(CUuuid), ctypes.c_int]
        self.driver.cuPointerGetAttribute.argtypes = [
            ctypes.POINTER(ctypes.c_void_p), ctypes.c_int, ctypes.c_uint64]
        self.pinned = self.observe()

    def observe(self):
        engine = self.engine
        cuda = engine.torch.cuda
        if cuda.device_count() != 1 or cuda.current_device() != 0 or engine.device != "cuda:0":
            raise RuntimeError("unexpected CUDA placement")
        context = ctypes.c_void_p()
        checked(self.driver.cuCtxGetCurrent, ctypes.byref(context))
        if not context.value:
            raise RuntimeError("no active context")
        identifier = ctypes.c_uint64()
        device = ctypes.c_int()
        raw_uuid = CUuuid()
        checked(self.driver.cuCtxGetId, context, ctypes.byref(identifier))
        checked(self.driver.cuCtxGetDevice, ctypes.byref(device))
        checked(self.driver.cuDeviceGetUuid_v2, ctypes.byref(raw_uuid), device)
        if not identifier.value or not any(raw_uuid):
            raise RuntimeError("incomplete CUDA identity")

        model = engine.model
        if model.training:
            raise RuntimeError("unexpected training mode")
        if self.adapter:
            status = model.get_model_status()
            if (status.enabled is not True or status.active_adapters != ["default"]
                    or status.merged_adapters != []):
                raise RuntimeError("unexpected adapter state")

        # A device ordinal alone does not establish that an allocation
        # belongs to the current context. Require observable CUDA storage.
        found = False
        for tensor in itertools.chain(model.parameters(), model.buffers()):
            if tensor.device.type != "cuda" or tensor.device.index != 0:
                raise RuntimeError("unexpected tensor placement")
            if tensor.numel() == 0:
                continue
            owner = ctypes.c_void_p()
            checked(self.driver.cuPointerGetAttribute, ctypes.byref(owner),
                    CU_POINTER_ATTRIBUTE_CONTEXT, tensor.data_ptr())
            if owner.value != context.value:
                raise RuntimeError("foreign CUDA allocation")
            found = True
        if not found:
            raise RuntimeError("no CUDA model allocations")
        return "GPU-" + str(uuid.UUID(bytes=bytes(raw_uuid))), str(identifier.value)

    def current(self):
        observed = self.observe()
        if observed != self.pinned:
            raise RuntimeError("CUDA target changed")
        return observed


class Deadline:
    """Commands can only shorten the original permission."""

    def __init__(self):
        self.until = None
        self.last = 0

    def update(self, until):
        if type(until) is not int or until <= 0:
            raise ValueError("invalid deadline")
        if self.until is None or until < self.until:
            self.until = until
        self.check()

    def check(self):
        now = time.time_ns()
        if now <= 0 or now < self.last or now >= self.until * 1_000_000:
            raise ValueError("uncertain or expired deadline")
        self.last = now


def read_command(source, operation):
    line = source.readline(MAX_FRAME + 1)
    if len(line) > MAX_FRAME or not line.endswith(b"\n"):
        raise ValueError("invalid frame")
    command = server.decode_json(line.decode("utf-8"))
    fields = {"op", "until", "messages"} if operation == "feed" else {"op", "until"}
    if (not isinstance(command, dict) or set(command) != fields
            or command["op"] != operation):
        raise ValueError("invalid command")
    return command


def respond(sink, stage, observation, **fields):
    device, context = observation
    payload = {"stage": stage, "device": device, "context": context, **fields}
    sink.write(json.dumps(payload, separators=(",", ":")).encode("ascii") + b"\n")
    sink.flush()


def serve(engine, adapter, source, sink):
    target = Target(engine, adapter)
    respond(sink, "ready", target.pinned)
    deadline = Deadline()
    feed = read_command(source, "feed")
    deadline.update(feed["until"])
    messages = server.validate_request({"model": server.MODEL_NAME, "messages": feed["messages"]})

    def observe():
        observed = target.current()
        deadline.check()
        return observed

    # ModelEngine must stop at both CUDA use points. Ask Go to refresh
    # the protected route, then re-observe locally after the wait.
    next_stage = "transfer"

    def before_use(stage):
        nonlocal next_stage
        if not next_stage or stage != next_stage:
            raise RuntimeError("unexpected CUDA operation")
        respond(sink, stage, observe())
        deadline.update(read_command(source, stage)["until"])
        observe()
        next_stage = "generate" if stage == "transfer" else None

    respond(sink, "loaded", observe())
    deadline.update(read_command(source, "submit")["until"])
    observe()
    text = engine.complete(messages, before_use=before_use)
    if next_stage is not None:
        raise RuntimeError("missing CUDA operation")
    engine.torch.cuda.synchronize(0)
    respond(sink, "done", observe(), text=text)

    # The controller keeps the text private until the final live check.
    deadline.update(read_command(source, "release")["until"])
    respond(sink, "released", observe())


def load_engine(args):
    if not args.site_packages or not args.model:
        raise ValueError("missing worker directory")
    for directory in (args.site_packages, args.model, args.adapter):
        if directory and (not os.path.isabs(directory) or not os.path.isdir(directory)):
            raise ValueError("invalid worker directory")
    sys.path.append(args.site_packages)
    import torch
    if not torch.cuda.is_available() or torch.cuda.device_count() != 1:
        raise RuntimeError("exactly one CUDA device required")
    engine = server.ModelEngine(args.model, args.adapter, "cuda:0")
    torch.cuda.synchronize(0)
    return engine


def main():
    # Keep the protocol separate from Python and native library stdio.
    with (os.fdopen(os.dup(0), "rb") as source,
          os.fdopen(os.dup(1), "wb") as sink,
          open(os.devnull, "r+b") as null):
        for fd in (0, 1, 2):
            os.dup2(null.fileno(), fd)
        parser = argparse.ArgumentParser(allow_abbrev=False)
        parser.add_argument("--site-packages", required=True)
        parser.add_argument("--model", required=True)
        parser.add_argument("--adapter", default="")
        parser.add_argument("--device", choices=("cuda",), required=True)
        args = parser.parse_args()
        engine = load_engine(args)
        serve(engine, bool(args.adapter), source, sink)
        # Keep this engine and CUDA context alive through the controller's
        # output write. Only EOF can finish the lease, never a second job.
        if source.read(1):
            raise ValueError("unexpected worker reuse")


if __name__ == "__main__":
    try:
        main()
    except Exception:
        sys.exit(1)
