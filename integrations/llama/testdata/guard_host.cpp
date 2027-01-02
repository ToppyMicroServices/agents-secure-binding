// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0

// Independent, CPU-only observations for the real guard. This translation
// unit is never linked into llama-server. There is no test switch in it.
#include <cstring>
#include <initializer_list>
#include <unistd.h>

static const char *fault;
static bool is(const char *name) { return std::strcmp(fault, name) == 0; }

using CUdevice = int;
using CUcontext = void *;
struct CUuuid { char bytes[16]; };
struct nvmlConfComputeSystemState_t { int environment, ccFeature, devToolsMode; };
enum { CUDA_SUCCESS, NVML_SUCCESS, NVML_CC_SYSTEM_ENVIRONMENT_PROD,
       NVML_CC_SYSTEM_FEATURE_ENABLED, NVML_CC_SYSTEM_DEVTOOLS_MODE_OFF };
static int checks;
static bool after_probe;
static int syncs;

static int nvmlInit_v2() { return is("nvml") ? -1 : NVML_SUCCESS; }
static int nvmlSystemGetConfComputeState(nvmlConfComputeSystemState_t *cc) {
    cc->environment = is("nonprod") ? -1 : NVML_CC_SYSTEM_ENVIRONMENT_PROD;
    cc->ccFeature = is("off") ? -1 : NVML_CC_SYSTEM_FEATURE_ENABLED;
    cc->devToolsMode = is("debug") ? -1 : NVML_CC_SYSTEM_DEVTOOLS_MODE_OFF;
    return is("query") ? -1 : NVML_SUCCESS;
}
static int cuDeviceGetCount(int *n) { *n = is("two") ? 2 : 1; return CUDA_SUCCESS; }
static int cuCtxGetCurrent(CUcontext *p) {
    *p = is("missing") ? nullptr : &checks;
    return CUDA_SUCCESS;
}
static int cuCtxGetId(CUcontext, unsigned long long *p) {
    ++checks;
    *p = is("zero-id") ? 0 : (after_probe && checks == 2 && is("context") ? 124 : 123);
    return CUDA_SUCCESS;
}
static int cuCtxGetDevice(CUdevice *p) { *p = is("ordinal") ? 1 : 0; return CUDA_SUCCESS; }
static int cuDeviceGetUuid_v2(CUuuid *p, CUdevice) {
    for (int i = 0; i < 16; ++i) {
        p->bytes[i] = is("zero-uuid") ? 0 : i;
    }
    if (after_probe && ((checks == 2 && is("peer")) || (checks == 3 && is("late")))) {
        p->bytes[0] = 1;
    }
    return CUDA_SUCCESS;
}
static int cuCtxSynchronize() { return ++syncs == 4 && is("sync") ? -1 : CUDA_SUCCESS; }

#include "../guard.cuh"

static void wipe(bool probe) {
    asb_before_clear();
    asb_begin_wipe();
    if (probe || !is("no-wipe")) {
        asb::zeroed(!probe && is("nonzero") ? 1 : 0, !probe && is("empty") ? 0 : 512);
    }
    asb_cleared(probe || is("lost-count"));
}

// Loaded by the synthetic HTTP peer to exercise the exact pipe protocol
// inside its own process. Record each effect within the permission scope.
extern "C" void test_probe(int drift) {
    fault = drift ? "context" : "ok";
    asb_loaded();
    wipe(true);
    checks = 0;
    after_probe = true;
}

extern "C" void test_step(const char *stage, int ledger) {
    asb::Permit use(stage);
    const auto size = std::strlen(stage);
    if (write(ledger, stage, size) != static_cast<ssize_t>(size) || write(ledger, "\n", 1) != 1) {
        _exit(4);
    }
}

extern "C" void test_erase(int missing) {
    fault = missing ? "no-wipe" : "ok";
    wipe(false);
}

int main(int argc, char **argv) {
    if (argc != 2 || dup2(1, 3) != 3 || dup2(0, 4) != 4) {
        return 2;
    }
    fault = argv[1];
    if (is("wrong-pipe") && dup2(1, 4) != 4) {
        return 4;
    }
    { asb::Permit public_weights("upload"); }
    asb_loaded();
    if (is("early")) {
        asb::Permit before_probe("upload");
    }
    wipe(true);
    checks = 0;
    after_probe = true;
    for (const char *stage : {"upload", "compute", "download"}) {
        asb::Permit use(stage);
        const auto size = std::strlen(stage);
        if (write(2, stage, size) != static_cast<ssize_t>(size)) {
            return 3;
        }
    }
    asb::zeroed(0, 512);  // Zeroing another buffer outside KV cleanup cannot qualify.
    wipe(false);
    if (is("repeat")) {
        asb::Permit again("upload");
    }
    return 0;
}
