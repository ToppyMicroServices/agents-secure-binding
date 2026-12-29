// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0

// Included once in ggml-cuda.cu. This dedicated server has exactly one
// allocation, one slot and one request. No environment or HTTP switches.
#include <cuda.h>
#include <fcntl.h>
#include <nvml.h>
#include <sys/stat.h>
#include <unistd.h>

#include <chrono>
#include <cstdio>
#include <cstring>
#include <mutex>

extern "C" void asb_loaded();
extern "C" void asb_before_clear();
extern "C" void asb_begin_wipe();
extern "C" void asb_cleared(bool);

namespace asb {
enum class Phase { preload, probe, initializing, active, retiring, retired };
static Phase phase = Phase::preload;
static std::mutex gate;
static unsigned long long context_id;
static CUuuid uuid;
static thread_local bool wiping;
static thread_local bool device_zeroed;

static void require(bool ok) {
    if (!ok) {
        // No diagnostic payload or exception can cross the device boundary.
        // The controller treats pipe loss as unconfirmed cleanup.
        _exit(125);
    }
}

static bool channel(int fd, int access) {
    struct stat info = {};
    const int flags = fcntl(fd, F_GETFL);
    return flags >= 0 && (flags & O_ACCMODE) == access &&
           fstat(fd, &info) == 0 && S_ISFIFO(info.st_mode);
}

static void observe(bool initial = false) {
    CUcontext ctx = nullptr;
    CUdevice device;
    CUuuid actual;
    unsigned long long id = 0;
    int count = 0;
    nvmlConfComputeSystemState_t cc = {};
    require(cuDeviceGetCount(&count) == CUDA_SUCCESS && count == 1 &&
            cuCtxGetCurrent(&ctx) == CUDA_SUCCESS && ctx &&
            cuCtxGetId(ctx, &id) == CUDA_SUCCESS && id != 0 &&
            cuCtxGetDevice(&device) == CUDA_SUCCESS && device == 0 &&
            cuDeviceGetUuid_v2(&actual, device) == CUDA_SUCCESS);
    require(nvmlSystemGetConfComputeState(&cc) == NVML_SUCCESS &&
            cc.environment == NVML_CC_SYSTEM_ENVIRONMENT_PROD &&
            cc.ccFeature == NVML_CC_SYSTEM_FEATURE_ENABLED &&
            cc.devToolsMode == NVML_CC_SYSTEM_DEVTOOLS_MODE_OFF);
    if (initial) {
        const CUuuid empty = {};
        require(std::memcmp(&actual, &empty, sizeof(actual)) != 0);
        uuid = actual;
        context_id = id;
    }
    require(id == context_id && std::memcmp(&actual, &uuid, sizeof(actual)) == 0);
}

// Count only completed CUDA buffer clears on the llama_memory_clear
// call stack. A CPU-only cache or a metadata-only reset cannot confirm.
static void zeroed(unsigned char value, size_t size) {
    if (wiping) {
        require(value == 0);
        observe();
        device_zeroed |= size > 0;
    }
}

// File descriptors 3 (events) and 4 (permits) are inherited anonymous
// pipes. No request text, tensor data or evidence is written to either.
static void event(const char *stage) {
    char device[37] = {};
    int pos = 0;
    for (int i = 0; i < 16; ++i) {
        if (i == 4 || i == 6 || i == 8 || i == 10) {
            device[pos++] = '-';
        }
        std::snprintf(device + pos, 3, "%02x", static_cast<unsigned>(static_cast<unsigned char>(uuid.bytes[i])));
        pos += 2;
    }
    char line[160];
    const int n = std::snprintf(line, sizeof(line),
        "{\"stage\":\"%s\",\"device\":\"GPU-%s\",\"context\":\"%llu\"}\n",
        stage, device, context_id);
    require(n > 0 && n < static_cast<int>(sizeof(line)) && write(3, line, n) == n);
}

static unsigned long long now_ms() {
    using namespace std::chrono;
    return duration_cast<milliseconds>(system_clock::now().time_since_epoch()).count();
}

// The controller holds the driver's invalidation lock across this
// permission and enqueue. A hardware fence still covers asynchronous work.
struct Permit {
    std::unique_lock<std::mutex> lock{gate};
    bool active = phase != Phase::preload;

    explicit Permit(const char *stage) {
        if (!active) {
            lock.unlock();
            return;
        }
        require(phase == Phase::active);
        observe();
        const auto requested = now_ms();
        event(stage);
        unsigned char raw[8];
        require(read(4, raw, sizeof(raw)) == sizeof(raw));
        unsigned long long until = 0;
        for (auto b : raw) {
            until = (until << 8) | b;
        }
        observe();
        const auto now = now_ms();
        require(requested <= now && now < until);
    }
    ~Permit() {
        if (active) {
            observe();
            event("queued");
        }
    }
};
} // namespace asb

extern "C" void asb_loaded() {
    using namespace asb;
    std::lock_guard<std::mutex> lock(gate);
    require(phase == Phase::preload && channel(3, O_WRONLY) &&
            channel(4, O_RDONLY) && nvmlInit_v2() == NVML_SUCCESS);
    observe(true);
    phase = Phase::probe;
}

// The lease stays exclusive through retirement. Recheck the hardware
// identity before touching any memory, including on the cleanup path.
extern "C" void asb_before_clear() {
    using namespace asb;
    std::lock_guard<std::mutex> lock(gate);
    require(phase == Phase::probe || phase == Phase::active);
    observe();
    require(cuCtxSynchronize() == CUDA_SUCCESS);
    phase = phase == Phase::probe ? Phase::initializing : Phase::retiring;
}

extern "C" void asb_begin_wipe() {
    using namespace asb;
    std::lock_guard<std::mutex> lock(gate);
    require(!wiping && (phase == Phase::initializing || phase == Phase::retiring));
    observe();
    wiping = true;
    device_zeroed = false;
}

extern "C" void asb_cleared(bool empty_before) {
    using namespace asb;
    std::lock_guard<std::mutex> lock(gate);
    const bool initial = phase == Phase::initializing;
    require((initial || phase == Phase::retiring) && initial == empty_before);
    require(wiping && device_zeroed);
    wiping = false;
    require(cuCtxSynchronize() == CUDA_SUCCESS);
    observe();
    phase = initial ? Phase::active : Phase::retired;
    event(initial ? "ready" : "cleared");
    if (!initial) {
        require(close(3) == 0);
    }
}
