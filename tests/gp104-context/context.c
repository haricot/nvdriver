// SPDX-License-Identifier: MIT
// CUDA Driver API context and memory client for the isolated GP104 guest.
// No module or kernel launch. One stdout write per complete marker.
#include <cuda.h>
#include <stdint.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static int marker(const char *format, ...) __attribute__((format(printf, 1, 2)));

static int marker(const char *format, ...)
{
    char line[128];
    va_list args;
    va_start(args, format);
    int n = vsnprintf(line, sizeof line, format, args);
    va_end(args);
    return n > 0 && (size_t)n < sizeof line && write(STDOUT_FILENO, line, (size_t)n) == n;
}

/* Keep cleanup independent of logging and of the acquisition path. */
#define CALL(step, name, ...)                                                                      \
    do {                                                                                           \
        if (!marker("CUDA_BEGIN=%d API=%s\n", step, #name)) {                                      \
            io = 1;                                                                                \
            goto close;                                                                            \
        }                                                                                          \
        CUresult r = name(__VA_ARGS__);                                                            \
        if (!marker("CUDA_END=%d API=%s RC=%d\n", step, #name, (int)r))                            \
            io = 1;                                                                                \
        if (r != CUDA_SUCCESS) {                                                                   \
            bad = step;                                                                            \
            goto close;                                                                            \
        }                                                                                          \
        if (io)                                                                                    \
            goto close;                                                                            \
    } while (0)
#define RELEASE(step, name, value)                                                                 \
    do {                                                                                           \
        if (!marker("CUDA_BEGIN=%d API=%s\n", step, #name))                                        \
            io = 1;                                                                                \
        CUresult r = name(value);                                                                  \
        if (!marker("CUDA_END=%d API=%s RC=%d\n", step, #name, (int)r))                            \
            io = 1;                                                                                \
        if (!bad && r != CUDA_SUCCESS)                                                             \
            bad = step;                                                                            \
    } while (0)
#define REQUIRE(step, test)                                                                        \
    do {                                                                                           \
        if (!(test)) {                                                                             \
            bad = step;                                                                            \
            reason = "VALUE";                                                                      \
            goto close;                                                                            \
        }                                                                                          \
    } while (0)

int main(int argc, char **argv)
{
    if (argc != 2 || (strcmp(argv[1], "context") && strcmp(argv[1], "memory")))
        return 2;
    int memory = !strcmp(argv[1], "memory");
    CUcontext ctx = NULL;
    CUdeviceptr buf = 0;
    int count = -1, major = -1, minor = -1, io = 0, bad = 0;
    const char *reason = "API";
    CUdevice dev = -1;
    char bus[32];
    static const char expected[] = "0000:01:00.0";
    memset(bus, 0xff, sizeof bus);
    CALL(1, cuInit, 0);
    CALL(2, cuDeviceGetCount, &count);
    REQUIRE(2, count == 1);
    CALL(3, cuDeviceGet, &dev, 0);
    REQUIRE(3, dev >= 0);
    CALL(4, cuDeviceGetPCIBusId, bus, (int)sizeof bus, dev);
    REQUIRE(4, !memcmp(bus, expected, sizeof expected));
    CALL(5, cuDeviceGetAttribute, &major, CU_DEVICE_ATTRIBUTE_COMPUTE_CAPABILITY_MAJOR, dev);
    REQUIRE(5, major == 6);
    CALL(6, cuDeviceGetAttribute, &minor, CU_DEVICE_ATTRIBUTE_COMPUTE_CAPABILITY_MINOR, dev);
    REQUIRE(6, minor == 1);
    if (!marker("CUDA_ENUM=PASS COUNT=%d BDF=%s SM=%d.%d\n", count, bus, major, minor))
        return 2;

    if (!marker("CUDA_BEGIN=7 API=cuCtxCreate\n"))
        return 2;
    CUcontext next = NULL;
    CUresult rc = cuCtxCreate(&next, 0, dev);
    if (rc == CUDA_SUCCESS)
        ctx = next;
    if (!marker("CUDA_END=7 API=cuCtxCreate RC=%d\n", (int)rc))
        io = 1;
    if (rc != CUDA_SUCCESS) {
        bad = 7;
        goto close;
    }
    REQUIRE(7, ctx != NULL);
    if (!memory || io)
        goto close;

    uint32_t src[1024], dst[1024];
    if (!marker("CUDA_BEGIN=8 API=cuMemAlloc\n")) {
        io = 1;
        goto close;
    }
    CUdeviceptr fresh = 0;
    rc = cuMemAlloc(&fresh, sizeof src);
    if (rc == CUDA_SUCCESS)
        buf = fresh;
    if (!marker("CUDA_END=8 API=cuMemAlloc RC=%d\n", (int)rc))
        io = 1;
    if (rc != CUDA_SUCCESS) {
        bad = 8;
        goto close;
    }
    REQUIRE(8, buf != 0);
    if (io)
        goto close;
    for (unsigned pass = 0; pass < 2; ++pass) {
        for (unsigned i = 0; i < 1024; ++i) {
            src[i] = pass ? (0x4692417du ^ (0x85ebca6bu * i)) : (0x2482f98du + 0x9e3779b1u * i);
            dst[i] = ~src[i];
        }
        CALL(9 + 2 * pass, cuMemcpyHtoD, buf, src, sizeof src);
        CALL(10 + 2 * pass, cuMemcpyDtoH, dst, buf, sizeof dst);
        REQUIRE(10 + 2 * pass, !memcmp(src, dst, sizeof dst));
        if (!marker("CUDA_COMPARE=%u BYTES=4096 MATCH=YES\n", pass + 1)) {
            io = 1;
            goto close;
        }
    }
close:
    if (buf)
        RELEASE(13, cuMemFree, buf);
    if (ctx)
        RELEASE(14, cuCtxDestroy, ctx);
    if (io)
        return 2;
    if (bad)
        return marker("CUDA_TEST=FAIL STEP=%d REASON=%s\n", bad, reason) ? 1 : 2;
    return marker("CUDA_TEST=PASS MODE=%s\n", argv[1]) ? 0 : 2;
}
