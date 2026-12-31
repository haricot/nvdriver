// SPDX-License-Identifier: MIT
// CPU client contract only. This file is never part of an initramfs.
#include <cuda.h>
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int ctx, mem, writes, call, transfers;
static uint32_t page[1024];
static const CUdeviceptr addr = UINT64_C(0x210000000);
static int num(const char *k) { return getenv(k) ? atoi(getenv(k)) : 0; }
static int fail(int id)
{
    fprintf(stderr, "CALL=%d\n", id);
    return num("FAIL") == id;
}
static void check(void) { assert(!ctx && !mem); }
ssize_t __real_write(int fd, const void *buf, size_t count);
ssize_t __wrap_write(int fd, const void *buf, size_t count)
{
    assert(fd == 1 && count > 1);
    if (++writes == num("IO"))
        return num("SHORT") ? (ssize_t)count - 1 : -1;
    return __real_write(fd, buf, count);
}
#define STEP(n)                                                                                    \
    do {                                                                                           \
        assert(++call == (n));                                                                     \
        if (fail(n))                                                                               \
            return CUDA_ERROR_UNKNOWN;                                                             \
    } while (0)
CUresult CUDAAPI cuInit(unsigned f)
{
    assert(!f && !atexit(check));
    STEP(1);
    return 0;
}
CUresult CUDAAPI cuDeviceGetCount(int *n)
{
    STEP(2);
    *n = 1;
    return 0;
}
CUresult CUDAAPI cuDeviceGet(CUdevice *d, int i)
{
    assert(!i);
    STEP(3);
    *d = 17;
    return 0;
}
CUresult CUDAAPI cuDeviceGetPCIBusId(char *b, int n, CUdevice d)
{
    assert(n == 32 && d == 17);
    STEP(4);
    strcpy(b, "0000:01:00.0");
    return 0;
}
CUresult CUDAAPI cuDeviceGetAttribute(int *out, CUdevice_attribute attr, CUdevice d)
{
    assert(d == 17);
    if (attr == CU_DEVICE_ATTRIBUTE_COMPUTE_CAPABILITY_MAJOR) {
        STEP(5);
        *out = 6;
    } else {
        assert(attr == CU_DEVICE_ATTRIBUTE_COMPUTE_CAPABILITY_MINOR);
        STEP(6);
        *out = 1;
    }
    return 0;
}
CUresult CUDAAPI cuCtxCreate(CUcontext *c, unsigned f, CUdevice d)
{
    assert(!*c && !f && d == 17);
    *c = (CUcontext)&ctx;
    STEP(7);
    if (num("NULL_AT") == 7)
        *c = NULL;
    else
        ctx = 1;
    return 0;
}
CUresult CUDAAPI cuMemAlloc(CUdeviceptr *p, size_t n)
{
    assert(ctx && !*p && n == sizeof page);
    *p = addr;
    STEP(8);
    if (num("NULL_AT") == 8)
        *p = 0;
    else
        mem = 1;
    return 0;
}
CUresult CUDAAPI cuMemcpyHtoD(CUdeviceptr p, const void *src, size_t n)
{
    assert(ctx && mem && p == addr && n == sizeof page && transfers < 2);
    STEP(9 + 2 * transfers);
    if (transfers)
        assert(memcmp(page, src, n));
    memcpy(page, src, n);
    return 0;
}
CUresult CUDAAPI cuMemcpyDtoH(void *dst, CUdeviceptr p, size_t n)
{
    assert(ctx && mem && p == addr && n == sizeof page && transfers < 2);
    STEP(10 + 2 * transfers);
    for (unsigned i = 0; i < 1024; ++i)
        assert(((uint32_t *)dst)[i] == ~page[i]);
    memcpy(dst, page, n);
    if (++transfers == num("CORRUPT"))
        ((uint32_t *)dst)[1023] ^= 1;
    return 0;
}
CUresult CUDAAPI cuMemFree(CUdeviceptr p)
{
    assert(mem && ctx && p == addr);
    mem = 0;
    return fail(13) ? CUDA_ERROR_UNKNOWN : 0;
}
CUresult CUDAAPI cuCtxDestroy(CUcontext c)
{
    assert(ctx && !mem && c == (CUcontext)&ctx);
    ctx = 0;
    return fail(14) ? CUDA_ERROR_UNKNOWN : 0;
}
