// SPDX-License-Identifier: MIT
#ifndef NV_RS_GP104_RM_SESSION_H
#define NV_RS_GP104_RM_SESSION_H

/* The native session is distinct from the SD-33 diagnostic filter.
 * Its parameter is immutable for the lifetime of every file. */
#ifndef NV_RS_PCI_TEST_EDU
#define NV_RS_GP104_SESSION
#include "pci_driver.h"
bool nv_rs_gp104_session_requested(void);
static inline bool gp104_session_enabled(void)
{
    return nv_rs_gp104_session_requested() && nv_rs_gp104_rm_runtime() && nv_rs_gp104_rm_client_gr();
}
int nv_rs_gp104_session_attach_locked(void);
int nv_rs_gp104_session_put_locked(void);
bool nv_rs_gp104_session_current(void);
struct device;
bool nv_rs_gp104_dma_device(u32 gpu_id, struct device *dev);
struct page;
bool nv_rs_gp104_dma_page(struct device *dev, struct page *page, u64 dma);

/* Native 580 context setup and rollback only. nv_rs_plan checks the
 * direction and magic before the RM copy, and UVM checks its own sizes. */
static inline bool gp104_session_wire(bool control, u32 escape, u32 size)
{
    if (!control) {
        switch (escape) {
        case 0xc9: return size == 4;
        case 0xd7: return size == 560;
        case 0xce: case 0xcf: return size == 16;
        case 0x27: return size == 56; /* NVOS02 on the registered GPU fd */
        case 0x2b: return size == 48;
        default: return false;
        }
    }
    switch (escape) {
    case 0xd6: return size == 8;
    case 0xc8: return size == 2304;
    case 0x2b: return size == 48;
    case 0x2a: case 0x4f: return size == 32;
    case 0x29: return size == 16;
    case 0x4e: return size == 56;
    case 0x5e: return size == 40;
    default: return false;
    }
}

static inline bool gp104_session_uvm(u32 cmd)
{
    switch (cmd) {
    case 0x30000001:
    case 0x4b: case 0x27: case 0x25: case 0x37:
    case 0x17: case 0x18: /* create / destroy range group in the current VA space */
    case 0x19: case 0x49: case 0x21: case 0x1b: case 0x1c:
    case 0x22: case 0x1a: case 0x44: /* UVM_ALLOC_SEMAPHORE_POOL */
    case 0x41: /* UVM_MAP_DYNAMIC_PARALLELISM_REGION */
    case 0x48: /* UVM_VALIDATE_VA_RANGE checks the exact extent on this FD. */
        return true;
    default:
        return false;
    }
}

/* Only the setup controls used by both native Pascal traces. The RM
 * dispatcher remains responsible for object ownership and parameter
 * validation. No alternative rights, flags or nested XFER transport. */
static inline bool gp104_session_top(bool control, u32 escape, const u8 *top)
{
    u32 key, bytes, flags;

    if (escape == 0x27) {
        /* Only NV01_MEMORY_SYSTEM_OS_DESCRIPTOR. Leave flags, range,
         * pre-pin and token ownership to the shared RM_ALLOC_MEMORY path. */
        memcpy(&key, top + 12, 4);
        return !control && key == 0x71;
    }
    if (escape == 0x2a) {
        memcpy(&key, top + 8, 4);
        memcpy(&flags, top + 12, 4);
        memcpy(&bytes, top + 24, 4);
        if (!control || flags)
            return false;
        switch (key) {
        case 0x101: return bytes == 40;
        case 0x136: return bytes == 4;
        case 0x13a: return bytes == 1352;
        case 0x1f0: return bytes == 4;
        case 0x201: return bytes == 128;
        case 0x202: return bytes == 40;
        case 0x205: return bytes == 32;
        case 0x214: return bytes == 384;
        case 0x215: return bytes == 132;
        case 0x27b: return bytes == 4;
        case 0x288: return bytes == 3076;
        case 0xa04: return bytes == 2244;
        case 0xd01: return bytes == 12;
        case 0xd04: return bytes == 12;
        case 0x800280: return bytes == 4;
        case 0x800289: return bytes == 8;
        case 0x800292: return bytes == 804;
        case 0x801307: return bytes == 3;
        case 0x801402: return bytes == 3;
        case 0x80170d: return bytes == 24;
        case 0x20800102: return bytes == 564;
        case 0x20800110: return bytes == 132;
        case 0x20800111: return bytes == 64;
        case 0x20800119: return bytes == 4;
        case 0x2080012f: return bytes == 1464;
        case 0x20800131: return bytes == 4;
        case 0x20800145: return bytes == 0;
        case 0x20800146: return bytes == 0;
        case 0x2080014a: return bytes == 268;
        case 0x20800170: return bytes == 340;
        case 0x20801201: return bytes == 32;
        case 0x20801218: return bytes == 16;
        case 0x2080121b: return bytes == 9240;
        case 0x20801227: return bytes == 48;
        case 0x2080122a: return bytes == 24;
        case 0x2080122b: return bytes == 24;
        case 0x20801303: return bytes == 1028;
        case 0x20801701: return bytes == 16;
        case 0x20801702: return bytes == 4;
        case 0x20801801: return bytes == 16;
        case 0x20801803: return bytes == 200;
        case 0x20801823: return bytes == 420;
        case 0x2080182a: return bytes == 112;
        case 0x2080182b: return bytes == 28;
        case 0x2080200a: return bytes == 8;
        case 0x2080220c: return bytes == 0;
        case 0x20802210: return bytes == 0;
        case 0x20802a0a: return bytes == 136;
        case 0x20803002: return bytes == 13344;
        case 0x20803601: return bytes == 72;
        case 0x20803801: return bytes == 1928;
        case 0x20808159: return bytes == 332;
        case 0x20808162: return bytes == 1;
        case 0x20810108: return bytes == 992;
        case 0x906f0101: return bytes == 16;
        case 0xa06c0101: return bytes == 3;
        case 0xa06f0103: return bytes == 3;
        case 0xcb330101: return bytes == 6;
        default: return false;
        }
    }
    if (escape != 0x2b)
        return true;
    if (memchr_inv(top + 24, 0, 16))
        return false;
    memcpy(&key, top + 12, 4);
    if (!control)
        return key == 0x79;
    switch (key) {
    case 0x83de:
        /* NVOS64 implicit-size parameters. Require hRoot, hParent and
         * a non-null input. No debugger control is admitted here. */
        return memchr_inv(top, 0, 4) && memchr_inv(top + 4, 0, 4) &&
               memchr_inv(top + 16, 0, 8);
    case 0: case 0x3e: case 0x40: case 0x80:
    case 0x2080: case 0x2081: case 0x50a0: case 0x90f1:
    case 0xa06c: case 0xc06f: case 0xc0b5: case 0xc1c0: case 0xcb33:
        return true;
    default:
        return false;
    }
}
#else
static inline bool gp104_session_enabled(void) { return false; }
struct device;
struct page;
static inline bool nv_rs_gp104_dma_page(struct device *dev, struct page *page, unsigned long long dma)
{
    (void)dev;
    (void)page;
    (void)dma;
    return false;
}
static inline bool nv_rs_gp104_dma_device(unsigned int gpu_id, struct device *dev)
{
    (void)gpu_id;
    (void)dev;
    return false;
}
#endif
#endif
