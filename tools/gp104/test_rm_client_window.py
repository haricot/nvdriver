# SPDX-License-Identifier: MIT
"""Offline mode 133 test. Run python3 -IB tools/gp104/test_rm_client_window.py.

Compile the real PCI lease transitions with Linux and GPU test doubles.
No driver, PCI device, firmware, elevated privileges or hardware are required.
"""
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / "kernel-open/nvidia/pci_adapter.c"


def function(source, name):
    declaration = r"^(?:static )?(?:int|bool|void) " + name + r"\([^;{]+\)\n\{.*?^\}\n"
    match = re.search(declaration, source, re.M | re.S)
    if not match:
        raise AssertionError(f"Missing adapter function {name}")
    return match[0]


class ClientWindow(unittest.TestCase):
    def test_isolated_dma_window(self):
        src = SOURCE.read_text()
        fields = src[
            src.index("    bool gp104_probe_claim;") :
            src.index("    raw_spinlock_t timer_irq;")
        ]
        devices = SOURCE.with_name("dma_adapter.h").read_text()
        records = devices[
            devices.index("struct nv_rs_dma_backing {") :
            devices.index("/* Caller must own")
        ]
        c = MOCK.replace("/* RECORDS */", records).replace("/* FIELDS */", fields)
        sample = SOURCE.with_name("gp104_pci_sample.h").read_text()
        c += function(sample, "gp104_dma_parked")
        for fn in (
            "gp104_dma_strict",
            "gp104_dma_stop_locked",
            "gp104_compute_finish_locked",
            "gp104_dma_prepared",
            "gp104_userd_complete",
            "gp104_compute_owned",
            "gp104_compute_task_locked",
            "gp104_compute_access_locked",
            "gp104_compute_boundary_locked",
        ):
            c += function(src, fn)
        c += src[
            src.index("static bool gp104_client_owner(") :
            src.index("static bool gp104_execution_ticket_locked(")
        ]
        c += CASES
        with tempfile.TemporaryDirectory() as work:
            exe = Path(work) / "client-window"
            flags = ["-std=c11", "-Wall", "-Wextra", "-Werror", "-x", "c"]
            subprocess.run(
                ["cc", *flags, "-", "-o", str(exe)], input=c, text=True, check=True
            )
            result = subprocess.run(
                [exe], text=True, stdout=subprocess.PIPE, check=True
            )
            self.assertEqual(
                result.stdout.strip(), "GP104_CLIENT_WINDOW=PASS PCI=MOCK GPU=NONE"
            )


MOCK = r"""

#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
typedef uint32_t u32;
typedef uint64_t u64;
#define U32_MAX UINT32_MAX
#define NV_RS_GP104_PCI 1
#define GP104_USERD_ECHO_COUNT 2
#define GP104_USERD_BYTES 0x200000
#define PCI_COMMAND_MASTER 4
#define PCI_EXP_DEVSTA_TRPND 32
#define IS_ENABLED(config) 1
#define IOMMU_DOMAIN_DMA 3
struct nv_rs_gp104_screen {
    int unused;
};
struct task_struct {
    int id;
} worker, stranger;
static struct task_struct *current;
struct mutex {
    bool held;
};
struct iommu_domain {
    int type;
} strict, alternate;
struct device {
    struct iommu_domain *domain;
    bool bounce;
};
struct pci_dev {
    struct device dev;
    u32 command;
    bool busy, stale, reject;
} pci;
struct nv_rs_dma_context {
    void *owner;
    unsigned live;
    u64 token, address;
} context;
/* RECORDS */
struct nv_rs_pci {
    struct pci_dev *pdev;
    unsigned dma_bits, dma_users;
    u32 length, bar1_length;
    unsigned char *bar0;
    void *bar1_wc, *bar1, *bar2;
    /* FIELDS */
} lease;
static unsigned delays, enables, reads, writes;
static bool mutex_trylock(struct mutex *lock)
{
    if (lock->held)
        return false;
    return lock->held = true;
}
static void mutex_unlock(struct mutex *lock)
{
    assert(lock->held);
    lock->held = false;
}
static struct iommu_domain *iommu_get_domain_for_dev(struct device *d)
{
    return d->domain;
}
static bool is_swiotlb_force_bounce(struct device *d) { return d->bounce; }
static bool pci_is_pcie(struct pci_dev *p) { return p == &pci; }
static bool gp104_config_bars_current(struct pci_dev *p)
{
    return p == &pci && !p->stale;
}
static bool gp104_runtime_display_current(struct nv_rs_pci *p) { return p == &lease; }
static bool gp104_pci_current(struct nv_rs_pci *p, bool bars)
{
    (void)bars;
    return p->access.held;
}
static bool gp104_apertures_current(struct nv_rs_pci *p) { return p == &lease; }
static int gp104_screen_current(struct nv_rs_pci *p)
{
    assert(p == &lease);
    return 0;
}
static bool gp104_compute_display_clear(struct pci_dev *d) { return d == &pci; }
static void pci_cfg_access_unlock(struct pci_dev *p) { assert(p == &pci); }
static void pci_set_master(struct pci_dev *p)
{
    enables++;
    if (!p->reject)
        p->command |= PCI_COMMAND_MASTER;
}
static void pci_clear_master(struct pci_dev *p) { p->command &= ~PCI_COMMAND_MASTER; }
static int nv_rs_pci_bus_master_locked(struct nv_rs_pci *p, bool master)
{
    assert(!master);
    pci_clear_master(p->pdev);
    return 0;
}
static int nv_rs_dma_pci_sample(struct pci_dev *p, u32 *sample)
{
    *sample = p->command | (p->busy ? PCI_EXP_DEVSTA_TRPND << 16 : 0);
    return 0;
}
static void dma_wmb(void) { writes++; }
static void dma_rmb(void) { reads++; }
static void udelay(unsigned t)
{
    assert(t == 100);
    delays++;
}
static bool application;
static bool gp104_session_enabled(void) { return application; }
static u32 regs[0x2640 / 4];
static u32 readl(const unsigned char *p)
{
    assert(p >= (unsigned char *)regs &&
           p + 4 <= (unsigned char *)(regs + sizeof regs / 4));
    return *(const u32 *)p;
}
static bool nv_rs_dma_gp104_prepared(struct nv_rs_dma_context *c, struct nv_rs_pci *p)
{
    return p->access.held && c->owner == p && !c->live;
}
static unsigned nv_rs_dma_context_live(struct nv_rs_dma_context *c) { return c->live; }
static int nv_rs_dma_cpu_ptr(struct nv_rs_dma_context *c,
                             const struct nv_rs_dma_backing *b,
                             const struct nv_rs_dma_mapping *m, void **cpu, u64 *bytes)
{
    if (c->token != b->token || c->address != m->address)
        return -EINVAL;
    *cpu = c;
    *bytes = b->bytes;
    return 0;
}
"""

CASES = r"""

static struct nv_rs_dma_backing backing;
static struct nv_rs_dma_mapping mapping;
#define LOAN(start) nv_rs_pci_gp104_client_loan(&lease, &context, start)
#define EVENT(start)                                                                   \
    nv_rs_pci_gp104_client_event(&lease, &context, &backing, &mapping, start)
#define ENGINES(start) nv_rs_pci_gp104_client_engines(&lease, start)
#define MASTER(start) nv_rs_pci_gp104_client_master(&lease, start)
#define CURRENT(sched) nv_rs_pci_gp104_client_current(&lease, sched)
#define MASK regs[0x2630 / 4]
#define LENGTH regs[0x2284 / 4]
#define PMC regs[0x200 / 4]
#define REVOKED(call)                                                                  \
    do {                                                                               \
        assert((call) < 0 && !lease.access.held);                                      \
        assert(lease.gp104_compute == COMPUTE_REVOKED && CURRENT(false) < 0);          \
    } while (0)
static void reset(void)
{
    pci = (struct pci_dev){.dev = {.domain = &strict}};
    strict.type = alternate.type = IOMMU_DOMAIN_DMA;
    current = &worker;
    application = false;
    context =
        (struct nv_rs_dma_context){.owner = &lease, .token = 7, .address = 0xffff0000};
    backing = (struct nv_rs_dma_backing){
        .token = 7, .cpu_token = 7, .bytes = 65536, .alignment = 4096, .coherent = 1};
    mapping = (struct nv_rs_dma_mapping){
        .token = 7, .address = context.address, .bytes = 65536};
    lease = (struct nv_rs_pci){.pdev = &pci,
                               .bar0 = (unsigned char *)regs,
                               .length = sizeof regs,
                               .gp104_console_owner = true,
                               .gp104_runtime = true,
                               .gp104_ticket = 42,
                               .gp104_backup = &pci,
                               .gp104_task = &worker,
                               .gp104_client_gr = true,
                               .gp104_compute = COMPUTE_HELD,
                               .gp104_userd_mapped_once = true,
                               .gp104_userd_echoes = 2,
                               .dma_bits = 32,
                               .dma_users = 1};
    memset(regs, 0, sizeof regs);
    PMC = 0x40007121;
    MASK = 0x7f;
    delays = enables = reads = writes = 0;
    assert(!CURRENT(false));
}
static void allocated(void)
{
    reset();
    assert(!LOAN(true));
    context.live = 1;
}
static void ready(void)
{
    allocated();
    assert(!EVENT(true));
    lease.gp104_runtime_published = true;
}
static void powered(void)
{
    ready();
    assert(!ENGINES(true));
    PMC = 0x400071e1;
}
static void armed(void)
{
    powered();
    assert(!MASTER(true));
    assert(enables == 1 && writes == 1 && pci.command);
    assert(!CURRENT(true));
}
static void running(void)
{
    armed();
    MASK = 0x7e;
    LENGTH = 9;
    assert(!CURRENT(true));
    assert(!CURRENT(true));
}
static void withdrawn(void)
{
    running();
    MASK = 0x7f;
    LENGTH = 0;
}
static void stopped(void)
{
    withdrawn();
    assert(!MASTER(false));
    assert(!pci.command && reads == 1 && !delays);
    PMC = 0x40007121;
    assert(!ENGINES(false));
}
static void retire(void)
{
    assert(!EVENT(false));
    context.live = 0;
    assert(!LOAN(false));
    assert(!lease.gp104_client_context && !lease.gp104_dma_domain);
    assert(!lease.gp104_shared_active && !lease.gp104_dma_master_active);
}
#define PAGE(i) regs[(0x2280 + 8 * (i)) / 4]
#define SIZE(i) regs[(0x2284 + 8 * (i)) / 4]
#define PREPARE() nv_rs_pci_gp104_client_ce_prepare(&lease, pairs)
#define CE(rl, old, next, page, done) \
    nv_rs_pci_gp104_client_ce(&lease, rl, old, next, page, done)
static u64 pairs[14];
static unsigned submitted[7];
static void dedicated(void)
{
    powered();
    application = true;
    regs[0x2004/4] = 4;
    regs[0x2390/4] = regs[0x2394/4] = 1;
    regs[0x2398/4] = 0x26;
    regs[0x239c/4] = 0x58;
    for (unsigned i = 0; i < 14; ++i)
        pairs[i] = 0x1fec20000ULL - i * 0x10000ULL;
    memset(submitted, 0, sizeof submitted);
}

static void concurrent(void)
{
    dedicated();
    assert(!PREPARE());
    PMC = 0x406071e1;
    assert(!MASTER(true));
    assert(!CURRENT(true));
    MASK = 0x7e;
    LENGTH = 9;
    PAGE(0) = pairs[0] >> 12;
    assert(!CURRENT(true));
    assert(!CURRENT(false));
}

static void submit(unsigned list, unsigned mask)
{
    unsigned count = 0;

    PAGE(list) = pairs[2 * list + (submitted[list]++ % 2)] >> 12;
    if (mask)
        MASK &= ~(1u << list);
    else
        MASK |= 1u << list;
    for (unsigned i = 0; i < 4; ++i)
        if (mask & (1u << i))
            ++count;
    SIZE(list) = count * 2;
}

static void change(unsigned list, unsigned before, unsigned after)
{
    u64 base = pairs[2 * list + (submitted[list] % 2)];

    assert(!CE(list, before, after, base, false));
    submit(list, after);
    assert(!CE(list, before, after, base, true));
    assert(!CURRENT(false));
    assert(pci.command && LENGTH == 9 && PAGE(0) == pairs[0] >> 12);
}

static void both_lists(void)
{
    concurrent();
    for (unsigned list = 5; list <= 6; ++list) {
        change(list, 0, 1);
        change(list, 1, 3);
        change(list, 3, 7);
        change(list, 7, 15);
    }
    assert(MASK == 0x1e && SIZE(5) == 8 && SIZE(6) == 8);
}

static void check_dedicated(void)
{
    /* Both lists run together and may retire in either order. */
    for (unsigned first = 5; first <= 6; ++first) {
        both_lists();
        change(first, 15, 11);
        change(first, 11, 10);
        change(first, 10, 2);
        change(first, 2, 0);
        unsigned other = 11 - first;
        assert(SIZE(other) == 8 && MASK == (0x7e ^ (1u << other)));
        change(other, 15, 7);
        change(other, 7, 3);
        change(other, 3, 1);
        change(other, 1, 0);
        assert(!CURRENT(true));
        MASK = 0x7f;
        LENGTH = 0;
        PAGE(0) = pairs[1] >> 12;
        assert(!MASTER(false));
        PMC = 0x40007121;
        assert(!ENGINES(false));
        retire();
        assert(!pci.command && !lease.gp104_ce_ticket && reads == 1 && enables == 1);
    }
    dedicated();
    application = false;
    REVOKED(PREPARE());
    dedicated();
    REVOKED(MASTER(true));
    dedicated();
    pairs[0] += 65536;
    REVOKED(PREPARE());
    dedicated();
    pairs[13] -= 65536;
    REVOKED(PREPARE());
    dedicated();
    pairs[8] += 4096;
    REVOKED(PREPARE());
    dedicated();
    pairs[12] = pairs[10];
    REVOKED(PREPARE());
    dedicated();
    regs[0x2398/4] |= 0x40;
    REVOKED(PREPARE());
    dedicated();
    SIZE(6) = 2;
    REVOKED(PREPARE());
    dedicated();
    assert(!PREPARE());
    REVOKED(PREPARE());
    dedicated();
    assert(!PREPARE());
    REVOKED(MASTER(true));
    assert(!enables);
    concurrent();
    current = &stranger;
    assert(CE(5, 0, 1, pairs[10], false) == -EACCES && pci.command);
    current = &worker;
    assert(!CE(5, 0, 1, pairs[10], false));
    REVOKED(CURRENT(false));
    assert(!pci.command && reads == 1 && lease.gp104_client_context == &context);
    concurrent();
    REVOKED(CE(5, 0, 1, pairs[10], true));
    concurrent();
    REVOKED(CE(5, 0, 1, pairs[11], false));
    concurrent();
    REVOKED(CE(6, 0, 1, pairs[10], false));
    concurrent();
    REVOKED(CE(5, 0, 3, pairs[10], false));
    concurrent();
    REVOKED(CE(5, 0, 16, pairs[10], false));
    concurrent();
    REVOKED(CE(5, 1, 3, pairs[10], false));
    concurrent();
    REVOKED(CE(0, 0, 1, pairs[0], false));
    concurrent();
    REVOKED(CE(U32_MAX, 0, 1, pairs[0], false));
    concurrent();
    assert(!CE(5, 0, 1, pairs[10], false));
    REVOKED(CE(6, 0, 1, pairs[12], false));
    concurrent();
    assert(!CE(5, 0, 1, pairs[10], false));
    submit(5, 1);
    REVOKED(CE(5, 0, 2, pairs[10], true));
    for (unsigned i = 0; i < 7; ++i) {
        concurrent();
        assert(!CE(6, 0, 1, pairs[12], false));
        submit(6, 1);
        PAGE(i) ^= 1;
        REVOKED(CE(6, 0, 1, pairs[12], true));
        concurrent();
        assert(!CE(6, 0, 1, pairs[12], false));
        submit(6, 1);
        SIZE(i) ^= 1;
        REVOKED(CE(6, 0, 1, pairs[12], true));
    }
    concurrent();
    lease.gp104_ticket++;
    REVOKED(CE(6, 0, 1, pairs[12], false));
    concurrent();
    assert(!CE(6, 0, 1, pairs[12], false));
    submit(6, 1);
    context.address -= 4096;
    REVOKED(CE(6, 0, 1, pairs[12], true));
    concurrent();
    change(5, 0, 1);
    REVOKED(CE(5, 1, 3, pairs[10], false));
    both_lists();
    REVOKED(CURRENT(true));
    both_lists();
    PMC ^= 1u << 21;
    REVOKED(CURRENT(false));
    both_lists();
    MASK ^= 1u << 5;
    REVOKED(CURRENT(false));
    both_lists();
    SIZE(5) = SIZE(6) = LENGTH = 0;
    MASK = 0x7f;
    REVOKED(MASTER(false));
    assert(!pci.command && lease.gp104_client_context == &context);
}
int main(void)
{
    /* Unused, aborted before publication, and fully exercised grants. */
    ready();
    retire();
    assert(!enables);
    REVOKED(LOAN(true));
    reset();
    assert(!LOAN(true));
    assert(!LOAN(false));
    stopped();
    retire();
    assert(enables == 1);
    /* A foreign worker cannot close the window. An owner-side failure
     * drains MASTER once and leaves the allocation in quarantine. */
    running();
    current = &stranger;
    assert(nv_rs_pci_gp104_client_abort(&lease) < 0 && pci.command);
    current = &worker;
    REVOKED(nv_rs_pci_gp104_client_abort(&lease));
    assert(!pci.command && reads == 1 && lease.gp104_client_context == &context);
    REVOKED(nv_rs_pci_gp104_client_abort(&lease));
    assert(reads == 1);
    /* Owner, domain, context and publication checks. */
    reset();
    lease.gp104_client_gr = false;
    assert(LOAN(true) < 0);
    reset();
    lease.gp104_execute = true;
    assert(LOAN(true) < 0);
    reset();
    lease.gp104_dma_allowed = true;
    assert(LOAN(true) < 0);
    reset();
    current = &stranger;
    assert(LOAN(true) < 0 && lease.gp104_task == &worker);
    reset();
    pci.dev.domain = NULL;
    REVOKED(LOAN(true));
    reset();
    strict.type++;
    REVOKED(LOAN(true));
    reset();
    pci.dev.bounce = true;
    REVOKED(LOAN(true));
    reset();
    context.owner = NULL;
    REVOKED(LOAN(true));
    reset();
    lease.dma_users++;
    REVOKED(LOAN(true));
    reset();
    lease.bar1 = &pci;
    REVOKED(LOAN(true));
    allocated();
    mapping.address++;
    REVOKED(EVENT(true));
    allocated();
    context.address = mapping.address = 0xffff1000;
    REVOKED(EVENT(true));
    allocated();
    backing.coherent = 0;
    REVOKED(EVENT(true));
    allocated();
    context.live = 2;
    REVOKED(EVENT(true));
    allocated();
    pci.dev.domain = &alternate;
    REVOKED(EVENT(true));
    ready();
    lease.gp104_runtime_published = false;
    REVOKED(ENGINES(true));
    ready();
    MASK = 0x7e;
    REVOKED(ENGINES(true));
    ready();
    context.token++;
    REVOKED(ENGINES(true));
    ready();
    REVOKED(MASTER(true));
    assert(!enables);
    /* Shared engine and list checks before enabling MASTER. */
    powered();
    PMC = 0;
    REVOKED(MASTER(true));
    assert(!enables);
    powered();
    pci.reject = true;
    REVOKED(MASTER(true));
    powered();
    LENGTH = 9;
    REVOKED(MASTER(true));
    assert(!enables);
    for (int i = 1; i < 7; i++) {
        powered();
        regs[(0x2284 + i * 8) / 4] = 1;
        REVOKED(MASTER(true));
        assert(!enables);
    }
    /* Withdrawal must prove the group ran, retired and drained. */
    armed();
    REVOKED(MASTER(false));
    armed();
    MASK = 0x7e;
    LENGTH = 8;
    REVOKED(CURRENT(true));
    running();
    pci.dev.domain = &alternate;
    REVOKED(CURRENT(true));
    assert(!pci.command);
    running();
    REVOKED(EVENT(false));
    assert(lease.gp104_client_context == &context);
    running();
    REVOKED(MASTER(false));
    withdrawn();
    pci.busy = true;
    REVOKED(MASTER(false));
    assert(delays == 500 && !reads && lease.gp104_dma_master_active &&
           lease.gp104_client_context == &context);
    withdrawn();
    assert(!MASTER(false));
    REVOKED(ENGINES(false));
    stopped();
    REVOKED(ENGINES(true));
    assert(enables == 1);
    stopped();
    mapping.address -= 4096;
    REVOKED(EVENT(false));
    stopped();
    assert(!EVENT(false));
    REVOKED(LOAN(false));
    check_dedicated();
    puts("GP104_CLIENT_WINDOW=PASS PCI=MOCK GPU=NONE");
    return 0;
}
"""

if __name__ == "__main__":
    unittest.main()
