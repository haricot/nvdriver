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
    puts("GP104_CLIENT_WINDOW=PASS PCI=MOCK GPU=NONE");
    return 0;
}
"""

if __name__ == "__main__":
    unittest.main()
