// SPDX-License-Identifier: MIT
/* Linux ownership/access adapter. GPU algorithms and ordering live in Rust. */
#ifdef NV_RS_PCI_HOST_FIXTURE
#include "pci_mock.h"
#else
#include <linux/pci.h>
#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/version.h>
#include <generated/utsrelease.h>
#include <linux/bitops.h>
#include <linux/string.h>
#include <linux/io.h>
#include <linux/ioport.h>
#include <linux/io-64-nonatomic-lo-hi.h>
#include <linux/sched.h>
#ifdef NV_RS_HAVE_SYSFB_PRIMARY_DISPLAY
#include <linux/sysfb.h>
#include <linux/platform_device.h>
#endif
#ifdef NV_RS_HAVE_LINUX_APERTURE_H
#include <linux/aperture.h>
#endif
#include <linux/slab.h>
#include <linux/vmalloc.h>
#include <linux/mutex.h>
#include <linux/sched.h>
#include <linux/spinlock.h>
#include <linux/kref.h>
#include <linux/atomic.h>
#include <linux/delay.h>
#include <linux/dma-mapping.h>
#include <linux/swiotlb.h>
#include <linux/iommu.h>
#include "dma_adapter.h"
#include <linux/pm_runtime.h>
#include <linux/workqueue.h>
#include <linux/vgaarb.h>
#ifdef NV_RS_HAVE_VIDEO_IS_PRIMARY_DEVICE
#include <asm/video.h>
#endif
#endif
#include "pci_adapter.h"
#include "pci_driver.h"

/* Linux resource index of GPU BAR `bar`: 0 is BAR0 (registers), 1 is BAR1 (the video memory
 * aperture), 2 is BAR3 (the instance memory window). A 64-bit BAR takes two resource slots, so the
 * index of a later BAR depends on the width of the BARs before it. Most boards have a 32-bit BAR0
 * (BAR1 is resource 1, BAR3 is resource 3). RTX PRO 6000 Blackwell Server Edition has a 64-bit
 * BAR0, so there BAR1 is resource 2 and BAR3 is resource 4. */
int nv_rs_pci_bar_index(struct pci_dev *pdev, unsigned int bar)
{
    int i = 0;

    while (bar--)
        i += (pci_resource_flags(pdev, i) & IORESOURCE_MEM_64) ? 2 : 1;
    return i;
}

#if (!defined(NV_RS_PCI_HOST_FIXTURE) || defined(NV_RS_PCI_TEST_REBAR)) && !defined(NV_RS_PCI_TEST_EDU)
#define NV_RS_GP104_PCI
#include "gp104_pci_sample.h"
#if !defined(NV_RS_PCI_HOST_FIXTURE)
#include "sriov_reveal.h"
#include "gpu_owner.h"
#include "gp104_rm_session.h"
#endif

static void nv_rs_pci_restore_cleared_bar_metadata(struct pci_dev *pdev, int bar,
                                                   const struct resource *saved)
{
    struct resource *r = &pdev->resource[bar];
    resource_size_t size = resource_size(saved);

    if (r->flags != 0 || !(saved->flags & IORESOURCE_MEM) || size == 0)
        return;

    r->flags = (saved->flags & ~IORESOURCE_BUSY) | IORESOURCE_UNSET;
    r->start = 0;
    r->end = size - 1;
}

/* Try every released PF BAR even if the first assignment fails. Check the resource
 * tree after VF metadata restoration before deciding whether to roll back. */
static void nv_rs_pci_reassign_moved_bars(struct pci_dev *pdev, int bar1, int bar3,
                                          bool release_bar3)
{
    int rc1 = pci_assign_resource(pdev, bar1);
    int rc3 = release_bar3 ? pci_assign_resource(pdev, bar3) : 0;

    if (rc1 || rc3)
        dev_dbg(&pdev->dev, "SR-IOV BAR reassignment returned BAR1=%d BAR3=%d (BAR3 released=%d)\n",
                rc1, rc3, release_bar3);
}

static void nv_rs_pci_assign_rebar_resources(struct pci_dev *pdev,
                                             int bar1, const struct resource *orig_bar1,
                                             int bar3, const struct resource *orig_bar3)
{
    pci_assign_unassigned_bus_resources(pdev->bus);

    /* Failed assignment can clear the BAR's flags, start and size. Restore its size and flags,
     * marked unassigned for rollback. Keep IORESOURCE_MEM_64 so later BAR indices stay correct. */
    nv_rs_pci_restore_cleared_bar_metadata(pdev, bar1, orig_bar1);
    nv_rs_pci_restore_cleared_bar_metadata(pdev, bar3, orig_bar3);
}

static void nv_rs_pci_set_saved_rebar_size(struct resource *saved, int size)
{
    /* ReBAR size n decodes 1 MiB << n. */
    saved->end = saved->start + ((resource_size_t)1 << (size + 20)) - 1;
}

static bool enable_resizable_bar = true;
#ifndef NV_RS_PCI_HOST_FIXTURE
module_param(enable_resizable_bar, bool, 0444);
MODULE_PARM_DESC(enable_resizable_bar, "Automatically resize PCIe BAR1 to the largest supported ReBAR aperture (default: 1; skipped on primary boot display or framebuffer-claimed BAR1)");
#endif

bool nv_rs_pci_resizable_bar_enabled(void)
{
    return enable_resizable_bar;
}

static bool nv_rs_pci_is_primary_display(struct pci_dev *pdev)
{
#if defined(NV_RS_HAVE_VIDEO_IS_PRIMARY_DEVICE) && IS_ENABLED(CONFIG_VIDEO)
    if (video_is_primary_device(&pdev->dev))
        return true;
#endif
    return vga_default_device() == pdev;
}

#if !defined(NV_RS_PCI_HOST_FIXTURE)
#if !defined(NV_RS_PCI_HOST_FIXTURE) && defined(CONFIG_PCI_IOV)
struct nv_rs_vf_bar_snap {
    unsigned long flags;
    resource_size_t size;
    bool populated;
};

static bool nv_rs_pci_capture_vf_bar_snaps(struct pci_dev *pdev,
                                           struct nv_rs_vf_bar_snap *vf_snaps)
{
    bool any_populated = false;
    int iov_idx;

    memset(vf_snaps, 0, sizeof(*vf_snaps) * PCI_SRIOV_NUM_BARS);
    if (!pdev->is_physfn || !pci_find_ext_capability(pdev, PCI_EXT_CAP_ID_SRIOV) ||
        pci_sriov_get_totalvfs(pdev) <= 0)
        return false;
    for (iov_idx = 0; iov_idx < PCI_SRIOV_NUM_BARS; iov_idx++) {
        struct resource *r = &pdev->resource[PCI_IOV_RESOURCES + iov_idx];
        resource_size_t sz = resource_size(r);

        if (r->flags == 0 || sz == 0)
            continue;
        any_populated = true;
        vf_snaps[iov_idx].flags = r->flags;
        vf_snaps[iov_idx].size = sz;
        vf_snaps[iov_idx].populated = true;
    }
    return any_populated;
}

static void nv_rs_pci_restore_cleared_vf_bars(struct pci_dev *pdev,
                                              const struct nv_rs_vf_bar_snap *vf_snaps)
{
    int iov_idx;

    for (iov_idx = 0; iov_idx < PCI_SRIOV_NUM_BARS; iov_idx++) {
        int resno = PCI_IOV_RESOURCES + iov_idx;
        struct resource *r = &pdev->resource[resno];

        if (!vf_snaps[iov_idx].populated || r->flags != 0)
            continue;
        if ((vf_snaps[iov_idx].flags & IORESOURCE_MEM) && vf_snaps[iov_idx].size != 0) {
            r->flags = (vf_snaps[iov_idx].flags & ~IORESOURCE_BUSY) | IORESOURCE_UNSET;
            r->start = 0;
            r->end = vf_snaps[iov_idx].size - 1;
        }
    }
}
#endif

static bool nv_rs_pci_bar_is_assigned(const struct pci_dev *pdev, int bar)
{
    const struct resource *r = &pdev->resource[bar];

    return (r->flags & IORESOURCE_MEM) != 0 &&
           !(r->flags & IORESOURCE_UNSET) &&
           r->parent != NULL &&
           r->start != 0 &&
           resource_size(r) != 0;
}
#endif
#else
bool nv_rs_pci_resizable_bar_enabled(void)
{
    return false;
}
#endif
#if (!defined(NV_RS_PCI_HOST_FIXTURE) || defined(NV_RS_PCI_TEST_RELAXED_ORDERING)) && !defined(NV_RS_PCI_TEST_EDU)
static unsigned int enable_pcie_relaxed_ordering;
#ifndef NV_RS_PCI_HOST_FIXTURE
static int nv_rs_relaxed_ordering_param_set(const char *val, const struct kernel_param *kp)
{
    unsigned int parsed = 0;
    int rc = kstrtouint(val, 0, &parsed);

    if (rc)
        return rc;
    if (parsed > 2u)
        return -EINVAL;
    *(unsigned int *)kp->arg = parsed;
    return 0;
}

static const struct kernel_param_ops nv_rs_relaxed_ordering_param_ops = {
    .set = nv_rs_relaxed_ordering_param_set,
    .get = param_get_uint,
};

module_param_cb(enable_pcie_relaxed_ordering, &nv_rs_relaxed_ordering_param_ops,
                &enable_pcie_relaxed_ordering, 0444);
MODULE_PARM_DESC(enable_pcie_relaxed_ordering,
                 "PCIe Relaxed Ordering mode (alias: NVreg_EnablePCIERelaxedOrderingMode; 0=off/stock default, 1=enable when topology allows, 2=force-enable)");
module_param_cb(NVreg_EnablePCIERelaxedOrderingMode, &nv_rs_relaxed_ordering_param_ops,
                &enable_pcie_relaxed_ordering, 0444);
MODULE_PARM_DESC(NVreg_EnablePCIERelaxedOrderingMode,
                 "PCIe Relaxed Ordering mode (0=off/stock default, 1=enable when topology allows, 2=force-enable)");
#endif

u32 nv_rs_pci_relaxed_ordering_mode(void)
{
    return enable_pcie_relaxed_ordering <= 2u ? enable_pcie_relaxed_ordering : 0u;
}
#else
u32 nv_rs_pci_relaxed_ordering_mode(void)
{
    return 0;
}
#endif
struct nv_rs_ro_pending;
struct nv_rs_pci {
    struct pci_dev *pdev;
    void __iomem *bar0;
    resource_size_t length;
    resource_size_t bar0_physical;
    void __iomem *bar2;
    resource_size_t bar2_length;
    void __iomem *bar1;
    resource_size_t bar1_length;
    void __iomem *bar1_wc;
    resource_size_t bar1_wc_length;
    /* CPU aperture claims, not ownership of GPU-local VRAM intervals. */
    resource_size_t gp104_fb_start[2];
    resource_size_t gp104_fb_size[2];
    resource_size_t gp104_exclusive_bar0;
    bool gp104_bar0_lost;
    bool gp104_probe_claim;
    bool gp104_console_owner;
    /* Immutable after publication. A ticket pins active power even
     * before begin. The RM probe transfers it to the first-open task. */
    u64 gp104_ticket;
    bool gp104_runtime;
    bool gp104_pending_enable;
#ifdef NV_RS_GP104_PCI
    bool gp104_userd_mapped_once;
    bool gp104_userd_sampled;
    unsigned int gp104_userd_echoes;
    bool gp104_runtime_published;
    bool gp104_execute;
    bool gp104_shared_active;
    bool gp104_dma_allowed;
    bool gp104_context_prefix;
    bool gp104_client_gr;
    enum {
        GP104_CLIENT_NEW, GP104_CLIENT_LOANED, GP104_CLIENT_MAPPED, GP104_CLIENT_ENGINES,
        GP104_CLIENT_MASTER, GP104_CLIENT_ARMED, GP104_CLIENT_RUNNING,
        GP104_CLIENT_STOPPING, GP104_CLIENT_DRAINED, GP104_CLIENT_STOPPED,
        GP104_CLIENT_RETIRING, GP104_CLIENT_DONE
    } gp104_client_phase;
    struct nv_rs_dma_context *gp104_client_context;
    bool gp104_dma_allocated;
    bool gp104_dma_master_active;
    bool gp104_dma_master_used;
    struct nv_rs_dma_context *gp104_dma_context;
#ifndef NV_RS_PCI_HOST_FIXTURE
    struct iommu_domain *gp104_dma_domain;
    struct nv_rs_dma_backing gp104_client_backing;
    struct nv_rs_dma_mapping gp104_client_mapping;
    /* All fields below are protected by access. No pointers to Rust storage. */
    u64 gp104_ce_ticket;
    u32 gp104_ce_buffers[7][2], gp104_ce_page[7];
    u32 gp104_ce_mask[2], gp104_ce_pending, gp104_ce_target;
    bool gp104_ce_flip[2];
    struct nv_rs_dma_backing gp104_dma_backing[3];
    struct nv_rs_dma_mapping gp104_dma_mapping[3];
    void *gp104_dma_cpu[3];
    u64 gp104_dma_addr[3];
#endif
    u64 gp104_drained_ticket;
    u64 gp104_put_confirmed; /* Ticket after the one verified GP_PUT. */
    u64 gp104_put_ticket;
    enum { COMPUTE_READY, COMPUTE_HELD, COMPUTE_DONE, COMPUTE_REVOKED } gp104_compute;
    struct task_struct *gp104_task;
#endif
    struct nv_rs_gp104_screen gp104_screen;
    /* Private host memory. Never mapped for DMA or exposed to clients. */
    void *gp104_backup;
    u64 gp104_generation;
    enum { IMAGE_EMPTY, IMAGE_SAVED, IMAGE_RETURNING, IMAGE_DONE, IMAGE_FAILED } gp104_state;
    struct mutex access;
    raw_spinlock_t timer_irq;
    raw_spinlock_t fifo_irq;
    raw_spinlock_t fifo_context_irq;
    raw_spinlock_t pmu_mutex_irq;
    raw_spinlock_t pmu_dmem_irq;
    struct kref refs;
    bool removed;
    bool suspend_dma_revoked;
    u64 suspend_dma_gen;
    struct nv_rs_pci *next_retained;
    bool retained_dma;
    bool dma_module_pin;
    bool devinit_dma_retained;
    bool removed_dma_drained;
    unsigned int dma_bits;
    unsigned int dma_users;
    bool dma_widen_warned;
    bool relaxed_ordering_changed;
    bool relaxed_ordering_was_enabled;
    bool relaxed_ordering_active;
    struct nv_rs_ro_pending *ro_pending_slot;
#ifndef NV_RS_PCI_HOST_FIXTURE
    struct task_struct *pm_resuming_task;
    struct task_struct *pm_resuming_rt_task;
#ifdef CONFIG_PM
    struct work_struct pm_runtime_err_work;
    struct mutex pm_runtime_err_lock;
    atomic_t pm_runtime_err_stopping;
    atomic_t pm_runtime_err_seq;
    atomic_t pm_runtime_err_done_seq;
    bool (*pm_runtime_err_can_retry)(struct pci_dev *pdev);
#endif
#endif
};
static int nv_rs_pci_quiesce_dma_locked(struct nv_rs_pci *p);

#if (!defined(NV_RS_PCI_HOST_FIXTURE) || defined(NV_RS_PCI_TEST_RELAXED_ORDERING)) && !defined(NV_RS_PCI_TEST_EDU)
/* Unbounded per-device deferred restore list. Each entry holds pci_dev_get(pdev)
 * so Linux cannot free or reuse the struct pci_dev address across hotplug while a
 * failed release-time RELAX_EN clear is still pending. Entries are preallocated
 * before mutating PCI_EXP_DEVCTL so release never loses restoration ownership. */
struct nv_rs_ro_pending {
    struct nv_rs_ro_pending *next;
    struct pci_dev *pdev;
};

static DEFINE_MUTEX(ro_pending_lock);
static struct nv_rs_ro_pending *ro_pending_head;

static void nv_rs_pci_ro_pending_drop(struct nv_rs_ro_pending *entry)
{
    if (!entry)
        return;
    if (entry->pdev)
        pci_dev_put(entry->pdev);
    kfree(entry);
}

static void nv_rs_pci_ro_pending_push(struct nv_rs_ro_pending *entry)
{
    struct nv_rs_ro_pending **pp;

    if (!entry || !entry->pdev) {
        kfree(entry);
        return;
    }
    mutex_lock(&ro_pending_lock);
    pp = &ro_pending_head;
    while (*pp) {
        struct nv_rs_ro_pending *cur = *pp;

        if (cur->pdev == entry->pdev) {
            mutex_unlock(&ro_pending_lock);
            nv_rs_pci_ro_pending_drop(entry);
            return;
        }
        if (pci_dev_is_disconnected(cur->pdev)) {
            *pp = cur->next;
            nv_rs_pci_ro_pending_drop(cur);
            continue;
        }
        pp = &cur->next;
    }
    entry->next = ro_pending_head;
    ro_pending_head = entry;
    mutex_unlock(&ro_pending_lock);
}

static struct nv_rs_ro_pending *nv_rs_pci_ro_pending_take(struct pci_dev *pdev)
{
    struct nv_rs_ro_pending **pp;
    struct nv_rs_ro_pending *found = NULL;

    if (!pdev)
        return NULL;
    mutex_lock(&ro_pending_lock);
    pp = &ro_pending_head;
    while (*pp) {
        struct nv_rs_ro_pending *cur = *pp;

        if (cur->pdev == pdev) {
            *pp = cur->next;
            cur->next = NULL;
            found = cur;
            continue;
        }
        if (pci_dev_is_disconnected(cur->pdev)) {
            *pp = cur->next;
            nv_rs_pci_ro_pending_drop(cur);
            continue;
        }
        pp = &cur->next;
    }
    mutex_unlock(&ro_pending_lock);
    return found;
}

static int nv_rs_pci_clear_relaxed_ordering_with_retry(struct pci_dev *pdev);

void nv_rs_pci_ro_exit(void)
{
    struct nv_rs_ro_pending *head;

    mutex_lock(&ro_pending_lock);
    head = ro_pending_head;
    ro_pending_head = NULL;
    mutex_unlock(&ro_pending_lock);
    while (head) {
        struct nv_rs_ro_pending *next = head->next;
        struct pci_dev *pdev = head->pdev;

        if (pdev) {
            device_lock(&pdev->dev);
            if (pdev->driver != NULL) {
                dev_warn(&pdev->dev,
                         "nvidia_rs: skipping unload PCI_EXP_DEVCTL_RELAX_EN restore because another driver owns device\n");
            } else if (!pci_is_pcie(pdev) || pci_dev_is_disconnected(pdev)) {
                dev_warn(&pdev->dev,
                         "nvidia_rs: skipping unload PCI_EXP_DEVCTL_RELAX_EN restore on disconnected/non-PCIe device\n");
            } else {
                int rc = nv_rs_pci_clear_relaxed_ordering_with_retry(pdev);
                if (rc == 0) {
                    dev_info(&pdev->dev,
                             "nvidia_rs: restored deferred PCI_EXP_DEVCTL_RELAX_EN on module unload\n");
                } else {
                    dev_warn(&pdev->dev,
                             "nvidia_rs: final unload PCI_EXP_DEVCTL_RELAX_EN restore failed (%d); dropping reference\n",
                             rc);
                }
            }
            device_unlock(&pdev->dev);
        }
        nv_rs_pci_ro_pending_drop(head);
        head = next;
    }
}

static int nv_rs_pci_clear_relaxed_ordering_with_retry(struct pci_dev *pdev)
{
    int rc = pcie_capability_clear_word(pdev, PCI_EXP_DEVCTL, PCI_EXP_DEVCTL_RELAX_EN);
    if (rc != 0)
        rc = pcie_capability_clear_word(pdev, PCI_EXP_DEVCTL, PCI_EXP_DEVCTL_RELAX_EN);
    return rc;
}

static bool nv_rs_pci_upstream_forbids_relaxed_ordering(struct pci_dev *pdev)
{
    struct pci_dev *cur = pdev;
    unsigned int depth = 0;

    while (cur) {
        if (cur->dev_flags & PCI_DEV_FLAGS_NO_RELAXED_ORDERING)
            return true;
        if (!cur->bus || !cur->bus->self || cur->bus->self == cur)
            return false;
        if (++depth >= 32u) {
            /* Conservative fail-closed: an unchecked ancestor past depth 32 could carry
             * PCI_DEV_FLAGS_NO_RELAXED_ORDERING; reject mode 1 while mode 2 still overrides. */
            return true;
        }
        cur = cur->bus->self;
    }
    return false;
}

static void nv_rs_pci_retry_pending_clear(struct pci_dev *pdev,
                                          struct nv_rs_ro_pending *pending)
{
    int rc;

    if (!pending)
        return;
    if (!pci_is_pcie(pdev) || pci_dev_is_disconnected(pdev)) {
        nv_rs_pci_ro_pending_drop(pending);
        return;
    }
    rc = nv_rs_pci_clear_relaxed_ordering_with_retry(pdev);
    if (rc != 0) {
        nv_rs_pci_ro_pending_push(pending);
        dev_warn(&pdev->dev,
                 "nvidia_rs: deferred PCI_EXP_DEVCTL_RELAX_EN restore still failed (%d)\n",
                 rc);
    } else {
        nv_rs_pci_ro_pending_drop(pending);
        dev_info(&pdev->dev,
                 "nvidia_rs: cleared stale PCI_EXP_DEVCTL_RELAX_EN from prior failed release\n");
    }
}

static void nv_rs_pci_configure_relaxed_ordering(struct nv_rs_pci *p)
{
    struct pci_dev *pdev = p->pdev;
    struct nv_rs_ro_pending *pending = nv_rs_pci_ro_pending_take(pdev);
    u16 devctl = 0;
    u16 readback = 0;
    int rc;

    if (enable_pcie_relaxed_ordering == 0 || enable_pcie_relaxed_ordering > 2u) {
        if (enable_pcie_relaxed_ordering > 2u) {
            dev_warn(&pdev->dev,
                     "nvidia_rs: ignoring unsupported PCIe Relaxed Ordering mode=%u (valid: 0..2)\n",
                     enable_pcie_relaxed_ordering);
        }
        if (pending)
            nv_rs_pci_retry_pending_clear(pdev, pending);
        return;
    }
    if (!pci_is_pcie(pdev)) {
        nv_rs_pci_ro_pending_drop(pending);
        dev_info(&pdev->dev,
                 "nvidia_rs: PCIe Relaxed Ordering requested (mode=%u) on non-PCIe device; skipping\n",
                 enable_pcie_relaxed_ordering);
        return;
    }
    if (enable_pcie_relaxed_ordering != 2u &&
        nv_rs_pci_upstream_forbids_relaxed_ordering(pdev)) {
        dev_warn(&pdev->dev,
                 "nvidia_rs: PCIe Relaxed Ordering skipped (PCI_DEV_FLAGS_NO_RELAXED_ORDERING quirk; set NVreg_EnablePCIERelaxedOrderingMode=2 to override)\n");
        if (pending)
            nv_rs_pci_retry_pending_clear(pdev, pending);
        return;
    }
    rc = pcie_capability_read_word(pdev, PCI_EXP_DEVCTL, &devctl);
    if (rc != 0 || devctl == 0xffffu) {
        if (pending)
            nv_rs_pci_ro_pending_push(pending);
        dev_warn(&pdev->dev,
                 "nvidia_rs: failed to read PCI_EXP_DEVCTL for Relaxed Ordering (%d, devctl=0x%04x)\n",
                 rc, devctl);
        return;
    }
    if (devctl & PCI_EXP_DEVCTL_RELAX_EN) {
        if (pending) {
            /* Bit remained set from our own earlier failed release clear, not firmware.
             * Release the pending-list pci_dev ref (lease already holds one) and retain
             * the preallocated node for this lease's release path. */
            pci_dev_put(pending->pdev);
            pending->pdev = NULL;
            pending->next = NULL;
            p->ro_pending_slot = pending;
            p->relaxed_ordering_changed = true;
            p->relaxed_ordering_was_enabled = false;
            p->relaxed_ordering_active = true;
            dev_info(&pdev->dev,
                     "nvidia_rs: retaining restoration ownership of stale PCIe Relaxed Ordering bit (mode=%u)\n",
                     enable_pcie_relaxed_ordering);
        } else {
            p->relaxed_ordering_was_enabled = true;
            p->relaxed_ordering_active = true;
            dev_info(&pdev->dev,
                     "nvidia_rs: PCIe Relaxed Ordering already enabled in DEVCTL (mode=%u)\n",
                     enable_pcie_relaxed_ordering);
        }
        return;
    }
    if (pending) {
        pci_dev_put(pending->pdev);
        pending->pdev = NULL;
        pending->next = NULL;
    } else {
        pending = kzalloc(sizeof(*pending), GFP_KERNEL);
        if (!pending) {
            dev_warn(&pdev->dev,
                     "nvidia_rs: failed to reserve PCIe Relaxed Ordering recovery slot; skipping\n");
            return;
        }
    }
    rc = pcie_capability_set_word(pdev, PCI_EXP_DEVCTL, PCI_EXP_DEVCTL_RELAX_EN);
    if (rc != 0) {
        kfree(pending);
        dev_warn(&pdev->dev,
                 "nvidia_rs: failed to set PCI_EXP_DEVCTL_RELAX_EN (%d)\n",
                 rc);
        return;
    }
    rc = pcie_capability_read_word(pdev, PCI_EXP_DEVCTL, &readback);
    if (rc != 0 || readback == 0xffffu) {
        /* Set succeeded but readback failed or returned all-ones: retain restoration
         * responsibility so release still clears RELAX_EN if config access recovers,
         * without claiming confirmed active. */
        p->ro_pending_slot = pending;
        p->relaxed_ordering_changed = true;
        p->relaxed_ordering_was_enabled = false;
        dev_warn(&pdev->dev,
                 "nvidia_rs: PCI_EXP_DEVCTL_RELAX_EN set succeeded but verification read failed (%d, devctl=0x%04x); will restore on release\n",
                 rc, readback);
        return;
    }
    if (readback & PCI_EXP_DEVCTL_RELAX_EN) {
        p->ro_pending_slot = pending;
        p->relaxed_ordering_changed = true;
        p->relaxed_ordering_was_enabled = false;
        p->relaxed_ordering_active = true;
        dev_info(&pdev->dev,
                 "nvidia_rs: enabled PCIe Relaxed Ordering in DEVCTL (mode=%u)\n",
                 enable_pcie_relaxed_ordering);
    } else {
        kfree(pending);
        dev_warn(&pdev->dev,
                 "nvidia_rs: PCI_EXP_DEVCTL_RELAX_EN readback did not stick (devctl=0x%04x)\n",
                 readback);
    }
}

static void nv_rs_pci_restore_relaxed_ordering(struct nv_rs_pci *p)
{
    struct nv_rs_ro_pending *slot = p->ro_pending_slot;
    int rc;

    p->ro_pending_slot = NULL;
    if (!p->relaxed_ordering_changed) {
        kfree(slot);
        return;
    }
    if (!pci_dev_is_disconnected(p->pdev) && !p->relaxed_ordering_was_enabled) {
        rc = nv_rs_pci_clear_relaxed_ordering_with_retry(p->pdev);
        if (rc != 0) {
            if (slot) {
                slot->pdev = pci_dev_get(p->pdev);
                nv_rs_pci_ro_pending_push(slot);
                slot = NULL;
            }
            dev_warn(&p->pdev->dev,
                     "nvidia_rs: failed to restore PCI_EXP_DEVCTL_RELAX_EN on release (%d); deferred to next open\n",
                     rc);
        } else {
            nv_rs_pci_ro_pending_drop(nv_rs_pci_ro_pending_take(p->pdev));
        }
    }
    kfree(slot);
    p->relaxed_ordering_changed = false;
    p->relaxed_ordering_active = false;
}

bool nv_rs_pci_relaxed_ordering_active(struct nv_rs_pci *p)
{
    return p != NULL && p->relaxed_ordering_active;
}
#else
static void nv_rs_pci_configure_relaxed_ordering(struct nv_rs_pci *p) { (void)p; }
static void nv_rs_pci_restore_relaxed_ordering(struct nv_rs_pci *p) { (void)p; }
bool nv_rs_pci_relaxed_ordering_active(struct nv_rs_pci *p) { (void)p; return false; }
void nv_rs_pci_ro_exit(void) {}
#endif

/* Track the old lease until its BAR0 claim is released. */
static DEFINE_MUTEX(retained_lock);
static struct nv_rs_pci *retained_pci;

static void nv_rs_pci_track_retained_dma_locked(struct nv_rs_pci *p)
{
    if (p->retained_dma)
        return;
    p->retained_dma = true;
    mutex_lock(&retained_lock);
    p->next_retained = retained_pci;
    retained_pci = p;
    mutex_unlock(&retained_lock);
}

static void nv_rs_pci_release(struct kref *ref)
{
    struct nv_rs_pci *p = container_of(ref, struct nv_rs_pci, refs);
    bool pinned = p->dma_module_pin;
    /* Retained DMA was drained or disconnected. A new driver may own MASTER. */
    if (!p->gp104_pending_enable && !p->removed_dma_drained && !pci_dev_is_disconnected(p->pdev))
        pci_clear_master(p->pdev);
    if (p->bar2) pci_iounmap(p->pdev, p->bar2);
    if (p->bar1_wc) iounmap(p->bar1_wc);
    if (p->bar1) pci_iounmap(p->pdev, p->bar1);
    pci_iounmap(p->pdev, p->bar0);
#ifdef NV_RS_GP104_PCI
    if (p->gp104_backup) {
        memzero_explicit(p->gp104_backup, p->gp104_screen.resource_bytes);
        vfree(p->gp104_backup);
    }
    if (p->gp104_fb_size[1])
        release_mem_region(p->gp104_fb_start[1], p->gp104_fb_size[1]);
    if (p->gp104_fb_size[0])
        release_mem_region(p->gp104_fb_start[0], p->gp104_fb_size[0]);
#endif
    nv_rs_pci_restore_relaxed_ordering(p);
    if (!p->gp104_pending_enable)
        pci_disable_device(p->pdev);
    pci_release_region(p->pdev, 0);
#ifdef NV_RS_GP104_PCI
    if (p->gp104_ticket)
        pm_runtime_put_noidle(&p->pdev->dev);
#endif
    if (p->retained_dma) {
        struct nv_rs_pci **link;
        mutex_lock(&retained_lock);
        for (link = &retained_pci; *link; link = &(*link)->next_retained) {
            if (*link == p) {
                *link = p->next_retained;
                break;
            }
        }
        mutex_unlock(&retained_lock);
        dev_info(&p->pdev->dev, "%s DMA cleanup complete; BAR0 released\n",
                 p->devinit_dma_retained ? "Devinit" : "Retained");
    }
    pci_dev_put(p->pdev);
    kfree(p);
    if (pinned)
        module_put(THIS_MODULE);
}
bool nv_rs_pci_get(struct nv_rs_pci *p)
{
    return p && kref_get_unless_zero(&p->refs);
}
void nv_rs_pci_put(struct nv_rs_pci *p)
{
    if (p) kref_put(&p->refs, nv_rs_pci_release);
}
struct device *nv_rs_pci_device(struct nv_rs_pci *p)
{
    return p ? &p->pdev->dev : NULL;
}
void *nv_rs_pci_pdev(struct nv_rs_pci *p)
{
    return p ? (void *)p->pdev : NULL;
}
bool nv_rs_pci_is_removed(struct nv_rs_pci *p)
{
    return !p || READ_ONCE(p->removed) || pci_dev_is_disconnected(p->pdev);
}

static bool gp104_restricted(struct nv_rs_pci *p)
{
    return p->gp104_ticket || p->gp104_runtime;
}

/* Dedicated leases admit checked process-context I/O only. No raw
 * mapping export, aperture aliases, bulk/IRQ or DMA publication path. */
static bool pci_direct_io_unavailable(struct nv_rs_pci *p)
{
    return nv_rs_pci_is_removed(p) || gp104_restricted(p);
}

int nv_rs_pci_bar0_info(struct nv_rs_pci *p,u64 *mapped,u64 *physical,u64 *bytes)
{
    if (!p || !mapped || !physical || !bytes) return -EINVAL;
    if (pci_direct_io_unavailable(p)) return -ENODEV;
    /* Do not pair a stale CPU mapping with freshly rebased Linux metadata. */
    if (!p->bar0 || p->bar0_physical != pci_resource_start(p->pdev, 0) ||
        p->length != pci_resource_len(p->pdev, 0)) return -EIO;
    *mapped=(u64)(unsigned long)p->bar0;
    *physical=p->bar0_physical;
    *bytes=p->length;
    return 0;
}
#if defined(CONFIG_PM) || defined(NV_RS_PCI_HOST_FIXTURE)
enum nv_rs_pm_disabled_action {
    NV_RS_PM_DISABLED_NORESUME = 0,
    NV_RS_PM_DISABLED_RETRY = 1,
    NV_RS_PM_DISABLED_EAGAIN = -EAGAIN,
    NV_RS_PM_DISABLED_ENODEV = -ENODEV,
};

static inline int nv_rs_pci_pm_runtime_disabled_action(bool recovery_in_flight,
                                                       bool retried,
                                                       bool stopping)
{
    if (recovery_in_flight)
        return retried ? NV_RS_PM_DISABLED_EAGAIN : NV_RS_PM_DISABLED_RETRY;
    if (stopping)
        return NV_RS_PM_DISABLED_ENODEV;
    return NV_RS_PM_DISABLED_NORESUME;
}
#endif
#ifndef NV_RS_PCI_HOST_FIXTURE
bool nv_rs_pci_is_suspended(struct nv_rs_pci *p)
{
    if (nv_rs_pci_is_removed(p))
        return true;
    return READ_ONCE(p->pdev->current_state) != PCI_D0 ||
           !pci_is_enabled(p->pdev);
}

void nv_rs_pci_pm_resume_enter(struct nv_rs_pci *p)
{
    if (!p)
        return;
    smp_store_release(&p->pm_resuming_rt_task, NULL);
    smp_store_release(&p->pm_resuming_task, current);
}

void nv_rs_pci_pm_resume_leave(struct nv_rs_pci *p)
{
    if (!p)
        return;
    smp_store_release(&p->pm_resuming_rt_task, NULL);
    smp_store_release(&p->pm_resuming_task, NULL);
}

bool nv_rs_pci_is_pm_resuming_current(struct nv_rs_pci *p)
{
    return p && smp_load_acquire(&p->pm_resuming_task) == current;
}

bool nv_rs_pci_is_pm_resume_caller(struct nv_rs_pci *p)
{
    if (!p)
        return false;
    return smp_load_acquire(&p->pm_resuming_task) == current ||
           smp_load_acquire(&p->pm_resuming_rt_task) == current;
}

void nv_rs_pci_pm_resume_set_rt_task(struct nv_rs_pci *p, struct task_struct *task)
{
    if (!p)
        return;
    smp_store_release(&p->pm_resuming_rt_task, task);
}

#ifdef CONFIG_PM
static bool nv_rs_pci_pm_runtime_err_pending(struct nv_rs_pci *p)
{
    return !atomic_read(&p->pm_runtime_err_stopping) &&
           atomic_read(&p->pm_runtime_err_seq) !=
               atomic_read(&p->pm_runtime_err_done_seq);
}

static void nv_rs_pci_pm_runtime_err_work_fn(struct work_struct *work)
{
    struct nv_rs_pci *p =
        container_of(work, struct nv_rs_pci, pm_runtime_err_work);
    struct device *dev = &p->pdev->dev;
    bool (*can_retry)(struct pci_dev *);

    mutex_lock(&p->pm_runtime_err_lock);
    while (!atomic_read(&p->pm_runtime_err_stopping) &&
           !nv_rs_pci_is_removed(p)) {
        int target = atomic_read(&p->pm_runtime_err_seq);
        if (target == atomic_read(&p->pm_runtime_err_done_seq))
            break;
        /* Wait until nv_rs_pmops_runtime_resume() has returned and the PM core
         * has recorded dev->power.runtime_error, then clear runtime_error while
         * keeping RPM_SUSPENDED so the next runtime resume retries — even if the
         * device refused D3hot and remained in D0 with Bus Master cleared and
         * PCI disabled. */
        pm_runtime_disable(dev);
        can_retry = READ_ONCE(p->pm_runtime_err_can_retry);
        if (!atomic_read(&p->pm_runtime_err_stopping) &&
            !nv_rs_pci_is_removed(p) &&
            (!can_retry || can_retry(p->pdev))) {
            int err = pm_runtime_set_suspended(dev);
            if (err)
                dev_warn(dev,
                         "failed to clear runtime PM error state (%d)\n",
                         err);
        }
        pm_runtime_enable(dev);
        /* Publish completion of `target` only after pm_runtime_enable() finishes
         * so concurrent nv_rs_pci_power_get() callers flush this worker rather
         * than observing the temporary pm_runtime_disable() window. */
        smp_mb__before_atomic();
        atomic_set(&p->pm_runtime_err_done_seq, target);
    }
    mutex_unlock(&p->pm_runtime_err_lock);
}

void nv_rs_pci_pm_runtime_err_schedule(struct nv_rs_pci *p,
                                       bool (*can_retry)(struct pci_dev *pdev))
{
    if (!p || atomic_read(&p->pm_runtime_err_stopping) || nv_rs_pci_is_removed(p))
        return;
    WRITE_ONCE(p->pm_runtime_err_can_retry, can_retry);
    smp_wmb();
    atomic_inc(&p->pm_runtime_err_seq);
    smp_mb__after_atomic();
    if (atomic_read(&p->pm_runtime_err_stopping) || nv_rs_pci_is_removed(p))
        return;
    schedule_work(&p->pm_runtime_err_work);
}

void nv_rs_pci_pm_runtime_err_flush(struct nv_rs_pci *p)
{
    if (!p)
        return;
    flush_work(&p->pm_runtime_err_work);
}

void nv_rs_pci_pm_runtime_err_stop(struct nv_rs_pci *p)
{
    if (!p)
        return;
    mutex_lock(&p->pm_runtime_err_lock);
    atomic_set(&p->pm_runtime_err_stopping, 1);
    mutex_unlock(&p->pm_runtime_err_lock);
    cancel_work_sync(&p->pm_runtime_err_work);
}
#else
void nv_rs_pci_pm_runtime_err_schedule(struct nv_rs_pci *p,
                                       bool (*can_retry)(struct pci_dev *pdev))
{
    (void)p;
    (void)can_retry;
}

void nv_rs_pci_pm_runtime_err_flush(struct nv_rs_pci *p)
{
    (void)p;
}

void nv_rs_pci_pm_runtime_err_stop(struct nv_rs_pci *p)
{
    (void)p;
}
#endif

/* Temporary access reference for a sleepable adapter operation. The caller
 * pins this PCI owner and drains its operation before removal. A PCI resume
 * may sleep, so it runs outside the BAR-access mutex. Only the active PM/RTD3
 * resume task (or the runtime kthread it synchronously spawns while waiting on
 * `runtime_ready`) may take the non-blocking refcount bypass; every concurrent
 * caller waits in `pm_runtime_resume_and_get()` until resume finishes. */
int nv_rs_pci_power_get(struct nv_rs_pci *p)
{
    struct device *dev;
    int error = 0;

    if (nv_rs_pci_is_removed(p))
        return -ENODEV;
    dev = &p->pdev->dev;
    if (!nv_rs_pci_is_pm_resume_caller(p)) {
#ifdef CONFIG_PM
        bool retried = false;

retry_power_get:
        {
            int err_seq = atomic_read(&p->pm_runtime_err_seq);
            int done_seq;

            if (nv_rs_pci_pm_runtime_err_pending(p))
                flush_work(&p->pm_runtime_err_work);
            done_seq = atomic_read(&p->pm_runtime_err_done_seq);
            smp_rmb();
            if (pm_runtime_enabled(dev)) {
                error = pm_runtime_resume_and_get(dev);
                if (error) {
                    if (!retried &&
                        (error == -EACCES || error == -EINVAL) &&
                        (nv_rs_pci_pm_runtime_err_pending(p) ||
                         atomic_read(&p->pm_runtime_err_seq) != err_seq)) {
                        retried = true;
                        goto retry_power_get;
                    }
                    return error;
                }
            } else {
                bool recovery_in_flight;
                int action;

                smp_rmb();
                recovery_in_flight =
                    nv_rs_pci_pm_runtime_err_pending(p) ||
                    atomic_read(&p->pm_runtime_err_seq) != err_seq ||
                    atomic_read(&p->pm_runtime_err_done_seq) != done_seq;
                action = nv_rs_pci_pm_runtime_disabled_action(
                    recovery_in_flight, retried,
                    atomic_read(&p->pm_runtime_err_stopping) != 0);
                if (action == NV_RS_PM_DISABLED_RETRY) {
                    retried = true;
                    goto retry_power_get;
                }
                if (action < 0)
                    return action;
                pm_runtime_get_noresume(dev);
            }
        }
#else
        if (pm_runtime_enabled(dev)) {
            error = pm_runtime_resume_and_get(dev);
            if (error)
                return error;
        } else {
            pm_runtime_get_noresume(dev);
        }
#endif
    } else {
        pm_runtime_get_noresume(dev);
    }

    mutex_lock(&p->access);
    if (nv_rs_pci_is_removed(p))
        error = -ENODEV;
    else if (READ_ONCE(p->pdev->current_state) != PCI_D0 || !pci_is_enabled(p->pdev))
        error = -EIO;
    mutex_unlock(&p->access);

    if (error)
        pm_runtime_put_noidle(dev);
    return error;
}

void nv_rs_pci_power_put(struct nv_rs_pci *p)
{
    /* A synchronous operation must not invoke an idle callback while it holds
     * the GPU operation mutex. The lifecycle owner controls idle scheduling. */
    pm_runtime_put_noidle(&p->pdev->dev);
}
#endif

#ifdef NV_RS_GP104_PCI
#ifndef NV_RS_PCI_HOST_FIXTURE
/* This grant needs synchronous IOTLB invalidation. An identity domain,
 * DMA-FQ, a switch of domain or a forced bounce cannot qualify. */
static bool gp104_dma_strict(struct nv_rs_pci *p)
{
#if IS_ENABLED(CONFIG_IOMMU_API)
    struct device *dev = &p->pdev->dev;
    struct iommu_domain *domain = iommu_get_domain_for_dev(dev);

    return pci_is_pcie(p->pdev) && domain && domain->type == IOMMU_DOMAIN_DMA &&
           (!p->gp104_dma_domain || p->gp104_dma_domain == domain) &&
           !is_swiotlb_force_bounce(dev);
#else
    (void)p;
    return false;
#endif
}

/* Also used on revocation. A failed drain leaves the active latch set
 * and the LinuxDma context loaned. No release from the PCI destructor. */
static int gp104_dma_stop_locked(struct nv_rs_pci *p)
{
    unsigned int poll;
    u32 sample;

    /* Revocation also calls this routine. Never restart the client drain
     * after a failed sample or timeout. Keep the active latch on failure. */
    if (p->gp104_client_gr) {
        if (p->gp104_client_phase == GP104_CLIENT_STOPPING)
            return -ESTALE;
        p->gp104_client_phase = GP104_CLIENT_STOPPING;
    }
    pci_clear_master(p->pdev);
    for (poll = 0; poll < 500; poll++) {
        if (nv_rs_dma_pci_sample(p->pdev, &sample) || (sample & PCI_COMMAND_MASTER))
            return -EIO;
        if (gp104_dma_parked(sample)) {
            dma_rmb();
            p->gp104_dma_master_active = false;
            return 0;
        }
        udelay(100);
    }
    return -EBUSY;
}
#endif

/* Serialized by access, before physical removal or any PM/AER transition.
 * The owner retains the pins on uncertainty. Never strand config waiters. */
static void gp104_compute_finish_locked(struct nv_rs_pci *p, bool retired)
{
    if (p->gp104_compute == COMPUTE_DONE)
        return;
    p->gp104_put_ticket = 0;
    p->gp104_task = NULL;
#ifndef NV_RS_PCI_HOST_FIXTURE
    if (p->gp104_dma_master_active)
        (void)gp104_dma_stop_locked(p);
#endif
    if (p->gp104_compute == COMPUTE_HELD)
        pci_cfg_access_unlock(p->pdev);
    p->gp104_compute = retired ? COMPUTE_DONE : COMPUTE_REVOKED;
}

void nv_rs_pci_gp104_compute_revoke(struct nv_rs_pci *p)
{
    if (p && p->gp104_ticket) {
        mutex_lock(&p->access);
        gp104_compute_finish_locked(p, false);
        mutex_unlock(&p->access);
    }
}

int nv_rs_pci_gp104_compute_retired(struct nv_rs_pci *p)
{
    int error = 0;

    if (!p || !p->gp104_ticket)
        return -EINVAL;
    mutex_lock(&p->access);
    /* A disconnected function alone is no proof of registry retirement.
     * owner_remove marks the PCI lease only after unpublishing the key. */
    if (!p->removed)
        error = -EBUSY;
    else if (p->gp104_compute != COMPUTE_DONE || p->dma_users || kref_read(&p->refs) != 1 ||
             pci_dev_is_disconnected(p->pdev) || pci_channel_offline(p->pdev))
        error = -ESTALE;
    mutex_unlock(&p->access);
    return error;
}
#endif

void nv_rs_pci_mark_removed(struct nv_rs_pci *p)
{
    if (!p) return;
    mutex_lock(&p->access);
    WRITE_ONCE(p->removed, true);
#ifdef NV_RS_GP104_PCI
    if (p->gp104_ticket)
        gp104_compute_finish_locked(p, false);
#endif
    /* Record quiescence while this binding still owns the function. */
    if (p->retained_dma && !p->removed_dma_drained && !pci_dev_is_disconnected(p->pdev)) {
        int error = nv_rs_pci_quiesce_dma_locked(p);
        WRITE_ONCE(p->removed_dma_drained, !error);
        if (error)
            dev_warn(&p->pdev->dev, "Retained DMA drain failed during removal (%d); this PCI function remains pinned, and unbind alone did not drain DMA\n", error);
    }
    mutex_unlock(&p->access);
#ifndef NV_RS_PCI_HOST_FIXTURE
    nv_rs_pci_pm_runtime_err_stop(p);
#endif
}
/* Probe holds the device lock and the PCI core has resumed the function.
 * Give an earlier binding its drain opportunity before taking BAR0 or
 * changing the device's resources. Its worker still owns DMA teardown. */
static int nv_rs_pci_recover_retained(struct pci_dev *pdev, bool recover)
{
    struct nv_rs_pci *old;
    int error = 0;

    mutex_lock(&retained_lock);
    for (old = retained_pci; old; old = old->next_retained) {
        if (old->pdev == pdev) {
            if (!recover) {
                mutex_unlock(&retained_lock);
                return -EBUSY;
            }
            if (!nv_rs_pci_get(old)) {
                mutex_unlock(&retained_lock);
                return -EAGAIN;
            }
            break;
        }
    }
    mutex_unlock(&retained_lock);
    if (!old)
        return 0;

    mutex_lock(&old->access);
    if (!old->removed)
        error = -EBUSY;
    else if (!old->removed_dma_drained && !pci_dev_is_disconnected(pdev)) {
        error = nv_rs_pci_quiesce_dma_locked(old);
        if (!error)
            WRITE_ONCE(old->removed_dma_drained, true);
    }
    mutex_unlock(&old->access);
    nv_rs_pci_put(old);
    return error ? error : -EAGAIN;
}
/* Called under access or during unpublished construction. Once the BAR
 * changes, a later match must not revive the original mapping. */
static bool gp104_bar0_current(struct nv_rs_pci *p)
{
    struct pci_dev *pdev = p->pdev;

    if (!p->gp104_exclusive_bar0)
        return true;
    if (pci_resource_start(pdev, 0) != p->gp104_exclusive_bar0 ||
        pci_resource_len(pdev, 0) != p->length ||
        (pci_resource_flags(pdev, 0) & (IORESOURCE_MEM | IORESOURCE_UNSET)) != IORESOURCE_MEM)
        p->gp104_bar0_lost = true;
    return !p->gp104_bar0_lost;
}

static bool nv_rs_pci_bound(struct pci_dev *pdev)
{
    return pdev && pdev->driver && !strcmp(pdev->driver->name, "nvidia_rs");
}

enum nv_rs_pci_profile {
    NV_RS_NORMAL, NV_RS_GP104_OBSERVE, NV_RS_GP104_COMPUTE, NV_RS_GP104_RUNTIME
};

static int nv_rs_pci_prepare_dma(struct nv_rs_pci *p)
{
    /* Matches original probe's conservative initial addressability. A chip/HAL
     * must request a proven wider mask before wider DMA addresses are used. */
    int error = dma_set_mask_and_coherent(&p->pdev->dev, DMA_BIT_MASK(32));

    if (error)
        return error;
    p->dma_bits = 32;
    /* As in 620.73.04 nv-pci.c:1277, allow full-length DMA segments. */
    dma_set_max_seg_size(&p->pdev->dev, U32_MAX);
    return 0;
}

static int nv_rs_pci_open_mode(struct pci_dev *pdev, struct nv_rs_pci **out,
                               enum nv_rs_pci_profile profile)
{
    bool exclusive = profile != NV_RS_NORMAL;
    bool transfer = profile == NV_RS_GP104_COMPUTE || profile == NV_RS_GP104_RUNTIME;
    struct nv_rs_pci *p;
    int error;
    if (!out) return -EINVAL;
    *out = NULL;
    /* Refuse to steal hardware from another driver or open unclaimed BARs. */
    if (!nv_rs_pci_bound(pdev))
        return -EPERM;
#ifdef NV_RS_PCI_TEST_EDU
    /* Guest-test build only. Production never admits this emulated device. */
    if (pdev->vendor != 0x1234 || pdev->device != 0x11e8) return -ENODEV;
#else
    if (pdev->vendor != 0x10de || (pdev->class >> 16) != PCI_BASE_CLASS_DISPLAY ||
        (((pdev->class >> 8) & 0xff) != 0 && ((pdev->class >> 8) & 0xff) != 2))
        return -ENODEV;
#endif
    /* A compute handover never drains another owner's retained DMA. */
    error = nv_rs_pci_recover_retained(pdev, !transfer);
    if (error) return error;
    if (!(pci_resource_flags(pdev, 0) & IORESOURCE_MEM) ||
        !pci_resource_start(pdev, 0) || pci_resource_len(pdev, 0) < 0xa04)
        return -ENXIO;
#ifdef NV_RS_GP104_PCI
    /* Unlock Resizable BAR1 automatically (enabled by default, no GeForce/product-tier gate).
     * Mirrors Linux PCI ReBAR expansion before pci_enable_device_mem() / BAR1 mapping,
     * but refuses to disable PCI_COMMAND_MEMORY or release BAR1 when the GPU is the primary
     * boot display device or a child resource (e.g. simpledrm/efifb framebuffer) claims BAR1/BAR3. */
    if (enable_resizable_bar) {
        bool skip_rebar = false;
        bool sriov_layout_err = false;
#if !defined(NV_RS_PCI_HOST_FIXTURE)
        int reveal_target = nv_rs_sriov_is_verified_reveal_target(pdev);

        skip_rebar = pdev->is_physfn || reveal_target > 0;
#ifdef CONFIG_PCI_ATS
        if (pdev->sriov != NULL)
            skip_rebar = true;
#endif
        if (!skip_rebar && reveal_target < 0) {
            sriov_layout_err = true;
            dev_warn(&pdev->dev,
                     "nvidia_rs: failed to read GA10x SR-IOV capability layout (%d); skipping BAR1 ReBAR expansion\n",
                     reveal_target);
        }
#endif
        if (sriov_layout_err) {
            /* Layout verification failed transiently on a matched GA10x target;
             * avoid growing BAR1 into bridge window space that VF BARs may need. */
        } else if (skip_rebar) {
#if !defined(NV_RS_PCI_HOST_FIXTURE)
            const int bar1 = nv_rs_pci_bar_index(pdev, 1);
            const int bar3 = nv_rs_pci_bar_index(pdev, 2);
            const int target_bar1_size = 8; /* 256 MiB (1 MiB << 8) */
            bool had_bar1 = nv_rs_pci_bar_is_assigned(pdev, bar1);
            resource_size_t bar1_len = had_bar1 ? pci_resource_len(pdev, bar1) : 0;
            int old_size = bar1_len ? pci_rebar_bytes_to_size(bar1_len) : -1;
            u64 possible_sizes = bar1_len ? pci_rebar_get_possible_sizes(pdev, bar1) : 0;
            bool target_supported = (possible_sizes & BIT_ULL(target_bar1_size)) != 0;
            struct pci_host_bridge *host = pci_find_host_bridge(pdev->bus);
            bool active_vfs = false;

#ifdef CONFIG_PCI_IOV
            if (pdev->is_physfn && pci_num_vf(pdev) > 0)
                active_vfs = true;
#endif
            if (active_vfs) {
                pr_info("nvidia_rs: %s: PF has enabled VFs on rebind; preserving existing PCI BAR/bridge layout\n",
                        pci_name(pdev));
            } else {
#ifdef CONFIG_PCI_IOV
                struct nv_rs_vf_bar_snap vf_snaps[PCI_SRIOV_NUM_BARS];
                bool any_vf_populated = nv_rs_pci_capture_vf_bar_snaps(pdev, vf_snaps);
                bool vf_bars_assigned = any_vf_populated;
                int vf_idx;

                /* Firmware that already placed every VF BAR beside a large BAR1 leaves
                 * nothing for a shrink to free, and the shrink costs the peer BAR1 window. */
                for (vf_idx = 0; vf_idx < PCI_SRIOV_NUM_BARS; vf_idx++)
                    if (vf_snaps[vf_idx].populated &&
                        !nv_rs_pci_bar_is_assigned(pdev, PCI_IOV_RESOURCES + vf_idx))
                        vf_bars_assigned = false;
#else
                const bool vf_bars_assigned = false;
#endif
                pr_info("nvidia_rs: %s: skipping BAR1 ReBAR expansion on SR-IOV PF/target device to preserve VF BAR1/BAR3 bridge windows\n",
                        pci_name(pdev));

                if (vf_bars_assigned) {
                    dev_info(&pdev->dev,
                             "nvidia_rs: SR-IOV VF BARs already assigned; keeping firmware BAR1 size\n");
                } else if (had_bar1 &&
                    old_size > target_bar1_size &&
                    target_supported &&
                    (!host || !host->preserve_config)) {
                    if (nv_rs_pci_is_primary_display(pdev) ||
                        pdev->resource[bar1].child != NULL ||
                        pdev->resource[bar3].child != NULL) {
                        dev_info(&pdev->dev,
                                 "nvdriver: skipping SR-IOV BAR1 shrink on active primary/framebuffer GPU\n");
                    } else {
                        u16 cmd = 0;
                        int r;
                        struct resource orig_bar1 = pdev->resource[bar1];
                        struct resource orig_bar3 = pdev->resource[bar3];
                        bool release_bar3 = nv_rs_pci_bar_is_assigned(pdev, bar3);
                        bool resized = false;
                        bool bars_ok;

                        if (pci_read_config_word(pdev, PCI_COMMAND, &cmd) != PCIBIOS_SUCCESSFUL) {
                            dev_warn(&pdev->dev,
                                     "nvidia_rs: failed to read PCI_COMMAND; skipping SR-IOV BAR1 shrink\n");
                        } else if (pci_write_config_word(pdev, PCI_COMMAND,
                                                         cmd & ~PCI_COMMAND_MEMORY) != PCIBIOS_SUCCESSFUL) {
                            dev_warn(&pdev->dev,
                                     "nvidia_rs: failed to disable PCI_COMMAND_MEMORY; skipping SR-IOV BAR1 shrink\n");
                        } else {
                            pci_release_resource(pdev, bar1);
                            if (release_bar3)
                                pci_release_resource(pdev, bar3);
#if defined(NV_RS_PCI_RESIZE_EXCLUDE_BARS) || LINUX_VERSION_CODE >= KERNEL_VERSION(6, 19, 0)
                            r = pci_resize_resource(pdev, bar1, target_bar1_size, 0);
#else
                            r = pci_resize_resource(pdev, bar1, target_bar1_size);
#endif
                            if (r == 0)
                                resized = true;
                            /* Reassign only this PF's moved BARs so sibling devices and
                             * unassigned VF BARs are not disturbed during shrink; restore
                             * any VF BAR metadata that pci_resize_resource() may have cleared. */
                            nv_rs_pci_reassign_moved_bars(pdev, bar1, bar3, release_bar3);
#ifdef CONFIG_PCI_IOV
                            nv_rs_pci_restore_cleared_vf_bars(pdev, vf_snaps);
#endif
                            bars_ok = nv_rs_pci_bar_is_assigned(pdev, 0) &&
                                      nv_rs_pci_bar_is_assigned(pdev, bar1) &&
                                      (!release_bar3 || nv_rs_pci_bar_is_assigned(pdev, bar3));
                            if (!bars_ok) {
                                /* Linux 6.18+ can zero a BAR's flags on failed assignment;
                                 * restore saved resource metadata before rollback reassignment. */
                                if (release_bar3)
                                    nv_rs_pci_restore_cleared_bar_metadata(pdev, bar3, &orig_bar3);
                                if (resized) {
                                    int restore_rc;
#if !defined(NV_RS_PCI_RESIZE_EXCLUDE_BARS) && LINUX_VERSION_CODE < KERNEL_VERSION(6, 19, 0)
                                    /* The 3-argument pci_resize_resource() returns -EBUSY if
                                     * BAR1 is currently assigned; release moved BARs first. */
                                    if (pdev->resource[bar1].parent != NULL)
                                        pci_release_resource(pdev, bar1);
                                    if (release_bar3 && pdev->resource[bar3].parent != NULL)
                                        pci_release_resource(pdev, bar3);
#endif
                                    nv_rs_pci_restore_cleared_bar_metadata(pdev, bar1, &orig_bar1);
#if defined(NV_RS_PCI_RESIZE_EXCLUDE_BARS) || LINUX_VERSION_CODE >= KERNEL_VERSION(6, 19, 0)
                                    restore_rc = pci_resize_resource(pdev, bar1, old_size, 0);
#else
                                    restore_rc = pci_resize_resource(pdev, bar1, old_size);
#endif
                                    if (restore_rc != 0)
                                        dev_warn(&pdev->dev,
                                                 "nvidia_rs: failed to restore original BAR1 size (%d)\n",
                                                 restore_rc);
                                    nv_rs_pci_restore_cleared_bar_metadata(pdev, bar1, &orig_bar1);
                                    if (release_bar3)
                                        nv_rs_pci_restore_cleared_bar_metadata(pdev, bar3, &orig_bar3);
                                } else {
                                    nv_rs_pci_restore_cleared_bar_metadata(pdev, bar1, &orig_bar1);
                                }
                                nv_rs_pci_reassign_moved_bars(pdev, bar1, bar3, release_bar3);
#ifdef CONFIG_PCI_IOV
                                nv_rs_pci_restore_cleared_vf_bars(pdev, vf_snaps);
#endif
                                bars_ok = nv_rs_pci_bar_is_assigned(pdev, 0) &&
                                          nv_rs_pci_bar_is_assigned(pdev, bar1) &&
                                          (!release_bar3 || nv_rs_pci_bar_is_assigned(pdev, bar3));
                            }
                            if (!bars_ok) {
                                dev_err(&pdev->dev,
                                        "nvidia_rs: required PF BAR remained unassigned after SR-IOV BAR1 shrink recovery (rc=%d); failing probe\n",
                                        r);
                                return -ENOSPC;
                            }
                            if (pci_write_config_word(pdev, PCI_COMMAND, cmd) != PCIBIOS_SUCCESSFUL) {
                                dev_err(&pdev->dev,
                                        "nvidia_rs: failed to restore PCI_COMMAND (0x%04x) after SR-IOV BAR1 shrink; failing probe\n",
                                        cmd);
                                return -EIO;
                            }
                            if (resized &&
                                pci_resource_len(pdev, bar1) == ((resource_size_t)1ULL << (target_bar1_size + 20))) {
                                pr_info("nvidia_rs: %s: shrank PF BAR1 to 256 MiB for SR-IOV (rc=%d)\n",
                                        pci_name(pdev), r);
                            } else {
                                dev_warn(&pdev->dev,
                                         "nvidia_rs: SR-IOV BAR1 shrink rolled back to %llu MiB (rc=%d)\n",
                                         (unsigned long long)(pci_resource_len(pdev, bar1) >> 20), r);
                            }
                        }
                    }
                }
#ifdef CONFIG_PCI_IOV
                if (pdev->is_physfn && pdev->bus && pdev->bus->self) {
                    struct pci_dev *bridge = pdev->bus->self;
                    int sriov_cap = pci_find_ext_capability(pdev, PCI_EXT_CAP_ID_SRIOV);
                    u16 total_vfs = (u16)pci_sriov_get_totalvfs(pdev);
                    bool need_mem = false;
                    bool need_pref = false;
                    int iov_idx;

                    if (sriov_cap && total_vfs > 0) {
                        for (iov_idx = 0; iov_idx < PCI_SRIOV_NUM_BARS; iov_idx++) {
                            if (!vf_snaps[iov_idx].populated)
                                continue;
                            if (nv_rs_pci_bar_is_assigned(pdev, PCI_IOV_RESOURCES + iov_idx))
                                continue;
                            if (vf_snaps[iov_idx].flags & IORESOURCE_PREFETCH)
                                need_pref = true;
                            else if (vf_snaps[iov_idx].flags & IORESOURCE_MEM)
                                need_mem = true;
                        }
                        if (!any_vf_populated) {
                            dev_warn(&pdev->dev,
                                     "nvidia_rs: SR-IOV PF has no VF BAR resources populated by PCI core; "
                                     "VF enablement requires PCI core SR-IOV initialization during bring-up\n");
                        }
                    }
                    if (need_mem || need_pref) {
                        if (host && host->preserve_config) {
                            pr_warn("nvidia_rs: %s: unassigned SR-IOV VF BARs (mem=%d pref=%d) cannot be repaired while host bridge preserve_config is set\n",
                                    pci_name(pdev), need_mem ? 1 : 0, need_pref ? 1 : 0);
                        } else if (nv_rs_pci_is_primary_display(pdev) ||
                                   pdev->resource[bar1].child != NULL ||
                                   pdev->resource[bar3].child != NULL) {
                            dev_warn(&pdev->dev,
                                     "nvidia_rs: unassigned SR-IOV VF BARs (mem=%d pref=%d) skipped on active primary/framebuffer GPU\n",
                                     need_mem ? 1 : 0, need_pref ? 1 : 0);
                        } else {
                            bool had_bar1_before = nv_rs_pci_bar_is_assigned(pdev, bar1);
                            bool had_bar3_before = nv_rs_pci_bar_is_assigned(pdev, bar3);
                            unsigned int pending_mem = 0;
                            unsigned int pending_pref = 0;

                            /* Assign only this PF's own unassigned VF BARs into existing
                             * free space on pdev->bus via pci_assign_resource(); never
                             * touch sibling devices, subordinate buses, or bridge windows. */
                            for (iov_idx = 0; iov_idx < PCI_SRIOV_NUM_BARS; iov_idx++) {
                                int resno = PCI_IOV_RESOURCES + iov_idx;
                                int assign_rc;

                                if (!vf_snaps[iov_idx].populated ||
                                    nv_rs_pci_bar_is_assigned(pdev, resno))
                                    continue;
                                assign_rc = pci_assign_resource(pdev, resno);
                                if (assign_rc != 0 || !nv_rs_pci_bar_is_assigned(pdev, resno)) {
                                    /* Restore cleared VF BAR metadata so a subsequent probe
                                     * can still see and retry the unassigned VF BAR. */
                                    nv_rs_pci_restore_cleared_vf_bars(pdev, vf_snaps);
                                    if (vf_snaps[iov_idx].flags & IORESOURCE_PREFETCH)
                                        pending_pref++;
                                    else if (vf_snaps[iov_idx].flags & IORESOURCE_MEM)
                                        pending_mem++;
                                }
                            }

                            if (!nv_rs_pci_bar_is_assigned(pdev, 0) ||
                                (had_bar1_before && !nv_rs_pci_bar_is_assigned(pdev, bar1)) ||
                                (had_bar3_before && !nv_rs_pci_bar_is_assigned(pdev, bar3))) {
                                dev_err(&pdev->dev,
                                        "nvidia_rs: required PF BAR became unassigned during VF BAR assignment; failing probe\n");
                                return -ENOSPC;
                            }

                            if (pending_mem > 0 || pending_pref > 0) {
                                dev_warn(&pdev->dev,
                                         "nvidia_rs: %u non-prefetch / %u prefetch SR-IOV VF BAR(s) still unassigned in bridge %s windows; "
                                         "deferring occupied bridge-window resize until PCI hierarchy is quiesced\n",
                                         pending_mem, pending_pref, pci_name(bridge));
                            }
                        }
                    }
                }
#endif
            }
#endif
        } else {
            const int bar1 = nv_rs_pci_bar_index(pdev, 1);
            const int bar3 = nv_rs_pci_bar_index(pdev, 2);
            resource_size_t bar1_len = pci_resource_len(pdev, bar1);
            unsigned long sizes = bar1_len ? pci_rebar_get_possible_sizes(pdev, bar1) : 0;
            if (sizes != 0) {
                int requested = fls(sizes) - 1;
                int old_size = pci_rebar_bytes_to_size(bar1_len);
                struct pci_host_bridge *host = pci_find_host_bridge(pdev->bus);
                if (old_size >= 0 && requested > old_size && (!host || !host->preserve_config)) {
                    if (nv_rs_pci_is_primary_display(pdev) ||
                        pdev->resource[bar1].child != NULL ||
                        pdev->resource[bar3].child != NULL) {
                        dev_info(&pdev->dev,
                                 "nvdriver: skipping BAR1 ReBAR resize on active primary/framebuffer GPU\n");
                    } else {
                        u16 cmd = 0;
                        int r;
                        struct resource orig_bar1 = pdev->resource[bar1], orig_bar3 = pdev->resource[bar3];
                        bool release_bar3 = pci_resource_len(pdev, bar3) != 0 &&
                                            !(pci_resource_flags(pdev, bar3) & IORESOURCE_UNSET);
                        bool resized = false;

                        if (pci_read_config_word(pdev, PCI_COMMAND, &cmd) != PCIBIOS_SUCCESSFUL) {
                            dev_warn(&pdev->dev,
                                     "nvidia_rs: failed to read PCI_COMMAND; skipping BAR1 ReBAR resize\n");
                        } else if (pci_write_config_word(pdev, PCI_COMMAND,
                                                         cmd & ~PCI_COMMAND_MEMORY) != PCIBIOS_SUCCESSFUL) {
                            dev_warn(&pdev->dev,
                                     "nvidia_rs: failed to disable PCI_COMMAND_MEMORY; skipping BAR1 ReBAR resize\n");
                        } else {
                            pci_release_resource(pdev, bar1);
                            if (release_bar3)
                                pci_release_resource(pdev, bar3);
                            for (;;) {
#if defined(NV_RS_PCI_RESIZE_EXCLUDE_BARS) || LINUX_VERSION_CODE >= KERNEL_VERSION(6, 19, 0)
                                r = pci_resize_resource(pdev, bar1, requested, 0);
#else
                                r = pci_resize_resource(pdev, bar1, requested);
#endif
                                if (r == 0) {
                                    resized = (requested != old_size);
                                    break;
                                }
                                if (r == -ENOSPC && requested > old_size) {
                                    clear_bit(requested, &sizes);
                                    if (sizes == 0)
                                        break;
                                    requested = fls(sizes) - 1;
                                    if (requested <= old_size)
                                        break;
                                    continue;
                                }
                                break;
                            }
                            if (resized)
                                nv_rs_pci_set_saved_rebar_size(&orig_bar1, requested);
                            nv_rs_pci_assign_rebar_resources(pdev, bar1, &orig_bar1, bar3, &orig_bar3);
                            if ((pci_resource_flags(pdev, bar1) & IORESOURCE_UNSET) ||
                                (release_bar3 && (pci_resource_flags(pdev, bar3) & IORESOURCE_UNSET))) {
                                if (resized) {
#if !defined(NV_RS_PCI_RESIZE_EXCLUDE_BARS) && LINUX_VERSION_CODE < KERNEL_VERSION(6, 19, 0)
                                    /* The 3-argument pci_resize_resource() returns -EBUSY if
                                     * BAR1 is currently assigned; release moved BARs first. */
                                    if (!(pci_resource_flags(pdev, bar1) & IORESOURCE_UNSET))
                                        pci_release_resource(pdev, bar1);
                                    if (release_bar3 && !(pci_resource_flags(pdev, bar3) & IORESOURCE_UNSET))
                                        pci_release_resource(pdev, bar3);
#endif
#if defined(NV_RS_PCI_RESIZE_EXCLUDE_BARS) || LINUX_VERSION_CODE >= KERNEL_VERSION(6, 19, 0)
                                    r = pci_resize_resource(pdev, bar1, old_size, 0);
#else
                                    r = pci_resize_resource(pdev, bar1, old_size);
#endif
                                    /* A reset BAR1 must come back at the size the ReBAR register holds. */
                                    if (r == 0)
                                        nv_rs_pci_set_saved_rebar_size(&orig_bar1, old_size);
                                    else
                                        dev_warn(&pdev->dev,
                                                 "nvdriver: failed to restore original BAR1 size (%d)\n", r);
                                    nv_rs_pci_assign_rebar_resources(pdev, bar1, &orig_bar1, bar3, &orig_bar3);
                                }
                                if (pci_resource_flags(pdev, bar1) & IORESOURCE_UNSET)
                                    dev_warn(&pdev->dev,
                                             "nvdriver: BAR1 remained unassigned after ReBAR resize attempt\n");
                            }
                            if (pci_write_config_word(pdev, PCI_COMMAND, cmd) != PCIBIOS_SUCCESSFUL) {
                                dev_err(&pdev->dev,
                                        "nvidia_rs: failed to restore PCI_COMMAND (0x%04x) after BAR1 ReBAR resize; failing probe\n",
                                        cmd);
                                return -EIO;
                            }
                        }
                    }
                }
            }
        }
    }
#endif
    p = kzalloc(sizeof(*p), GFP_KERNEL);
    if (!p) return -ENOMEM;
    p->pdev = pci_dev_get(pdev);
    /* A rejected RM grant must not even balance an enable with
     * pci_disable_device(), which can clear inherited Bus Master.
     * The private probe reads only firmware-enabled memory in D0. */
    p->gp104_runtime = profile == NV_RS_GP104_RUNTIME;
    p->gp104_pending_enable = p->gp104_runtime;
    if (!p->gp104_pending_enable) {
        error = pci_enable_device_mem(pdev);
        if (error) goto fail_reference;
    }
    /* A single BAR, released by pci_release_region(..., 0) on every exit.
     * Mark it exclusive before the first mapping, never upgrade in place. */
    if (exclusive) {
        p->gp104_exclusive_bar0 = pci_resource_start(pdev, 0);
        p->length = pci_resource_len(pdev, 0);
        if (!p->gp104_exclusive_bar0 || p->length < 0xa04) {
            error = -ENXIO;
            goto fail_enable;
        }
        error = pci_request_selected_regions_exclusive(pdev, 1, "nvidia_rs_gp104_nvdec");
    } else {
        error = pci_request_region(pdev, 0, "nvidia_rs");
    }
    if (error) goto fail_enable;
    if (!exclusive)
        p->length = pci_resource_len(pdev, 0);
    p->bar0_physical = pci_resource_start(pdev, 0);
    if (!gp104_bar0_current(p)) { error = -ESTALE; goto fail_region; }
    p->bar0 = pci_iomap(pdev, 0, 0);
    if (!p->bar0) { error = -ENOMEM; goto fail_region; }
    if (!p->gp104_pending_enable) {
        error = nv_rs_pci_prepare_dma(p);
        if (error) goto fail_mapping;
    }
    if (!transfer)
        nv_rs_pci_configure_relaxed_ordering(p);
    mutex_init(&p->access);
#if !defined(NV_RS_PCI_HOST_FIXTURE) && defined(CONFIG_PM)
    INIT_WORK(&p->pm_runtime_err_work, nv_rs_pci_pm_runtime_err_work_fn);
    mutex_init(&p->pm_runtime_err_lock);
    atomic_set(&p->pm_runtime_err_stopping, 0);
    atomic_set(&p->pm_runtime_err_seq, 0);
    atomic_set(&p->pm_runtime_err_done_seq, 0);
    p->pm_runtime_err_can_retry = NULL;
#endif
    raw_spin_lock_init(&p->timer_irq);
    raw_spin_lock_init(&p->fifo_irq);
    raw_spin_lock_init(&p->fifo_context_irq);
    raw_spin_lock_init(&p->pmu_mutex_irq);
    raw_spin_lock_init(&p->pmu_dmem_irq);
    kref_init(&p->refs);
    *out = p;
    return 0;
fail_mapping:
    pci_iounmap(pdev, p->bar0);
fail_region:
    pci_release_region(pdev, 0);
fail_enable:
    if (!p->gp104_pending_enable)
        pci_disable_device(pdev);
fail_reference:
    pci_dev_put(p->pdev);
    kfree(p);
    return error;
}
int nv_rs_pci_open(struct pci_dev *pdev, struct nv_rs_pci **out)
{
    return nv_rs_pci_open_mode(pdev, out, NV_RS_NORMAL);
}

int nv_rs_pci_negotiate_dma(struct nv_rs_pci *p, unsigned int bits)
{
    int error;
    if (!p || bits < 32 || bits > 64) return -EINVAL;
    mutex_lock(&p->access);
    if (pci_direct_io_unavailable(p)) error = -ENODEV;
    else if (p->dma_users && bits != p->dma_bits) error = -EBUSY;
    else {
        error = dma_set_mask_and_coherent(&p->pdev->dev, DMA_BIT_MASK(bits));
        if (!error) p->dma_bits = bits;
    }
    mutex_unlock(&p->access);
    return error;
}
int nv_rs_pci_dma_acquire(struct nv_rs_pci *p, unsigned int bits)
{
    int error = 0;
    if (!p || bits < 32 || bits > 64) return -EINVAL;
    mutex_lock(&p->access);
    if (nv_rs_pci_is_removed(p)) error = -ENODEV;
#ifdef NV_RS_GP104_PCI
    /* Only the 32-bit preparation lease installed by KernelGpu. */
    else if (gp104_restricted(p) &&
             (!p->gp104_ticket || p->gp104_compute != COMPUTE_READY ||
              (!p->gp104_runtime && p->gp104_task != (void *)current) ||
              bits != 32 || p->dma_users)) error = -EBUSY;
#endif
    else if (p->dma_users == UINT_MAX) error = -EOVERFLOW;
    else if (p->dma_users && p->dma_bits != bits) error = -EBUSY;
    else {
        if (p->dma_bits != bits)
            error = dma_set_mask_and_coherent(&p->pdev->dev, DMA_BIT_MASK(bits));
        if (!error) { p->dma_bits = bits; p->dma_users++; }
    }
    mutex_unlock(&p->access);
    return error;
}
/* Raises the device's streaming DMA mask (dma_map_page and friends) while DMA leases exist. The coherent mask and the
 * lease width (dma_bits) stay as they are: every DMA context and coherent allocation made under the narrower width,
 * and every later 32-bit lease, keep working, and a streaming address handed out under the old mask stays valid under
 * the wider one. A GPU's probe keeps a 32-bit lease for its lifetime; with the streaming mask left at 32 bits every
 * client page above 4 GiB that the DMA API maps for the GPU is bounced through swiotlb (the GPU's writes never reach
 * the page the CPU reads), or behind a translating IOMMU takes its IOVA from the 4 GiB below the mask until that runs
 * out. Never lowers the mask. Says so in the kernel log when it raises it, and once per device when it cannot (the
 * per-page callers have no way to report it). */
int nv_rs_pci_widen_dma(struct nv_rs_pci *p, unsigned int bits)
{
    int error = 0;
    if (!p || bits < 32 || bits > 64) return -EINVAL;
    mutex_lock(&p->access);
    if (pci_direct_io_unavailable(p)) error = -ENODEV;
    else if (dma_get_mask(&p->pdev->dev) < DMA_BIT_MASK(bits)) {
        error = dma_set_mask(&p->pdev->dev, DMA_BIT_MASK(bits));
        if (!error)
            dev_info(&p->pdev->dev,
                     "streaming DMA mask raised to %u bits (DMA leases and the coherent mask stay at %u)\n",
                     bits, p->dma_bits);
        else if (!p->dma_widen_warned) {
            p->dma_widen_warned = true;
            dev_warn(&p->pdev->dev,
                     "streaming DMA mask not raised to %u bits (error %d): client pages stay limited to the old mask "
                     "(swiotlb bounce buffers, or a small IOVA space behind an IOMMU)\n", bits, error);
        }
    }
    mutex_unlock(&p->access);
    return error;
}
void nv_rs_pci_dma_release(struct nv_rs_pci *p)
{
    if (!p) return;
    mutex_lock(&p->access);
    if (!WARN_ON_ONCE(!p->dma_users)) p->dma_users--;
    mutex_unlock(&p->access);
}
void nv_rs_pci_advance_suspend_dma_gen(struct nv_rs_pci *p)
{
    mutex_lock(&p->access);
    p->suspend_dma_gen++;
    mutex_unlock(&p->access);
}

void nv_rs_pci_revoke_bus_master_for_suspend(struct nv_rs_pci *p)
{
    if (!p)
        return;
    mutex_lock(&p->access);
    p->suspend_dma_gen++;
    WRITE_ONCE(p->suspend_dma_revoked, true);
    if (!READ_ONCE(p->removed) && !p->gp104_pending_enable)
        pci_clear_master(p->pdev);
    mutex_unlock(&p->access);
}
bool nv_rs_pci_clear_suspend_dma_revoked(struct nv_rs_pci *p)
{
    bool was_revoked;
    if (!p)
        return false;
    mutex_lock(&p->access);
    was_revoked = p->suspend_dma_revoked;
    p->suspend_dma_gen++;
    WRITE_ONCE(p->suspend_dma_revoked, false);
    mutex_unlock(&p->access);
    return was_revoked;
}
bool nv_rs_pci_is_suspend_dma_revoked(struct nv_rs_pci *p)
{
    return p && READ_ONCE(p->suspend_dma_revoked);
}
u64 nv_rs_pci_suspend_dma_gen(struct nv_rs_pci *p)
{
    u64 generation;
    if (!p)
        return 0;
    mutex_lock(&p->access);
    generation = p->suspend_dma_gen;
    mutex_unlock(&p->access);
    return generation;
}
static int nv_rs_pci_bus_master_locked(struct nv_rs_pci *p, bool enable)
{
    int error = 0;

    if (nv_rs_pci_is_removed(p)) {
        error = -ENODEV;
    } else if (p->gp104_pending_enable ||
               (enable && (gp104_restricted(p) || READ_ONCE(p->suspend_dma_revoked)))) {
        error = -EACCES;
    } else if (enable) {
        u16 cmd;

        /* Acquire the pin before enabling DMA. A failed readback can still
         * leave mastering enabled, so keep it through PCI lease retirement. */
        if (!p->dma_module_pin) {
            if (!try_module_get(THIS_MODULE))
                return -ENODEV;
            p->dma_module_pin = true;
            dev_info(&p->pdev->dev, "DMA ownership pins nvidia_rs; unbind this GPU before unloading\n");
        }
        pci_set_master(p->pdev);
        if (pci_read_config_word(p->pdev, PCI_COMMAND, &cmd) ||
            cmd == U16_MAX || !(cmd & PCI_COMMAND_MASTER))
            error = -EIO;
    } else {
        pci_clear_master(p->pdev);
        {
            u16 cmd = 0;
            if (pci_read_config_word(p->pdev, PCI_COMMAND, &cmd) != 0 ||
                cmd == U16_MAX || (cmd & PCI_COMMAND_MASTER) != 0) {
                error = -EIO;
            } else if (pci_is_pcie(p->pdev)) {
                u16 devsta = 0;
                unsigned int poll;
                int rc;
                for (poll = 0; poll < 500; poll++) {
                    rc = pcie_capability_read_word(p->pdev, PCI_EXP_DEVSTA, &devsta);
#ifdef NV_RS_GP104_PCI
                    /* A parked GP104 ticket cannot have new traffic. Keep
                     * draining, but a clean last read cannot undo a lost
                     * sample or an unexpected transaction on this ticket. */
                    if (p->gp104_ticket && p->gp104_compute == COMPUTE_HELD) {
                        if (rc || devsta == U16_MAX)
                            error = -EIO;
                        else if (!error && (devsta & PCI_EXP_DEVSTA_TRPND))
                            error = -EBUSY;
                    }
#endif
                    if (rc || !(devsta & PCI_EXP_DEVSTA_TRPND))
                        break;
                    udelay(100);
                }
                rc = pcie_capability_read_word(p->pdev, PCI_EXP_DEVSTA, &devsta);
                if (rc != 0 || devsta == U16_MAX) {
                    error = -EIO;
                } else if ((devsta & PCI_EXP_DEVSTA_TRPND) != 0) {
                    error = -EBUSY;
                }
            }
        }
    }
    return error;
}
int nv_rs_pci_bus_master(struct nv_rs_pci *p, bool enable)
{
    int error;

    if (!p)
        return -EINVAL;
    mutex_lock(&p->access);
    error = nv_rs_pci_bus_master_locked(p, enable);
    mutex_unlock(&p->access);
    return error;
}
int nv_rs_pci_bus_master_disable_for_gen(struct nv_rs_pci *p, u64 expected_gen)
{
    int error = -ESTALE;

    if (!p)
        return -EINVAL;
    mutex_lock(&p->access);
    if (p->suspend_dma_gen == expected_gen)
        error = nv_rs_pci_bus_master_locked(p, false);
    mutex_unlock(&p->access);
    return error;
}
int nv_rs_pci_save_state_master_disabled(struct pci_dev *pdev)
{
    u16 command;
    int error = -EIO;

    if (!pci_read_config_word(pdev, PCI_COMMAND, &command) &&
        command != U16_MAX && !(command & PCI_COMMAND_MASTER))
        error = pci_save_state(pdev);
    if (!error && (pdev->saved_config_space[PCI_COMMAND / 4] & PCI_COMMAND_MASTER))
        error = -EIO;
    if (error)
        pdev->state_saved = false;
    return error;
}

static int nv_rs_pci_quiesce_dma_locked(struct nv_rs_pci *p)
{
    u16 command, status;

    if (p->gp104_pending_enable)
        return -EACCES;
    if (!pci_is_pcie(p->pdev))
        return -ENODEV;
    pci_clear_master(p->pdev);
    if (pci_read_config_word(p->pdev, PCI_COMMAND, &command) ||
        command == U16_MAX || (command & PCI_COMMAND_MASTER))
        return -EIO;
    if (!pci_wait_for_pending_transaction(p->pdev))
        return -ETIMEDOUT;
    if (pcie_capability_read_word(p->pdev, PCI_EXP_DEVSTA, &status) ||
        status == U16_MAX || (status & PCI_EXP_DEVSTA_TRPND))
        return -EIO;
    return 0;
}

#ifdef NV_RS_GP104_PCI
static const unsigned int gp104_bars[] = { 1, 2 };

bool nv_rs_pci_gp104_maxq(struct pci_dev *pdev)
{
    return pdev->vendor == 0x10de && pdev->device == 0x1be0 &&
           pdev->subsystem_vendor == 0x1043 && pdev->subsystem_device == 0x1bf0 &&
           !pdev->is_virtfn;
}

static bool gp104_valid_bar(struct pci_dev *pdev, int bar)
{
    unsigned long flags = pci_resource_flags(pdev, bar);
    return (flags & IORESOURCE_MEM) && !(flags & IORESOURCE_UNSET) &&
           pci_resource_start(pdev, bar) && pci_resource_len(pdev, bar);
}

bool nv_rs_pci_gp104_handoff_allowed(struct pci_dev *pdev)
{
    return !enable_resizable_bar && nv_rs_pci_gp104_maxq(pdev) &&
           gp104_valid_bar(pdev, nv_rs_pci_bar_index(pdev, 1)) &&
           gp104_valid_bar(pdev, nv_rs_pci_bar_index(pdev, 2));
}

int nv_rs_pci_open_gp104_exclusive(struct pci_dev *pdev, struct nv_rs_pci **out)
{
    if (!out)
        return -EINVAL;
    *out = NULL;
    if (!pdev || !nv_rs_pci_gp104_handoff_allowed(pdev) ||
        !gp104_valid_bar(pdev, 0))
        return -EINVAL;
    return nv_rs_pci_open_mode(pdev, out, NV_RS_GP104_OBSERVE);
}

/* Same OS data source as nv_get_screen_info on kernels exporting
 * sysfb_primary_display. Capture before removing the conflicting driver.
 * Avoid traversing a live PCI child resource list during removal. Older
 * kernels without the export retain diagnostic-only handoff. */
static void gp104_boot_screen(struct nv_rs_gp104_screen *screen)
{
#ifdef NV_RS_HAVE_SYSFB_PRIMARY_DISPLAY
    const struct screen_info *si = &sysfb_primary_display.screen;

    screen->base = si->lfb_base;
    if (si->capabilities & VIDEO_CAPABILITY_64BIT_BASE)
        screen->base |= (u64)si->ext_lfb_base << 32;
    screen->type = si->orig_video_isVGA;
    screen->width = si->lfb_width;
    screen->height = si->lfb_height;
    screen->depth = si->lfb_depth;
    screen->pitch = si->lfb_linelength;
#else
    *screen = (struct nv_rs_gp104_screen){0};
#endif
}

#if defined(NV_RS_HAVE_SYSFB_PRIMARY_DISPLAY) && defined(NV_RS_HAVE_LINUX_APERTURE_H) && IS_ENABLED(CONFIG_APERTURE_HELPERS)
/* Linux owns the platform resource. Take only the values while the
 * iterator pins this PCI child. Never keep a pointer across removal.
 * A second framebuffer or ambiguous extent invalidates the capture. */
static int gp104_boot_child(struct device *dev, void *data)
{
    struct nv_rs_gp104_screen *s = data;
    struct platform_device *fb;
    const struct resource *r;

    if (!dev_is_platform(dev))
        return 0;
    fb = to_platform_device(dev);
    if (strcmp(fb->name, "simple-framebuffer"))
        return 0;
    r = platform_get_resource(fb, IORESOURCE_MEM, 0);
    if (s->resource_bytes || !r || (r->flags & IORESOURCE_UNSET) ||
        platform_get_resource(fb, IORESOURCE_MEM, 1) ||
        !s->height || !s->pitch || r->start != s->base ||
        resource_size(r) != (u64)s->height * s->pitch)
        return -ESTALE;
    s->resource_start = r->start;
    s->resource_bytes = resource_size(r);
    return 0;
}

/* The GX501VIK boot surface is the VESA view at IMEM BAR + 16 MiB.
 * Both the passive check and the last check before removal must see the
 * exact same kind of platform resource. This identifies no VRAM range. */
static int gp104_capture_screen(struct pci_dev *pdev, struct nv_rs_gp104_screen *s)
{
    int fb = nv_rs_pci_bar_index(pdev, 1);
    int imem = nv_rs_pci_bar_index(pdev, 2);
    resource_size_t bar3 = pci_resource_start(pdev, imem);

    gp104_boot_screen(s);
    s->bar1 = pci_resource_start(pdev, fb);
    if (!nv_rs_pci_is_primary_display(pdev) ||
        s->type != VIDEO_TYPE_VLFB || s->width != 1920 ||
        s->height != 1080 || s->depth != 32 || s->pitch != 7680 ||
        pci_resource_len(pdev, imem) != (32ULL << 20) ||
        s->base < bar3 || s->base - bar3 != (16ULL << 20) ||
        device_for_each_child(&pdev->dev, s, gp104_boot_child) ||
        !s->resource_bytes ||
        s->bar1 >= bar3 || pci_resource_len(pdev, fb) > bar3 - s->bar1)
        return -ESTALE;
    return 0;
}
#endif

#if defined(NV_RS_HAVE_LINUX_APERTURE_H) && IS_ENABLED(CONFIG_APERTURE_HELPERS)
static bool gp104_framebuffer_busy(struct nv_rs_pci *p)
{
    return p->bar1 || p->bar1_wc || p->bar2 || p->gp104_console_owner ||
           p->gp104_fb_size[0] || p->gp104_fb_size[1] || p->gp104_backup;
}
#endif

/* No access mutex across the synchronous sysfb/platform removal. The
 * caller owns the unpublished lease. A failed claim aborts probe, without
 * trying to reconstruct the firmware console or reset the device. */
int nv_rs_pci_gp104_handoff(struct nv_rs_pci *p)
{
#if defined(NV_RS_HAVE_LINUX_APERTURE_H) && IS_ENABLED(CONFIG_APERTURE_HELPERS)
    struct nv_rs_gp104_screen screen = {0};
#ifdef NV_RS_HAVE_SYSFB_PRIMARY_DISPLAY
    resource_size_t start, size, bar3;
#else
    u32 primary;
#endif
    int error;
    if (!p || p->gp104_pending_enable || !nv_rs_pci_gp104_handoff_allowed(p->pdev) ||
        p->gp104_probe_claim)
        return -EINVAL;
    if (nv_rs_pci_is_removed(p) || !nv_rs_pci_bound(p->pdev))
        return -ENODEV;
    if (!gp104_bar0_current(p))
        return -ESTALE;
    if (gp104_framebuffer_busy(p))
        return -EBUSY;
#ifdef NV_RS_HAVE_SYSFB_PRIMARY_DISPLAY
    error = gp104_capture_screen(p->pdev, &screen);
    if (error)
        return error;

    /* BOOTFB lies wholly in BAR3. Check BAR1 and reserve recovery RAM
     * while Linux can still keep the console on any early failure. */
    start = screen.bar1;
    size = pci_resource_len(p->pdev, nv_rs_pci_bar_index(p->pdev, 1));
    bar3 = pci_resource_start(p->pdev, nv_rs_pci_bar_index(p->pdev, 2));
    if (!request_mem_region_exclusive(start, size, "nvidia_rs_gp104_fb"))
        return -EBUSY;
    p->gp104_fb_start[0] = start;
    p->gp104_fb_size[0] = size;
    p->gp104_backup = vzalloc(screen.resource_bytes);
    if (!p->gp104_backup) {
        release_mem_region(start, size);
        p->gp104_fb_size[0] = 0;
        return -ENOMEM;
    }
    p->gp104_screen = screen;
#endif
    error = aperture_remove_conflicting_pci_devices(p->pdev, "nvidia_rs");
    dev_info(&p->pdev->dev, "gp104 handoff rc=%d\n", error);
    if (error)
        return error;
#ifdef NV_RS_HAVE_SYSFB_PRIMARY_DISPLAY
    /* After removal even partial ownership is pinned until final put.
     * Never retry a failed transfer on the same lease. */
    if (nv_rs_pci_is_removed(p) || !nv_rs_pci_bound(p->pdev) ||
        !nv_rs_pci_gp104_handoff_allowed(p->pdev) ||
        pci_resource_start(p->pdev, nv_rs_pci_bar_index(p->pdev, 1)) != start ||
        pci_resource_len(p->pdev, nv_rs_pci_bar_index(p->pdev, 1)) != size ||
        pci_resource_start(p->pdev, nv_rs_pci_bar_index(p->pdev, 2)) != bar3 ||
        pci_resource_len(p->pdev, nv_rs_pci_bar_index(p->pdev, 2)) != (32ULL << 20))
        return -ESTALE;
    if (!request_mem_region_exclusive(bar3, 32ULL << 20, "nvidia_rs_gp104_fb"))
        return -EBUSY;
    p->gp104_fb_start[1] = bar3;
    p->gp104_fb_size[1] = 32ULL << 20;
    /* Report both completed claims after removal, as in the older path. */
    dev_info(&p->pdev->dev, "gp104 aperture BAR1 rc=0\n");
    dev_info(&p->pdev->dev, "gp104 aperture BAR3 rc=0\n");
    p->gp104_probe_claim = true;
    return 0;
#else
    error = nv_rs_pci_gp104_claim_framebuffer(p, &primary);
    if (!error) {
        p->gp104_screen = screen;
        p->gp104_probe_claim = true;
    }
    return error;
#endif
#else
    return -EOPNOTSUPP;
#endif
}

static bool gp104_aperture_current(struct nv_rs_pci *p, int index, int bar)
{
    return pci_resource_start(p->pdev, bar) == p->gp104_fb_start[index] &&
           pci_resource_len(p->pdev, bar) == p->gp104_fb_size[index];
}

/* The claims exclude conflicting CPU resource requests only. They do
 * not revoke old mappings, stop scanout or grant a VRAM interval. */
int nv_rs_pci_gp104_claim_framebuffer(struct nv_rs_pci *p, u32 *primary)
{
    struct pci_dev *pdev;
    int i, error = 0;

    if (!p || !primary || p->gp104_pending_enable)
        return -EINVAL;
    *primary = U32_MAX;
    mutex_lock(&p->access);
    pdev = p->pdev;
    if (nv_rs_pci_is_removed(p) || !nv_rs_pci_bound(pdev)) {
        error = -ENODEV;
        goto out;
    }
    if (!nv_rs_pci_gp104_maxq(pdev)) {
        error = -EOPNOTSUPP;
        goto out;
    }
    *primary = nv_rs_pci_is_primary_display(pdev) ? 1 : 0;
    if (p->bar1 || p->bar1_wc || p->bar2 ||
        (!p->gp104_probe_claim && (p->gp104_fb_size[0] || p->gp104_fb_size[1]))) {
        dev_info(&pdev->dev, "gp104 busy claimed=%d bar1=%d wc=%d bar3=%d\n",
                 !!(p->gp104_fb_size[0] || p->gp104_fb_size[1]),
                 !!p->bar1, !!p->bar1_wc, !!p->bar2);
        error = -EBUSY;
        goto out;
    }
    if (!gp104_bar0_current(p)) {
        error = -ESTALE;
        goto out;
    }
    for (i = 0; i < 2; i++) {
        int bar = nv_rs_pci_bar_index(pdev, gp104_bars[i]);
        if (!gp104_valid_bar(pdev, bar)) {
            dev_info(&pdev->dev, "gp104 aperture BAR%d rc=%d\n", (i ? 3 : 1), -ENXIO);
            error = -ENXIO;
            goto out;
        }
        if (p->gp104_probe_claim && !gp104_aperture_current(p, i, bar)) {
            dev_info(&pdev->dev, "gp104 aperture BAR%d rc=%d\n", (i ? 3 : 1), -ESTALE);
            error = -ESTALE;
            goto out;
        }
    }
    /* A probe grant can be consumed exactly once, with both BARs unchanged. */
    if (p->gp104_probe_claim) {
        p->gp104_console_owner = *primary == 1;
        goto out;
    }
    for (i = 0; i < 2; i++) {
        int bar = nv_rs_pci_bar_index(pdev, gp104_bars[i]);
        resource_size_t start = pci_resource_start(pdev, bar);
        resource_size_t size = pci_resource_len(pdev, bar);
        if (!request_mem_region_exclusive(start, size, "nvidia_rs_gp104_fb")) {
            error = -EBUSY;
            dev_info(&pdev->dev, "gp104 aperture BAR%d rc=%d\n", (i ? 3 : 1), error);
            if (i) {
                release_mem_region(p->gp104_fb_start[0], p->gp104_fb_size[0]);
                p->gp104_fb_size[0] = 0;
            }
            goto out;
        }
        dev_info(&pdev->dev, "gp104 aperture BAR%d rc=0\n", (i ? 3 : 1));
        p->gp104_fb_start[i] = start;
        p->gp104_fb_size[i] = size;
    }
out:
    p->gp104_probe_claim = false;
    mutex_unlock(&p->access);
    return error;
}

static bool gp104_apertures_current(struct nv_rs_pci *p)
{
    int i;

    for (i = 0; i < 2; i++) {
        int bar = nv_rs_pci_bar_index(p->pdev, gp104_bars[i]);

        if (!gp104_aperture_current(p, i, bar))
            return false;
    }
    return true;
}

/* A VGA owner change does not by itself withdraw the firmware screen.
 * Reject any visible overlap, even when its base precedes the aperture. */
static bool gp104_compute_display_clear(struct pci_dev *pdev)
{
    struct nv_rs_gp104_screen screen = {0};
    u64 bytes;
    unsigned int i;

    if (nv_rs_pci_is_primary_display(pdev))
        return false;
    gp104_boot_screen(&screen);
    if (!screen.base)
        return true;
    bytes = (u64)screen.height * screen.pitch;
    if (!bytes || bytes - 1 > ~screen.base)
        return false;
    for (i = 0; i <= 2; i++) {
        int bar = nv_rs_pci_bar_index(pdev, i);
        u64 start = pci_resource_start(pdev, bar);

        if (screen.base <= start ? start - screen.base < bytes :
            screen.base - start < pci_resource_len(pdev, bar))
            return false;
    }
    return true;
}

static bool gp104_pci_active(struct pci_dev *pdev)
{
    return !pci_dev_is_disconnected(pdev) && nv_rs_pci_bound(pdev) && pci_is_pcie(pdev) &&
           !pci_channel_offline(pdev) && READ_ONCE(pdev->current_state) == PCI_D0 &&
           pm_runtime_active(&pdev->dev) && nv_rs_pci_gp104_handoff_allowed(pdev) &&
           gp104_valid_bar(pdev, 0) && !nv_rs_pci_relaxed_ordering_mode();
}

/* The lender's dedicated probe never detaches a display and never
 * upgrades a diagnostic lease. Keep the primary-device refusal here. */
static bool gp104_compute_active(struct pci_dev *pdev)
{
    return gp104_pci_active(pdev) && gp104_compute_display_clear(pdev);
}

/* Linux's resource tree alone cannot detect a BAR moved in config space.
 * Compare the bus addresses each time we acquire PCI config exclusion,
 * including the probe reads before the registered operation starts. */
static bool gp104_config_bars_current(struct pci_dev *pdev)
{
    unsigned int i;

    for (i = 0; i <= 2; i++) {
        int bar = nv_rs_pci_bar_index(pdev, i);
        int offset = PCI_BASE_ADDRESS_0 + bar * sizeof(u32);
        bool wide = pci_resource_flags(pdev, bar) & IORESOURCE_MEM_64;
        u32 lo, hi = 0;
        u32 type = wide ? PCI_BASE_ADDRESS_MEM_TYPE_64 : PCI_BASE_ADDRESS_MEM_TYPE_32;

        if (pci_read_config_dword(pdev, offset, &lo) ||
            (lo & PCI_BASE_ADDRESS_SPACE) != PCI_BASE_ADDRESS_SPACE_MEMORY ||
            (lo & PCI_BASE_ADDRESS_MEM_TYPE_MASK) != type)
            return false;
        if (wide && (pci_read_config_dword(pdev, offset + sizeof(u32), &hi) ||
                     hi == U32_MAX))
            return false;
        if (((u64)hi << 32 | (lo & PCI_BASE_ADDRESS_MEM_MASK)) != pci_bus_address(pdev, bar))
            return false;
    }
    return true;
}

static int gp104_screen_current(struct nv_rs_pci *p)
{
    struct nv_rs_gp104_screen now = {0};

    gp104_boot_screen(&now);
    if (!now.type || !now.height || !now.pitch)
        return -EOPNOTSUPP;
    if (now.base != p->gp104_screen.base || now.type != p->gp104_screen.type ||
        now.width != p->gp104_screen.width || now.height != p->gp104_screen.height ||
        now.depth != p->gp104_screen.depth || now.pitch != p->gp104_screen.pitch ||
        !p->gp104_screen.resource_bytes)
        return -ESTALE;
    return 0;
}

/* Bar1VramSpan::VA and 4096 GP104 channels of 512 bytes. The PCI layer
 * bounds the one internal mapping independently of the GPU page tables. */
#define GP104_USERD_VA (2ULL << 20)
#define GP104_USERD_BYTES (4096ULL * 512)
#define GP104_USERD_ECHO_COUNT 2

/* SD-33/34. KernelGpu lends its single preparation context in place.
 * The C lease must survive even while the Rust owner holds that loan. */
static bool gp104_dma_prepared(struct nv_rs_pci *p)
{
    return p->dma_users == 1 && p->dma_bits == 32;
}

static bool gp104_userd_complete(struct nv_rs_pci *p)
{
    return p->gp104_userd_mapped_once && !p->bar1 && !p->bar1_length &&
           !p->gp104_userd_sampled && p->gp104_userd_echoes == GP104_USERD_ECHO_COUNT;
}

/* Under access, or while the lease is unpublished. The very first
 * suspended generation invalidates this one-shot probe permanently. */
static bool gp104_pci_current(struct nv_rs_pci *p, bool check_bars)
{
    u32 sample;

    return !p->removed && !p->suspend_dma_revoked && !p->suspend_dma_gen &&
           !p->retained_dma && p->bar0 && p->gp104_exclusive_bar0 &&
           gp104_pci_active(p->pdev) && gp104_bar0_current(p) &&
           (p->gp104_pending_enable ? !nv_rs_dma_pci_sample(p->pdev, &sample) :
                                      pci_is_enabled(p->pdev)) &&
           (!check_bars || gp104_config_bars_current(p->pdev));
}

/* At each ownership boundary the cached child must still be the only
 * one we ever saw. Starting with the captured extent makes the collector
 * reject any reappearing simple-framebuffer, including an exact match. */
static bool gp104_runtime_display_current(struct nv_rs_pci *p)
{
#if defined(NV_RS_HAVE_SYSFB_PRIMARY_DISPLAY) && defined(NV_RS_HAVE_LINUX_APERTURE_H) && IS_ENABLED(CONFIG_APERTURE_HELPERS)
    struct nv_rs_gp104_screen captured = p->gp104_screen;

    return captured.resource_bytes && nv_rs_pci_is_primary_display(p->pdev) &&
           !device_for_each_child(&p->pdev->dev, &captured, gp104_boot_child);
#else
    (void)p;
    return false;
#endif
}

static int gp104_compute_owned(struct nv_rs_pci *p, bool parked)
{
    u32 sample;

    if (!gp104_pci_current(p, !parked) || p->gp104_probe_claim || p->bar1_wc ||
        p->bar2 || !gp104_apertures_current(p))
        return -ESTALE;
    if (p->gp104_runtime) {
        if (!p->gp104_console_owner || !p->gp104_backup ||
            p->gp104_state != IMAGE_EMPTY || gp104_screen_current(p) ||
            (!parked && !gp104_runtime_display_current(p)) ||
            (p->bar1 && (!p->gp104_userd_mapped_once || p->bar1_length != GP104_USERD_BYTES)))
            return -ESTALE;
    } else if (p->gp104_console_owner || p->gp104_backup || p->bar1 ||
               !gp104_compute_display_clear(p->pdev)) {
        return -ESTALE;
    }
    if (nv_rs_dma_pci_sample(p->pdev, &sample))
        return -EIO;
    if (parked && p->gp104_client_gr && p->gp104_dma_master_active) {
#ifdef NV_RS_PCI_HOST_FIXTURE
        return -EOPNOTSUPP;
#else
        if (!p->gp104_runtime_published || p->gp104_execute || p->gp104_dma_allowed ||
            p->gp104_context_prefix || p->gp104_dma_allocated || p->gp104_dma_context ||
            !p->gp104_client_context || !p->gp104_dma_domain || !gp104_dma_strict(p) ||
            (p->gp104_client_phase != GP104_CLIENT_MASTER &&
             p->gp104_client_phase != GP104_CLIENT_ARMED &&
             p->gp104_client_phase != GP104_CLIENT_RUNNING) ||
            !p->gp104_dma_master_used || !p->gp104_shared_active ||
            !(sample & PCI_COMMAND_MASTER))
            return -EBUSY;
#endif
    } else if (parked && (p->gp104_dma_master_active ?
                          (!p->gp104_dma_allowed || !p->gp104_dma_allocated ||
                           !p->gp104_shared_active || !(sample & PCI_COMMAND_MASTER)) :
                          !gp104_dma_parked(sample))) {
        return -EBUSY;
    }
    if (parked && (!gp104_dma_prepared(p) ||
                   (p->gp104_runtime_published && !gp104_userd_complete(p))))
        return -ESTALE;
    return 0;
}

static int gp104_issue_ticket(struct nv_rs_pci *p)
{
    static DEFINE_MUTEX(ticket_lock);
    static u64 last_ticket;
    int error = 0;

    mutex_lock(&ticket_lock);
    if (last_ticket == ~(u64)0)
        error = -EOVERFLOW;
    else {
        /* Only the lender runs on the probe task. RM takes its task
         * identity under access on the first (and only) begin. */
        p->gp104_task = p->gp104_runtime ? NULL : (void *)current;
        p->gp104_ticket = ++last_ticket;
    }
    mutex_unlock(&ticket_lock);
    return error;
}

int nv_rs_pci_open_gp104_compute(struct pci_dev *pdev, struct nv_rs_pci **out)
{
    struct nv_rs_pci *p = NULL;
    u32 primary;
    int error;

    if (!out)
        return -EINVAL;
    *out = NULL;
    if (!pdev || !gp104_compute_active(pdev))
        return -ENODEV;
    /* PCI probe, before registration. Never resume or displace a console. */
    pm_runtime_get_noresume(&pdev->dev);
    if (!pci_cfg_access_trylock(pdev)) {
        error = -EBUSY;
        goto put_power;
    }
    error = gp104_compute_active(pdev) ?
            nv_rs_pci_open_mode(pdev, &p, NV_RS_GP104_COMPUTE) : -ESTALE;
    if (!error) {
        error = nv_rs_pci_gp104_claim_framebuffer(p, &primary);
        if (!error)
            error = primary ? -EBUSY : gp104_compute_owned(p, false);
    }
    if (!error)
        error = gp104_issue_ticket(p);
    pci_cfg_access_unlock(pdev);
    if (!error) {
        *out = p;
        return 0;
    }
    nv_rs_pci_put(p);
put_power:
    pm_runtime_put_noidle(&pdev->dev);
    return error;
}

/* stock divergence SD-33. The Linux RM owner accepts a transferred
 * BOOTFB, never an overlapping unowned display. The opt-in probe must
 * obtain the independent GPU grants before it requests this transfer. */
int nv_rs_pci_open_gp104_runtime(struct pci_dev *pdev, struct nv_rs_pci **out,
                                 unsigned int initial_mode)
{
    u32 sample;
    int error;

    if (!out)
        return -EINVAL;
    *out = NULL;
    /* Bind the probe's validated mode to this private allocation, never
     * to a global parameter consulted by a later call. */
    if (initial_mode != 0 && initial_mode != 1 && initial_mode != 3 &&
        initial_mode != 5 && initial_mode != 13 && initial_mode != 29 &&
        initial_mode != 61 && initial_mode != 125 &&
        (initial_mode != 133 || !nv_rs_gp104_rm_client_gr()))
        return -EINVAL;
    if (!pdev || !gp104_pci_active(pdev) || !nv_rs_pci_is_primary_display(pdev))
        return -ENODEV;
    if (!pci_cfg_access_trylock(pdev))
        return -EBUSY;
    /* No ReBAR, relaxed ordering change or earlier binding's DMA drain. */
    error = gp104_config_bars_current(pdev) && !nv_rs_dma_pci_sample(pdev, &sample) ?
            nv_rs_pci_open_mode(pdev, out, NV_RS_GP104_RUNTIME) : -ESTALE;
    if (!error) {
        (*out)->gp104_client_gr = (initial_mode == 133);
        (*out)->gp104_context_prefix = (initial_mode == 125);
        (*out)->gp104_dma_allowed = (initial_mode == 61 || initial_mode == 125);
        (*out)->gp104_execute = (initial_mode == 29 || (*out)->gp104_dma_allowed);
    }
    pci_cfg_access_unlock(pdev);
    return error;
}

/* Still private, under the probe's device lock and active power reference.
 * No resource claims, DMA writes or platform removal on a passive check. */
static int gp104_runtime_prepare(struct nv_rs_pci *p, bool transfer)
{
#if defined(NV_RS_HAVE_SYSFB_PRIMARY_DISPLAY) && defined(NV_RS_HAVE_LINUX_APERTURE_H) && IS_ENABLED(CONFIG_APERTURE_HELPERS)
    struct nv_rs_gp104_screen screen = {0};
    u32 primary;
    int error;

    if (!p || !p->gp104_pending_enable || p->gp104_ticket || p->gp104_probe_claim ||
        p->dma_users || gp104_framebuffer_busy(p))
        return -EINVAL;
    if (!pci_cfg_access_trylock(p->pdev))
        return -EBUSY;
    error = -ESTALE;
    if (!gp104_pci_current(p, true))
        goto out;
    error = gp104_capture_screen(p->pdev, &screen);
    if (error || !transfer)
        goto out;
    error = pci_enable_device_mem(p->pdev);
    if (error)
        goto out;
    p->gp104_pending_enable = false;
    error = nv_rs_pci_prepare_dma(p);
    if (error)
        goto out;
    if (!gp104_pci_current(p, true)) {
        error = -ESTALE;
        goto out;
    }
    /* The shared handoff checks the platform child immediately before
     * eviction. A successful removal must also leave no such child. */
    error = nv_rs_pci_gp104_handoff(p);
    if (error)
        goto out;
    error = nv_rs_pci_gp104_claim_framebuffer(p, &primary);
    if (!error)
        error = primary ? gp104_compute_owned(p, false) : -ESTALE;
    if (!error)
        error = gp104_issue_ticket(p);
    if (!error)
        pm_runtime_get_noresume(&p->pdev->dev);
out:
    pci_cfg_access_unlock(p->pdev);
    return error;
#else
    (void)p;
    (void)transfer;
    return -EOPNOTSUPP;
#endif
}

int nv_rs_pci_gp104_runtime_ready(struct nv_rs_pci *p)
{
    return gp104_runtime_prepare(p, false);
}

int nv_rs_pci_gp104_runtime_handoff(struct nv_rs_pci *p)
{
    return gp104_runtime_prepare(p, true);
}

static int gp104_compute_lock_cfg(struct nv_rs_pci *p, bool begin)
{
    int error;

    if (!p->gp104_runtime && p->gp104_compute == COMPUTE_READY &&
        p->gp104_task != (void *)current)
        return -EACCES;
    /* Pre-registration BAR0 reads precede DMA preparation. Neither
     * transfer nor runtime may begin without that registration. */
    if (p->gp104_compute != COMPUTE_READY || (begin && !gp104_dma_prepared(p)) ||
        !pci_cfg_access_trylock(p->pdev))
        return -EBUSY;
    error = gp104_compute_owned(p, false);
    if (error) {
        pci_cfg_access_unlock(p->pdev);
        gp104_compute_finish_locked(p, false);
    }
    return error;
}

static int gp104_begin(struct nv_rs_pci *p, u64 *token, struct nv_rs_gp104_screen *s)
{
    int error;

    if (!token)
        return -EINVAL;
    *token = 0;
    if (!p || !p->gp104_ticket || p->gp104_runtime != !!s)
        return -ENODEV;
    mutex_lock(&p->access);
    error = gp104_compute_lock_cfg(p, true);
    if (error)
        goto out;
    if (s)
        p->gp104_task = (void *)current;
    p->gp104_compute = COMPUTE_HELD;
    error = nv_rs_pci_quiesce_dma_locked(p);
    if (!error)
        error = gp104_compute_owned(p, true);
    if (!error && !try_module_get(THIS_MODULE))
        error = -ENODEV;
    if (error) {
        gp104_compute_finish_locked(p, false);
    } else {
        /* Retain the BAR claims and code even if the operation is forgotten.
         * The caller's GPU reference pins its own independent inventory. */
        kref_get(&p->refs);
        *token = p->gp104_ticket;
        if (s)
            *s = p->gp104_screen;
    }
out:
    mutex_unlock(&p->access);
    return error;
}

int nv_rs_pci_gp104_compute_begin(struct nv_rs_pci *p, u64 *token)
{
    return gp104_begin(p, token, NULL);
}

int nv_rs_pci_gp104_runtime_begin(struct nv_rs_pci *p, struct nv_rs_gp104_screen *s)
{
    u64 token;

    if (!s)
        return -EINVAL;
    *s = (struct nv_rs_gp104_screen){0};
    return gp104_begin(p, &token, s);
}

static int gp104_compute_task_locked(struct nv_rs_pci *p)
{
    if (p->gp104_compute != COMPUTE_HELD)
        return -ESTALE;
    return p->gp104_task == (void *)current ? 0 : -EACCES;
}

/* Recheck inside every process BAR0 access too. A lifecycle callback could
 * revoke between the Rust check and this mutex. No implicit second begin. */
static int gp104_compute_access_locked(struct nv_rs_pci *p)
{
    int error = gp104_compute_task_locked(p);

    if (error)
        return error;
    error = gp104_compute_owned(p, true);
    if (error) {
        /* An unexpected MASTER/TRPND sample on our still-owned function
         * needs containment. Never report a drain or enable a retry. */
        if (error == -EBUSY)
            (void)nv_rs_pci_bus_master_locked(p, false);
        gp104_compute_finish_locked(p, false);
    }
    return error;
}

/* The full boundary check also covers readiness and the two USERD echoes.
 * The owner retains the configuration lock across this entire interval. */
static int gp104_compute_boundary_locked(struct nv_rs_pci *p)
{
    int error = gp104_compute_access_locked(p);

    if (!error && (!gp104_config_bars_current(p->pdev) ||
                   (p->gp104_runtime && !gp104_runtime_display_current(p)))) {
        gp104_compute_finish_locked(p, false);
        error = -ESTALE;
    }
    return error;
}

enum gp104_compute_op { GP104_CHECK, GP104_DRAIN, GP104_RETIRE, GP104_ABANDON };

static int gp104_compute_call(struct nv_rs_pci *p, u64 token, enum gp104_compute_op op,
                              bool runtime)
{
    int error;

    if (!p || !token || p->gp104_ticket != token || p->gp104_runtime != runtime)
        return -ESTALE;
    if (op == GP104_CHECK || op == GP104_DRAIN) {
        if (!mutex_trylock(&p->access))
            return -EBUSY;
    } else {
        mutex_lock(&p->access);
    }
    if (op == GP104_ABANDON) {
        error = p->gp104_compute == COMPUTE_REVOKED ? 0 : gp104_compute_task_locked(p);
        if (!error)
            gp104_compute_finish_locked(p, false);
    } else {
        error = gp104_compute_boundary_locked(p);
        if (!error && op != GP104_CHECK &&
            (p->bar1 || p->gp104_shared_active || p->gp104_dma_master_active))
            error = -EBUSY;
        if (!error && op == GP104_RETIRE && (p->gp104_dma_context || p->gp104_client_context))
            error = -EBUSY;
        if (!error && op != GP104_CHECK) {
            /* Outside the SM61 window verify MASTER off and TRPND clear before
             * and after the existing non-sleeping disable/readback path. */
            error = nv_rs_pci_bus_master_locked(p, false);
            if (error)
                gp104_compute_finish_locked(p, false);
            else
                error = gp104_compute_boundary_locked(p);
        }
        /* Only a post-STOP drain on this worker's published PUT can
         * authorize the read-only, empty-list USERD observation. */
        if (!error && runtime && op == GP104_DRAIN && p->gp104_execute &&
            p->gp104_runtime_published && p->gp104_put_confirmed == token)
            p->gp104_drained_ticket = token;
        if (!error && op == GP104_RETIRE)
            gp104_compute_finish_locked(p, true);
    }
    mutex_unlock(&p->access);
    if (!error && op == GP104_RETIRE) {
        nv_rs_pci_put(p);
        module_put(THIS_MODULE);
    }
    return error;
}

int nv_rs_pci_gp104_compute_current(struct nv_rs_pci *p, u64 token)
{
    return gp104_compute_call(p, token, GP104_CHECK, false);
}

int nv_rs_pci_gp104_compute_drain(struct nv_rs_pci *p, u64 token)
{
    return gp104_compute_call(p, token, GP104_DRAIN, false);
}

int nv_rs_pci_gp104_compute_end(struct nv_rs_pci *p, u64 token)
{
    return gp104_compute_call(p, token, GP104_RETIRE, false);
}

int nv_rs_pci_gp104_compute_abandon(struct nv_rs_pci *p, u64 token)
{
    return gp104_compute_call(p, token, GP104_ABANDON, false);
}

int nv_rs_pci_gp104_runtime_current(struct nv_rs_pci *p)
{
    return gp104_compute_call(p, p ? p->gp104_ticket : 0, GP104_CHECK, true);
}

/* Only the powered worker may operate this one-shot grant. Publication
 * follows acquisition of the FECS event. No private GP_PUT is valid. */
static bool gp104_client_owner(struct nv_rs_pci *p)
{
    return p->gp104_client_gr && p->gp104_runtime && p->gp104_ticket &&
           !p->gp104_context_prefix && !p->gp104_execute && !p->gp104_dma_allowed &&
           !p->gp104_dma_context && !p->gp104_dma_allocated &&
           !p->gp104_put_ticket && !p->gp104_put_confirmed &&
           !gp104_compute_task_locked(p);
}

#ifndef NV_RS_PCI_HOST_FIXTURE
static bool gp104_client_held(struct nv_rs_pci *p)
{
    return p->gp104_client_context && p->gp104_dma_domain && gp104_dma_strict(p) &&
           !p->bar1 && !p->bar1_length && gp104_userd_complete(p);
}

/* Retain the exact 64 KiB coherent allocation, under the probe's original
 * context. The caller pins its root and translations separately in UVM.
 * The DMA context never acquires the PCI access lock in this lookup. */
static bool gp104_client_mapped(struct nv_rs_pci *p)
{
    void *cpu;
    u64 bytes;

    return gp104_client_held(p) && nv_rs_dma_context_live(p->gp104_client_context) == 1 &&
           !nv_rs_dma_cpu_ptr(p->gp104_client_context, &p->gp104_client_backing,
                              &p->gp104_client_mapping, &cpu, &bytes) && cpu && bytes == 0x10000;
}

/* This window is disjoint from the SM61 single-channel probe. Check the
 * six parked lists and the GR list independently of the Rust engine. */
static bool gp104_client_lists(struct nv_rs_pci *p, bool powered, bool running)
{
    unsigned int i;

    if (p->length < 0x2630 + sizeof(u32) ||
        readl(p->bar0 + 0x200) != (powered ? 0x400071e1 : 0x40007121) ||
        readl(p->bar0 + 0x2630) != (running ? 0x7e : 0x7f) ||
        readl(p->bar0 + 0x2284) != (running ? 9 : 0))
        return false;
    for (i = 1; i < 7; ++i)
        if (readl(p->bar0 + 0x2284 + i * 8))
            return false;
    return true;
}

/* Mode 133, dedicated CE2/3 only. The parked GR window keeps its original
 * checks. Rust programs hardware. PCI witnesses both sides of each serialized
 * change independently, including the bases of lists it did not lend.
 * _nv027760rm decodes the four PBDMA routes. _nv028277rm uses one scheduler
 * inhibit per list. _nv028203rm submits VRAM page numbers and 8-byte entries
 * (_nv040406rm), and _nv028191rm polls the status at 0x2284 + 8 * list.
 * In this profile each active CE channel has its own one-member TSG. */
static bool gp104_client_routes(struct nv_rs_pci *p)
{
    return p->length >= 0x2638 + sizeof(u32) && (readl(p->bar0 + 0x2004) & 0xff) == 4 &&
           readl(p->bar0 + 0x2390) == 1 && readl(p->bar0 + 0x2394) == 1 &&
           readl(p->bar0 + 0x2398) == 0x26 && readl(p->bar0 + 0x239c) == 0x58 &&
           !readl(p->bar0 + 0x2638);
}

/* replacement == 7 checks an unchanged image. For a publication, compare
 * exactly one proposed replacement before committing any software state. */
static bool gp104_client_ce_image(struct nv_rs_pci *p, bool running, u32 replacement)
{
    unsigned int i;
    u32 parked = running ? 0x7e : 0x7f;

    if ((replacement && (replacement < 5 || replacement > 7)) ||
        !gp104_session_enabled() || p->gp104_ce_ticket != p->gp104_ticket ||
        p->gp104_ce_pending != (replacement == 7 ? 0 : replacement) ||
        !gp104_client_routes(p) ||
        readl(p->bar0 + 0x200) != 0x406071e1)
        return false;
    for (i = 0; i < 7; ++i) {
        u32 length = !i && running ? 9 : 0;
        u32 page = p->gp104_ce_page[i];

        if (i == replacement) {
            u32 index = !i ? !running : p->gp104_ce_flip[i - 5];

            page = p->gp104_ce_buffers[i][index];
            if (page == p->gp104_ce_page[i])
                return false;
        }
        if (i >= 5) {
            u32 mask = i == replacement ? p->gp104_ce_target : p->gp104_ce_mask[i - 5];

            if (mask > 15 || (mask && !running))
                return false;
            if (mask)
                parked &= ~(1u << i);
            while (mask) {
                mask &= mask - 1;
                length += 2;
            }
        }
        if (readl(p->bar0 + 0x2280 + i * 8) != page ||
            readl(p->bar0 + 0x2284 + i * 8) != length)
            return false;
    }
    return readl(p->bar0 + 0x2630) == parked && !readl(p->bar0 + 0x2638);
}

static bool gp104_client_ce_empty(struct nv_rs_pci *p)
{
    return !p->gp104_ce_pending && !p->gp104_ce_mask[0] && !p->gp104_ce_mask[1];
}

/* Both GR changes precede or follow all CE transactions. Never derive
 * idleness from a disappearing list after unconfirmed retirement. */
static bool gp104_client_gr_image(struct nv_rs_pci *p, bool running, bool change)
{
    if (gp104_session_enabled() != !!p->gp104_ce_ticket || !gp104_client_ce_empty(p))
        return false;
    if (!p->gp104_ce_ticket)
        return gp104_client_lists(p, true, running);
    if (!gp104_client_ce_image(p, running, change ? 0 : 7))
        return false;
    if (change)
        p->gp104_ce_page[0] = p->gp104_ce_buffers[0][running ? 0 : 1];
    return true;
}

/* Serialize revocation with every phase transition. A rejected request
 * from a different task cannot revoke the real worker's ticket. */
static int gp104_client_enter(struct nv_rs_pci *p)
{
    int error;

    if (!p)
        return -EINVAL;
    if (!mutex_trylock(&p->access))
        return -EBUSY;
    if (!gp104_client_owner(p)) {
        mutex_unlock(&p->access);
        return -EACCES;
    }
    error = gp104_compute_boundary_locked(p);
    if (!error && !gp104_userd_complete(p))
        error = -ESTALE;
    if (error) {
        gp104_compute_finish_locked(p, false);
        mutex_unlock(&p->access);
    }
    return error;
}

static int gp104_client_leave(struct nv_rs_pci *p, int error)
{
    if (error)
        gp104_compute_finish_locked(p, false);
    mutex_unlock(&p->access);
    return error;
}
#endif

/* One-shot capture before dedicated engines are enabled. The native
 * Max-Q layout reserves [main.end, dummy.start) = [1fe839000,1fec39000)
 * for the original legacy list allocations. bind_fifo and Stop::reserve
 * replace them with 14 requests, each rounded to a 64 KiB granule by
 * InternalHeap::allocate, descending from top in first-engine order.
 * The 14 distinct aligned bases must exactly cover those grants. */
int nv_rs_pci_gp104_client_ce_prepare(struct nv_rs_pci *p, const u64 *pairs)
{
#ifdef NV_RS_PCI_HOST_FIXTURE
    (void)p; (void)pairs;
    return -EOPNOTSUPP;
#else
    unsigned int i;
    u32 seen = 0;
    int error = gp104_client_enter(p);

    if (error)
        return error;
    if (!gp104_session_enabled() || !pairs || p->gp104_ce_ticket ||
        !p->gp104_runtime_published || !p->gp104_shared_active ||
        p->gp104_dma_master_active || p->gp104_dma_master_used ||
        p->gp104_client_phase != GP104_CLIENT_ENGINES ||
        !gp104_client_mapped(p) || !gp104_client_ce_empty(p) ||
        !gp104_client_lists(p, true, false) || !gp104_client_routes(p))
        return gp104_client_leave(p, -ESTALE);
    for (i = 0; i < 14; ++i) {
        u64 base = pairs[i];
        u32 slot;

        if (base < 0x1feb50000ULL || base > 0x1fec20000ULL || (base & 0xffff))
            return gp104_client_leave(p, -ESTALE);
        slot = 1u << ((base - 0x1feb50000ULL) >> 16);
        if (seen & slot)
            return gp104_client_leave(p, -ESTALE);
        seen |= slot;
        p->gp104_ce_buffers[i / 2][i % 2] = base >> 12;
    }
    for (i = 0; i < 7; ++i) {
        u32 page = readl(p->bar0 + 0x2280 + 8 * i);

        if (page == U32_MAX || ((!i || i >= 5) && page == p->gp104_ce_buffers[i][0]))
            return gp104_client_leave(p, -ESTALE);
        p->gp104_ce_page[i] = page;
    }
    p->gp104_ce_ticket = p->gp104_ticket;
    return gp104_client_leave(p, 0);
#endif
}

/* Worker-only, paired at Verify and Confirm. Acknowledgements for another
 * list, a different channel or an old buffer never commit the transition.
 * A failed worker must use client_abort even if it did not reach Confirm. */
int nv_rs_pci_gp104_client_ce(struct nv_rs_pci *p, u32 list, u32 before, u32 after,
                              u64 base, bool complete)
{
#ifdef NV_RS_PCI_HOST_FIXTURE
    (void)p; (void)list; (void)before; (void)after; (void)base; (void)complete;
    return -EOPNOTSUPP;
#else
    u32 diff = before ^ after;
    int error = gp104_client_enter(p);

    if (error)
        return error;
    if (!gp104_session_enabled() || p->gp104_ce_ticket != p->gp104_ticket ||
        !p->gp104_runtime_published || !p->gp104_shared_active ||
        !p->gp104_dma_master_active || !p->gp104_dma_master_used ||
        p->gp104_client_phase != GP104_CLIENT_RUNNING || !gp104_client_mapped(p) ||
        list < 5 || list > 6 || (before | after) > 15 || !diff || (diff & (diff - 1)) ||
        p->gp104_ce_mask[list - 5] != before ||
        base != ((u64)p->gp104_ce_buffers[list][p->gp104_ce_flip[list - 5]] << 12) ||
        p->gp104_ce_page[list] == base >> 12)
        return gp104_client_leave(p, -ESTALE);
    if (!complete) {
        if (!gp104_client_ce_image(p, true, 7))
            return gp104_client_leave(p, -ESTALE);
        p->gp104_ce_pending = list;
        p->gp104_ce_target = after;
    } else {
        if (p->gp104_ce_pending != list || p->gp104_ce_target != after ||
            !gp104_client_ce_image(p, true, list))
            return gp104_client_leave(p, -ESTALE);
        p->gp104_ce_page[list] = base >> 12;
        p->gp104_ce_flip[list - 5] ^= 1;
        p->gp104_ce_mask[list - 5] = after;
        p->gp104_ce_pending = 0;
        p->gp104_ce_target = 0;
    }
    return gp104_client_leave(p, 0);
#endif
}

int nv_rs_pci_gp104_client_loan(struct nv_rs_pci *p, struct nv_rs_dma_context *ctx, bool start)
{
#ifdef NV_RS_PCI_HOST_FIXTURE
    (void)p; (void)ctx; (void)start;
    return -EOPNOTSUPP;
#else
    int error = gp104_client_enter(p);

    if (error)
        return error;
    if (!ctx || !nv_rs_dma_gp104_prepared(ctx, p) ||
        p->gp104_shared_active || p->gp104_dma_master_active)
        return gp104_client_leave(p, -ESTALE);
    if (start) {
        if (p->gp104_client_phase != GP104_CLIENT_NEW || p->gp104_runtime_published ||
            p->gp104_client_context || p->gp104_dma_domain || p->gp104_dma_master_used ||
            !gp104_dma_strict(p))
            return gp104_client_leave(p, -EACCES);
        p->gp104_dma_domain = iommu_get_domain_for_dev(&p->pdev->dev);
        p->gp104_client_context = ctx;
        if (!gp104_client_held(p))
            return gp104_client_leave(p, -ESTALE);
        p->gp104_client_phase = GP104_CLIENT_LOANED;
    } else {
        /* Either a pre-publication allocation failed or the exact EVENT
         * was withdrawn. The original C context must be empty again. */
        if ((p->gp104_client_phase != GP104_CLIENT_LOANED &&
             p->gp104_client_phase != GP104_CLIENT_RETIRING) ||
            ctx != p->gp104_client_context || !gp104_client_held(p))
            return gp104_client_leave(p, -ESTALE);
        p->gp104_client_context = NULL;
        p->gp104_dma_domain = NULL;
        p->gp104_client_phase = GP104_CLIENT_DONE;
    }
    return gp104_client_leave(p, 0);
#endif
}

int nv_rs_pci_gp104_client_event(struct nv_rs_pci *p, struct nv_rs_dma_context *ctx,
                                 const struct nv_rs_dma_backing *b,
                                 const struct nv_rs_dma_mapping *m, bool start)
{
#ifdef NV_RS_PCI_HOST_FIXTURE
    (void)p; (void)ctx; (void)b; (void)m; (void)start;
    return -EOPNOTSUPP;
#else
    int error = gp104_client_enter(p);

    if (error)
        return error;
    if (!gp104_client_held(p) || p->gp104_shared_active || p->gp104_dma_master_active ||
        ctx != p->gp104_client_context || !b || !m || !b->token || b->cpu_token != b->token ||
        b->coherent != 1 || b->reserved || b->alignment != 4096 || b->bytes != 0x10000 ||
        m->token != b->token || m->bytes != b->bytes || !m->address || (m->address & 4095) ||
        m->address > U32_MAX - (0x10000 - 1))
        return gp104_client_leave(p, -ESTALE);
    if (start) {
        if (p->gp104_client_phase != GP104_CLIENT_LOANED || p->gp104_runtime_published)
            return gp104_client_leave(p, -EACCES);
        p->gp104_client_backing = *b;
        p->gp104_client_mapping = *m;
        if (!gp104_client_mapped(p))
            return gp104_client_leave(p, -ESTALE);
        p->gp104_client_phase = GP104_CLIENT_MAPPED;
    } else {
        /* An unused published event needs no artificial engine cycle. */
        if ((p->gp104_client_phase != GP104_CLIENT_MAPPED &&
             p->gp104_client_phase != GP104_CLIENT_STOPPED) ||
            p->gp104_dma_master_used != (p->gp104_client_phase == GP104_CLIENT_STOPPED) ||
            b->token != p->gp104_client_backing.token ||
            m->address != p->gp104_client_mapping.address || !gp104_client_mapped(p))
            return gp104_client_leave(p, -ESTALE);
        p->gp104_client_phase = GP104_CLIENT_RETIRING;
        p->gp104_client_backing = (struct nv_rs_dma_backing){0};
        p->gp104_client_mapping = (struct nv_rs_dma_mapping){0};
    }
    return gp104_client_leave(p, 0);
#endif
}

int nv_rs_pci_gp104_client_current(struct nv_rs_pci *p, bool scheduling)
{
#ifdef NV_RS_PCI_HOST_FIXTURE
    int error;

    if (!p || !mutex_trylock(&p->access))
        return -EBUSY;
    error = !scheduling && gp104_client_owner(p) ? gp104_compute_boundary_locked(p) : -EACCES;
    mutex_unlock(&p->access);
    return error;
#else
    int error = gp104_client_enter(p);

    if (error)
        return error;
    if (p->gp104_client_context && !gp104_client_held(p))
        return gp104_client_leave(p, -ESTALE);
    if (!scheduling) {
        /* No unfinished CE transaction may escape the worker. */
        if (p->gp104_ce_pending ||
            (p->gp104_ce_ticket && p->gp104_client_phase == GP104_CLIENT_RUNNING &&
             (!gp104_client_mapped(p) || !gp104_client_ce_image(p, true, 7))))
            return gp104_client_leave(p, -ESTALE);
        return gp104_client_leave(p, 0);
    }
    if (!p->gp104_runtime_published || !p->gp104_shared_active ||
        !p->gp104_dma_master_active || !p->gp104_dma_master_used ||
        !gp104_client_mapped(p))
        return gp104_client_leave(p, -EACCES);
    /* The worker checks once before submitting, then again with the
     * active group, and once more immediately before withdrawal. */
    if (p->gp104_client_phase == GP104_CLIENT_MASTER) {
        if (!gp104_client_gr_image(p, false, false))
            return gp104_client_leave(p, -ESTALE);
        p->gp104_client_phase = GP104_CLIENT_ARMED;
    } else if (p->gp104_client_phase == GP104_CLIENT_ARMED) {
        if (!gp104_client_gr_image(p, true, true))
            return gp104_client_leave(p, -ESTALE);
        p->gp104_client_phase = GP104_CLIENT_RUNNING;
    } else if (p->gp104_client_phase != GP104_CLIENT_RUNNING ||
               !gp104_client_gr_image(p, true, false)) {
        return gp104_client_leave(p, -ESTALE);
    }
    return gp104_client_leave(p, 0);
#endif
}

int nv_rs_pci_gp104_client_engines(struct nv_rs_pci *p, bool start)
{
#ifdef NV_RS_PCI_HOST_FIXTURE
    (void)p; (void)start;
    return -EOPNOTSUPP;
#else
    int error = gp104_client_enter(p);

    if (error)
        return error;
    if (!p->gp104_runtime_published || p->gp104_shared_active == start ||
        p->gp104_dma_master_active || p->gp104_dma_master_used == start ||
        p->gp104_client_phase != (start ? GP104_CLIENT_MAPPED : GP104_CLIENT_DRAINED) ||
        !gp104_client_mapped(p) || !gp104_client_lists(p, false, false))
        return gp104_client_leave(p, -ESTALE);
    if (!gp104_client_ce_empty(p) ||
        (start ? p->gp104_ce_ticket != 0 :
         (gp104_session_enabled() != !!p->gp104_ce_ticket ||
          (p->gp104_ce_ticket && p->gp104_ce_ticket != p->gp104_ticket))))
        return gp104_client_leave(p, -ESTALE);
    p->gp104_ce_ticket = 0;
    p->gp104_shared_active = start;
    p->gp104_client_phase = start ? GP104_CLIENT_ENGINES : GP104_CLIENT_STOPPED;
    return gp104_client_leave(p, 0);
#endif
}

/* A Rust-side timeout or bad readback is terminal too. Revoke the
 * worker grant and drain MASTER without giving back the EVENT mapping. */
int nv_rs_pci_gp104_client_abort(struct nv_rs_pci *p)
{
#ifdef NV_RS_PCI_HOST_FIXTURE
    (void)p;
    return -EOPNOTSUPP;
#else
    int error = gp104_client_enter(p);

    if (error)
        return error;
    return gp104_client_leave(p, -ESTALE);
#endif
}

int nv_rs_pci_gp104_client_master(struct nv_rs_pci *p, bool start)
{
#ifdef NV_RS_PCI_HOST_FIXTURE
    (void)p; (void)start;
    return -EOPNOTSUPP;
#else
    int error = gp104_client_enter(p);

    if (error)
        return error;
    if (!p->gp104_runtime_published || !p->gp104_shared_active ||
        p->gp104_dma_master_active == start || p->gp104_dma_master_used == start ||
        p->gp104_client_phase != (start ? GP104_CLIENT_ENGINES : GP104_CLIENT_RUNNING) ||
        !gp104_client_mapped(p) || !gp104_client_gr_image(p, false, !start))
        return gp104_client_leave(p, -ESTALE);
    if (start) {
        dma_wmb();
        p->gp104_dma_master_used = true;
        p->gp104_dma_master_active = true;
        p->gp104_client_phase = GP104_CLIENT_MASTER;
        pci_set_master(p->pdev);
    } else {
        error = gp104_dma_stop_locked(p);
        if (error)
            return gp104_client_leave(p, error);
        p->gp104_client_phase = GP104_CLIENT_DRAINED;
    }
    /* Recheck command/TRPND, the same domain and the empty parked lists
     * after the transition. On uncertainty retain the complete loan. */
    error = gp104_compute_boundary_locked(p);
    if (!error && (!gp104_client_mapped(p) || !gp104_client_gr_image(p, false, false)))
        error = -ESTALE;
    return gp104_client_leave(p, error);
#endif
}

static bool gp104_execution_ticket_locked(struct nv_rs_pci *p, bool posted)
{
    if (!p->gp104_runtime || !p->gp104_execute || !p->gp104_runtime_published ||
        !p->gp104_ticket)
        return false;
    if (posted)
        return !p->gp104_put_ticket && p->gp104_put_confirmed == p->gp104_ticket;
    return !p->gp104_put_confirmed && p->gp104_put_ticket == p->gp104_ticket;
}

/* Keep the lease non-retirable across the entire CE window, including
 * partial enables, failed PUT and uncertain shutdown. Rust checks the
 * engine tags and the saved controls. Independently require empty list 0,
 * all lists suspended and only the already-owned GR/SEC2 baseline here. */
int nv_rs_pci_gp104_private_engines(struct nv_rs_pci *p, bool start)
{
    int error = -EACCES;

    if (!p)
        return -EINVAL;
    if (!mutex_trylock(&p->access))
        return -EBUSY;
    if (p->gp104_shared_active == start || !gp104_execution_ticket_locked(p, !start))
        goto out;
    error = gp104_compute_boundary_locked(p);
    if (error)
        goto out;
    if (p->bar1 || p->length < 0x2630 + sizeof(u32) ||
        readl(p->bar0 + 0x2630) != 0x7f || readl(p->bar0 + 0x2284) ||
        readl(p->bar0 + 0x200) != 0x40007121) {
        error = -ESTALE;
        goto out;
    }
    p->gp104_shared_active = start;
out:
    mutex_unlock(&p->access);
    return error;
}

enum gp104_userd_op {
    GP104_USERD_POST, GP104_USERD_ACTIVE, GP104_USERD_SUSPENDED, GP104_USERD_WITHDRAWN
};

/* _nv028338rm waits for PENDING (bit 20) to clear. The type can
 * remain latched. Accept only zero or our completed TSG 0 request. */
static bool gp104_private_preempt_done(struct nv_rs_pci *p)
{
    u32 value = readl(p->bar0 + 0x2634);

    return value == 0 || value == 0x01000000;
}

/* _nv027787rm list 0 status and _nv028277rm scheduler mask. Check
 * the USERD base with the CCSR state appropriate to this window. */
static bool gp104_private_window_locked(struct nv_rs_pci *p, enum gp104_userd_op op)
{
    u32 ccsr;

    /* After _nv027719rm there is no enabled channel to query. Require
     * independent evidence of withdrawal on both sides of the read. */
    if (op == GP104_USERD_WITHDRAWN)
        return gp104_private_preempt_done(p) && !readl(p->bar0 + 0x2284) &&
               readl(p->bar0 + 0x2630) == 0x7f && readl(p->bar0 + 0x200) == 0x40007121 &&
               readl(p->bar0 + 0x2254) == 0x10000200 && !readl(p->bar0 + 0x800000) &&
               !readl(p->bar0 + 0x800004) && gp104_private_preempt_done(p);
    if (readl(p->bar0 + 0x2284) != 2 ||
        readl(p->bar0 + 0x2630) != (op == GP104_USERD_ACTIVE ? 0x7e : 0x7f) ||
        readl(p->bar0 + 0x200) != 0x400071e1)
        return false;
    if (op == GP104_USERD_POST)
        return true;
    if (readl(p->bar0 + 0x2254) != 0x10000200)
        return false;
    ccsr = readl(p->bar0 + 0x800004);
    return ccsr != U32_MAX && (ccsr >> 20) != 0xbad && (ccsr & 1);
}

/* Stock divergence SD-34. Only the closing worker can stage the private
 * two-entry list after RM publication. Rust verifies its base, channel,
 * mappings, command and signal. The final adapter veto holds access across
 * the whole transaction, including unmap. Never install this temporary
 * mapping in p->bar1 or grant general writes through the USERD echo path.
 *
 * 580.178.04 libcuda 0x460be3 / 0x433f00 / 0x460c31: SFENCE, one dword
 * GP_PUT at +0x8c, SFENCE. The posted-write readback is not completion.
 * With an output buffer, only observe the published slot on that ticket. */
static int gp104_private_userd(struct nv_rs_pci *p, u32 sample[3], enum gp104_userd_op op)
{
    const unsigned int page = 4096, gp_put = 0x8c, slot = 512;
    void __iomem *userd;
    unsigned int offset;
    u32 gp_get = 0, get = 0, put = 0;
    int bar, error = -EACCES;

    if (!p || (sample == NULL) != (op == GP104_USERD_POST))
        return -EINVAL;
    if (!mutex_trylock(&p->access))
        return -EBUSY;
    if (!gp104_execution_ticket_locked(p, sample != NULL))
        goto out;
    error = gp104_compute_boundary_locked(p);
    if (error)
        goto out;
    if (op == GP104_USERD_WITHDRAWN ?
        (p->gp104_shared_active || p->gp104_drained_ticket != p->gp104_ticket || p->bar1) :
        !p->gp104_shared_active) {
        error = -EACCES;
        goto out;
    }
    /* Consume before even trying the mapping. A failed operation cannot
     * be retried on this ticket, including a failed posted-write check. */
    if (!sample)
        p->gp104_put_ticket = 0;
    bar = nv_rs_pci_bar_index(p->pdev, 1);
    if (pci_resource_len(p->pdev, bar) < GP104_USERD_VA + page ||
        p->length < (sample ? 0x800004 : 0x2630) + sizeof(u32)) {
        error = -ERANGE;
        goto out;
    }
    userd = pci_iomap_range(p->pdev, bar, GP104_USERD_VA, page);
    if (!userd) {
        error = -ENOMEM;
        goto out;
    }
    error = gp104_compute_boundary_locked(p);
    if (error)
        goto unmap;
    if (sample) {
        /* _nv027839rm reads GP_PUT then GP_GET and only compares Get
         * with Put on equality. SD-34 also records those two data words
         * while GP_GET is still zero, solely to compare against PRAMIN.
         * Neither that pair nor a later suspended sample grants release. */
        if (!gp104_private_window_locked(p, op) || readl(userd + gp_put) != 1) {
            error = -ESTALE;
            goto unmap;
        }
        gp_get = readl(userd + 0x88);
        if (gp_get > 1) {
            error = -ESTALE;
            goto unmap;
        }
        get = readl(userd + 0x44);
        if (get == U32_MAX) {
            error = -ESTALE;
            goto unmap;
        }
        put = readl(userd + 0x40);
        if (put == U32_MAX || !gp104_private_window_locked(p, op))
            error = -ESTALE;
        goto unmap;
    }
    /* The complete cold channel 0 USERD must still be blank, including
     * both pointer pairs checked by _nv027839rm. */
    for (offset = 0; offset < slot; offset += sizeof(u32)) {
        if (readl(userd + offset)) {
            error = -ESTALE;
            goto unmap;
        }
    }
    if (!gp104_private_window_locked(p, op)) {
        error = -ESTALE;
        goto unmap;
    }
    nv_rs_pci_context_wc_flush();
    writel(1, userd + gp_put);
    nv_rs_pci_context_wc_flush();
    if (readl(userd + gp_put) != 1)
        error = -EIO;
unmap:
    pci_iounmap(p->pdev, userd);
    if (!error)
        error = gp104_compute_boundary_locked(p);
    if (!error) {
        if (sample) {
            sample[0] = gp_get;
            sample[1] = get;
            sample[2] = put;
        } else {
            p->gp104_put_confirmed = p->gp104_ticket;
        }
    }
out:
    mutex_unlock(&p->access);
    return error;
}

int nv_rs_pci_gp104_private_put(struct nv_rs_pci *p)
{
    return gp104_private_userd(p, NULL, GP104_USERD_POST);
}

int nv_rs_pci_gp104_private_progress(struct nv_rs_pci *p, u32 sample[3])
{
    return gp104_private_userd(p, sample, GP104_USERD_ACTIVE);
}

int nv_rs_pci_gp104_private_suspended(struct nv_rs_pci *p, u32 sample[3])
{
    return gp104_private_userd(p, sample, GP104_USERD_SUSPENDED);
}

int nv_rs_pci_gp104_private_withdrawn(struct nv_rs_pci *p, u32 sample[3])
{
    return gp104_private_userd(p, sample, GP104_USERD_WITHDRAWN);
}

/* SD-34. The worker lends the sole prepared 32-bit LinuxDma context
 * from KernelGpu. No second mask negotiation or independent PCI owner. */
int nv_rs_pci_gp104_private_dma_bind(struct nv_rs_pci *p, struct nv_rs_dma_context *ctx)
{
#ifdef NV_RS_PCI_HOST_FIXTURE
    (void)p;
    (void)ctx;
    return -EOPNOTSUPP;
#else
    int error = -EACCES;

    if (!p || !ctx)
        return -EINVAL;
    if (!mutex_trylock(&p->access))
        return -EBUSY;
    if (!p->gp104_dma_allowed || p->gp104_dma_context || p->gp104_dma_master_used ||
        !gp104_execution_ticket_locked(p, false))
        goto out;
    error = gp104_compute_boundary_locked(p);
    if (error)
        goto out;
    if (!gp104_dma_strict(p) || !nv_rs_dma_gp104_prepared(ctx, p)) {
        error = -EOPNOTSUPP;
        goto out;
    }
    if (!p->dma_module_pin) {
        if (!try_module_get(THIS_MODULE)) {
            error = -ENODEV;
            goto out;
        }
        p->dma_module_pin = true;
    }
    p->gp104_dma_domain = iommu_get_domain_for_dev(&p->pdev->dev);
    p->gp104_dma_context = ctx;
out:
    mutex_unlock(&p->access);
    return error;
#endif
}

int nv_rs_pci_gp104_private_dma_alloc(struct nv_rs_pci *p, u64 addrs[3])
{
#ifdef NV_RS_PCI_HOST_FIXTURE
    (void)p;
    (void)addrs;
    return -EOPNOTSUPP;
#else
    unsigned int i;
    int error = -EACCES;

    if (!p || !addrs)
        return -EINVAL;
    for (i = 0; i < 3; i++)
        addrs[i] = 0;
    if (!mutex_trylock(&p->access))
        return -EBUSY;
    if (!p->gp104_dma_context || !p->gp104_dma_allowed || !p->dma_module_pin ||
        !gp104_execution_ticket_locked(p, false) || !gp104_dma_strict(p) ||
        p->gp104_dma_allocated || p->gp104_dma_master_used || p->gp104_dma_master_active)
        goto out;
    error = gp104_compute_boundary_locked(p);
    if (error)
        goto out;
    /* A partial allocation poisons this ticket. Only a fresh, empty
     * context can ever enter the allocation loop. */
    if (!nv_rs_dma_gp104_prepared(p->gp104_dma_context, p)) {
        error = -ESTALE;
        goto out;
    }
    for (i = 0; i < 3; i++) {
        struct nv_rs_dma_backing *b = &p->gp104_dma_backing[i];
        struct nv_rs_dma_mapping *m = &p->gp104_dma_mapping[i];
        u64 size;

        error = nv_rs_dma_allocate(p->gp104_dma_context, 4096, 4096, b);
        if (error)
            goto out;
        error = nv_rs_dma_map(p->gp104_dma_context, b, m);
        if (error)
            goto out;
        error = nv_rs_dma_cpu_ptr(p->gp104_dma_context, b, m, &p->gp104_dma_cpu[i], &size);
        if (error)
            goto out;
        if (!b->coherent || size != 4096 || !m->address || (m->address & 4095) ||
            m->address > U32_MAX || m->bytes != size) {
            error = -ERANGE;
            goto out;
        }
        p->gp104_dma_addr[i] = m->address;
    }
    if (p->gp104_dma_addr[0] == p->gp104_dma_addr[1] ||
        p->gp104_dma_addr[0] == p->gp104_dma_addr[2] ||
        p->gp104_dma_addr[1] == p->gp104_dma_addr[2]) {
        error = -EIO;
        goto out;
    }
    p->gp104_dma_allocated = true;
    for (i = 0; i < 3; i++)
        addrs[i] = p->gp104_dma_addr[i];
out:
    mutex_unlock(&p->access);
    return error;
#endif
}

int nv_rs_pci_gp104_private_dma_write(struct nv_rs_pci *p, u32 slot,
                                      u32 start_word, const u32 *words, u32 count)
{
#ifdef NV_RS_PCI_HOST_FIXTURE
    (void)p;
    (void)slot;
    (void)start_word;
    (void)words;
    (void)count;
    return -EOPNOTSUPP;
#else
    __le32 *dst;
    u32 i;
    int error = -EACCES;

    if (!p || !words || (slot != 1 && slot != 2) || count == 0 || count > 64 ||
        start_word > 1024 || count > 1024 - start_word)
        return -EINVAL;
    if (!mutex_trylock(&p->access))
        return -EBUSY;
    if (!p->gp104_dma_allocated || p->gp104_dma_master_active ||
        p->gp104_dma_master_used || !p->gp104_dma_cpu[slot])
        goto out;
    error = gp104_compute_access_locked(p);
    if (error)
        goto out;
    dst = (__le32 *)p->gp104_dma_cpu[slot];
    for (i = 0; i < count; i++)
        WRITE_ONCE(dst[start_word + i], cpu_to_le32(words[i]));
    dma_wmb();
out:
    mutex_unlock(&p->access);
    return error;
#endif
}

int nv_rs_pci_gp104_private_dma_read(struct nv_rs_pci *p, u32 slot,
                                     u32 start_word, u32 *words, u32 count)
{
#ifdef NV_RS_PCI_HOST_FIXTURE
    (void)p;
    (void)slot;
    (void)start_word;
    (void)words;
    (void)count;
    return -EOPNOTSUPP;
#else
    const __le32 *src;
    u32 i;
    int error = -EACCES;

    if (!p || !words || slot >= 3 || count == 0 || count > 64 ||
        start_word > 1024 || count > 1024 - start_word)
        return -EINVAL;
    if (!mutex_trylock(&p->access))
        return -EBUSY;
    if (!p->gp104_dma_allocated || p->gp104_dma_master_active || !p->gp104_dma_cpu[slot] ||
        (p->gp104_dma_master_used && (p->gp104_shared_active ||
                                      p->gp104_drained_ticket != p->gp104_ticket)))
        goto out;
    error = gp104_compute_access_locked(p);
    if (error)
        goto out;
    dma_rmb();
    src = (const __le32 *)p->gp104_dma_cpu[slot];
    for (i = 0; i < count; i++)
        words[i] = le32_to_cpu(READ_ONCE(src[start_word + i]));
out:
    mutex_unlock(&p->access);
    return error;
#endif
}

int nv_rs_pci_gp104_private_dma_master(struct nv_rs_pci *p, bool enable)
{
#ifdef NV_RS_PCI_HOST_FIXTURE
    (void)p;
    (void)enable;
    return -EOPNOTSUPP;
#else
    u32 sample;
    int error = -EACCES;

    if (!p)
        return -EINVAL;
    if (!mutex_trylock(&p->access))
        return -EBUSY;
    if (!p->gp104_runtime || !p->gp104_dma_allowed || !p->gp104_shared_active ||
        !p->gp104_dma_context || !p->gp104_dma_allocated || !p->dma_module_pin ||
        !gp104_execution_ticket_locked(p, true))
        goto out;
    error = gp104_compute_boundary_locked(p);
    if (error)
        goto out;
    if (enable) {
        if (p->gp104_dma_master_active || p->gp104_dma_master_used) {
            error = -EACCES;
            goto out;
        }
        if (!gp104_dma_strict(p) || p->length < 0x100c14 ||
            readl(p->bar0 + 0x2630) != 0x7f || readl(p->bar0 + 0x2284) != 2 ||
            readl(p->bar0 + 0x200) != 0x400071e1 ||
            readl(p->bar0 + 0x100c10) != (u32)(p->gp104_dma_addr[0] >> 8)) {
            error = -ESTALE;
            goto out;
        }
        dma_wmb();
        p->gp104_dma_master_used = true;
        p->gp104_dma_master_active = true;
        pci_set_master(p->pdev);
        if (nv_rs_dma_pci_sample(p->pdev, &sample) || !(sample & PCI_COMMAND_MASTER)) {
            gp104_compute_finish_locked(p, false);
            error = -EIO;
        }
    } else {
        if (!p->gp104_dma_master_active) {
            error = -EACCES;
            goto out;
        }
        if (p->length < 0x2630 + sizeof(u32) ||
            readl(p->bar0 + 0x2630) != 0x7f || readl(p->bar0 + 0x2284) != 0) {
            gp104_compute_finish_locked(p, false);
            error = -ESTALE;
            goto out;
        }
        error = gp104_dma_stop_locked(p);
        if (error)
            gp104_compute_finish_locked(p, false);
    }
out:
    mutex_unlock(&p->access);
    return error;
#endif
}

/* SD-34. The prefix belongs only to the initial 125 lease. The closing
 * worker checks this boundary on both sides of each page-tree update.
 * The existing drain is still required on failure. Never issue a PUT,
 * enable MASTER or reopen a ticket here. */
int nv_rs_pci_gp104_private_context_check(struct nv_rs_pci *p)
{
#ifdef NV_RS_PCI_HOST_FIXTURE
    (void)p;
    return -EOPNOTSUPP;
#else
    int error = -EACCES;

    if (!p)
        return -EINVAL;
    if (!mutex_trylock(&p->access))
        return -EBUSY;
    if (!p->gp104_context_prefix || !p->gp104_dma_allowed || !p->gp104_shared_active ||
        !p->gp104_dma_context || !p->gp104_dma_allocated || !p->dma_module_pin ||
        !p->gp104_dma_master_used || !p->gp104_dma_master_active ||
        !gp104_execution_ticket_locked(p, true))
        goto out;
    /* Recheck task, actual PCI MASTER state, power, BARs and USERD. */
    error = gp104_compute_boundary_locked(p);
    if (error)
        goto out;
    if (!p->gp104_dma_domain || !gp104_dma_strict(p) ||
        !p->gp104_dma_cpu[0] || !p->gp104_dma_addr[0] ||
        (p->gp104_dma_addr[0] & 4095) || p->gp104_dma_addr[0] > U32_MAX ||
        p->length < 0x800008 || !gp104_private_preempt_done(p) ||
        readl(p->bar0 + 0x2630) != 0x7f || readl(p->bar0 + 0x2284) ||
        readl(p->bar0 + 0x200) != 0x400071e1 ||
        readl(p->bar0 + 0x2254) != 0x10000200 ||
        readl(p->bar0 + 0x800000) || readl(p->bar0 + 0x800004) ||
        readl(p->bar0 + 0x100c10) != (u32)(p->gp104_dma_addr[0] >> 8) ||
        !gp104_private_preempt_done(p)) {
        error = -ESTALE;
        goto out;
    }
    error = gp104_compute_boundary_locked(p);
out:
    mutex_unlock(&p->access);
    return error;
#endif
}

int nv_rs_pci_gp104_private_dma_free(struct nv_rs_pci *p)
{
#ifdef NV_RS_PCI_HOST_FIXTURE
    (void)p;
    return -EOPNOTSUPP;
#else
    unsigned int i;
    int error = -EACCES;

    if (!p)
        return -EINVAL;
    if (!mutex_trylock(&p->access))
        return -EBUSY;
    if (!p->gp104_runtime || !p->gp104_dma_allocated || !p->gp104_dma_context ||
        !p->gp104_dma_master_used || p->gp104_dma_master_active || p->gp104_shared_active ||
        p->gp104_drained_ticket != p->gp104_ticket || !gp104_dma_strict(p))
        goto out;
    error = gp104_compute_boundary_locked(p);
    if (error)
        goto out;
    for (i = 0; i < 3; i++) {
        struct nv_rs_dma_backing *b = &p->gp104_dma_backing[i];
        struct nv_rs_dma_mapping *m = &p->gp104_dma_mapping[i];

        if (!p->gp104_dma_cpu[i]) {
            error = -ESTALE;
            goto out;
        }
        memzero_explicit(p->gp104_dma_cpu[i], 4096);
        p->gp104_dma_cpu[i] = NULL;
        error = nv_rs_dma_unmap(p->gp104_dma_context, b, m);
        if (error)
            goto out;
        error = nv_rs_dma_release(p->gp104_dma_context, b);
        if (error)
            goto out;
        p->gp104_dma_addr[i] = 0;
    }
    if (nv_rs_dma_context_live(p->gp104_dma_context)) {
        error = -ESTALE;
        goto out;
    }
    p->gp104_dma_allocated = false;
    p->gp104_dma_context = NULL;
    p->gp104_dma_domain = NULL;
out:
    mutex_unlock(&p->access);
    return error;
#endif
}

int nv_rs_pci_gp104_runtime_drain(struct nv_rs_pci *p)
{
    return gp104_compute_call(p, p ? p->gp104_ticket : 0, GP104_DRAIN, true);
}

int nv_rs_pci_gp104_runtime_end(struct nv_rs_pci *p)
{
    return gp104_compute_call(p, p ? p->gp104_ticket : 0, GP104_RETIRE, true);
}

/* No new claim. Only a successfully consumed primary-display handoff
 * qualifies. The caller serializes the whole transfer under the device
 * operation lock and holds power through unmap. */
static int gp104_owned_locked(struct nv_rs_pci *p, u64 bar3,
                              struct nv_rs_gp104_screen *screen)
{
    struct pci_dev *pdev;
    int error = -ESTALE;

    *screen = (struct nv_rs_gp104_screen){0};
    pdev = p->pdev;
    if (nv_rs_pci_is_removed(p) || gp104_restricted(p) ||
        !nv_rs_pci_bound(pdev) || !p->gp104_console_owner ||
        !nv_rs_pci_gp104_handoff_allowed(pdev) || !gp104_bar0_current(p) ||
        p->gp104_probe_claim ||
        p->bar1 || p->bar1_wc || p->bar2 ||
        p->gp104_fb_start[1] != bar3 || p->gp104_fb_size[1] != (32ULL << 20) ||
        !gp104_apertures_current(p))
        goto out;
    error = gp104_screen_current(p);
    if (!error)
        *screen = p->gp104_screen;
out:
    return error;
}

int nv_rs_pci_gp104_bootfb_owned(struct nv_rs_pci *p, u64 bar3,
                                struct nv_rs_gp104_screen *screen)
{
    int error;
    if (!p || !screen)
        return -EINVAL;
    mutex_lock(&p->access);
    error = gp104_owned_locked(p, bar3, screen);
    mutex_unlock(&p->access);
    return error;
}

/* Process context, same powered lease, after BAR3 unmap. The caller
 * supplies a private kernel slice valid for the duration of this call.
 * No comparison, timeout or finish error authorizes a second restore. */
int nv_rs_pci_gp104_image(struct nv_rs_pci *p, u64 bar3, u64 generation,
                          const void *pixels, u64 size, u32 op)
{
    struct nv_rs_gp104_screen screen;
    int error;

    if (!p)
        return -EINVAL;
    mutex_lock(&p->access);
    error = gp104_owned_locked(p, bar3, &screen);
    if (error)
        goto fail;
    error = -ESTALE;
    if (!p->gp104_backup || !generation || !pixels || !size ||
        size != screen.resource_bytes)
        goto fail;
    if (op == NV_RS_IMAGE_SAVE && p->gp104_state == IMAGE_EMPTY) {
        memcpy(p->gp104_backup, pixels, size);
        p->gp104_generation = generation;
        p->gp104_state = IMAGE_SAVED;
    } else {
        if (generation != p->gp104_generation ||
            !((op == NV_RS_IMAGE_BEGIN && p->gp104_state == IMAGE_SAVED) ||
              (op == NV_RS_IMAGE_FINISH && p->gp104_state == IMAGE_RETURNING)) ||
            memcmp(p->gp104_backup, pixels, size))
            goto fail;
        if (op == NV_RS_IMAGE_BEGIN) {
            p->gp104_state = IMAGE_RETURNING;
        } else {
            memzero_explicit(p->gp104_backup, size);
            p->gp104_state = IMAGE_DONE;
        }
    }
    error = 0;
    goto out;
fail:
    if (p->gp104_state != IMAGE_DONE)
        p->gp104_state = IMAGE_FAILED;
out:
    mutex_unlock(&p->access);
    return error;
}
#endif

static int nv_rs_pci_quiesce_dma_context(struct nv_rs_pci *p, bool retained)
{
    int error;

    if (!p)
        return -EINVAL;
    mutex_lock(&p->access);
    if (pci_dev_is_disconnected(p->pdev))
        error = 0;
    else if (p->removed) {
        mutex_unlock(&p->access);
        return retained ? nv_rs_pci_drain_removed_dma(p) : -ENODEV;
    } else {
        error = nv_rs_pci_quiesce_dma_locked(p);
        if (error && retained)
            nv_rs_pci_track_retained_dma_locked(p);
    }
    mutex_unlock(&p->access);
    return error;
}

int nv_rs_pci_quiesce_dma(struct nv_rs_pci *p)
{
    return nv_rs_pci_quiesce_dma_context(p, false);
}

int nv_rs_pci_quiesce_retained_dma(struct nv_rs_pci *p)
{
    return nv_rs_pci_quiesce_dma_context(p, true);
}

void nv_rs_pci_retain_removed_dma(struct nv_rs_pci *p)
{
    kref_get(&p->refs);
    mutex_lock(&p->access);
    nv_rs_pci_track_retained_dma_locked(p);
    mutex_unlock(&p->access);
}

void nv_rs_pci_retain_devinit_dma(struct nv_rs_pci *p)
{
    mutex_lock(&p->access);
    if (!p->devinit_dma_retained) {
        /* Devinit can inherit Bus Master. The first-open lease pins the module
         * until its PCI lease takes over responsibility for retained DMA. */
        if (!p->dma_module_pin) {
            __module_get(THIS_MODULE);
            p->dma_module_pin = true;
        }
        p->devinit_dma_retained = true;
        nv_rs_pci_track_retained_dma_locked(p);
        dev_warn(&p->pdev->dev, "Devinit DMA retained on this PCI function; unbind this function before unloading and verify Devinit DMA cleanup complete; unbind may not drain DMA\n");
    }
    mutex_unlock(&p->access);
}
int nv_rs_pci_drain_removed_dma(struct nv_rs_pci *p)
{
    int error = -EBUSY;

    if (!READ_ONCE(p->removed))
        return -EBUSY;
    if (READ_ONCE(p->removed_dma_drained) || pci_dev_is_disconnected(p->pdev))
        return 0;

    /* remove() can run under the device lock. Never wait for it here.
     * Retry only on the unbound function, excluding probe and removal. */
    if (device_trylock(&p->pdev->dev)) {
        if (!p->pdev->driver) {
            mutex_lock(&p->access);
            error = nv_rs_pci_quiesce_dma_locked(p);
            if (!error)
                WRITE_ONCE(p->removed_dma_drained, true);
            mutex_unlock(&p->access);
        }
        device_unlock(&p->pdev->dev);
    }
    return error;
}

int nv_rs_pci_function_present(struct nv_rs_pci *p, u32 domain, u32 bus,
                               u32 slot, u32 function, bool *present)
{
    struct pci_dev *target;
    int error = 0;
    if (!present) return -EINVAL;
    *present = false;
    /* Linux takes a signed int domain, an 8-bit bus and PCI_DEVFN(slot,fn).
     * Validate before casts/macros: malformed addresses must never alias a BDF. */
    if (!p || domain > INT_MAX || bus > 255 || slot > 31 || function > 7)
        return -EINVAL;
    mutex_lock(&p->access);
    if (nv_rs_pci_is_removed(p)) error = -ENODEV;
    else {
        target = pci_get_domain_bus_and_slot((int)domain, bus,
                                             PCI_DEVFN(slot, function));
        if (target) {
            *present = !pci_dev_is_disconnected(target);
            pci_dev_put(target);
        }
    }
    mutex_unlock(&p->access);
    return error;
}
int nv_rs_pci_read_config32(struct nv_rs_pci *p, u32 domain, u32 bus,
                           u32 slot, u32 function, u32 offset, u32 *value)
{
    struct pci_dev *target;
    int error = 0;
    u32 result = 0;
    if (!value) return -EINVAL;
    *value = 0;
    if (!p || domain > INT_MAX || bus > 255 || slot > 31 || function > 7 ||
        (offset & 3)) return -EINVAL;
    if (offset > 0xffc) return -ERANGE;
    mutex_lock(&p->access);
    if (nv_rs_pci_is_removed(p)) { error = -ENODEV; goto unlock; }
    target = pci_get_domain_bus_and_slot((int)domain, bus, PCI_DEVFN(slot, function));
    if (!target) { error = -ENOENT; goto unlock; }
    if (pci_dev_is_disconnected(target)) error = -ENODEV;
    else if (pci_read_config_dword(target, offset, &result) != PCIBIOS_SUCCESSFUL)
        error = -EIO;
    else *value = result;
    pci_dev_put(target);
unlock:
    mutex_unlock(&p->access);
    return error;
}
static int nv_rs_pci_access(struct nv_rs_pci *p, u64 offset, u32 *value, bool write)
{
    int error = 0;
#ifdef NV_RS_GP104_PCI
    bool unlock_cfg = false;
#endif
    if (!p || !value || (offset & 3)) return -EINVAL;
    mutex_lock(&p->access);
#ifdef NV_RS_GP104_PCI
    if (p->gp104_ticket) {
        if (!write && p->gp104_compute == COMPUTE_READY) {
            error = gp104_compute_lock_cfg(p, false);
            unlock_cfg = !error;
        } else {
            error = gp104_compute_access_locked(p);
        }
    } else if (p->gp104_runtime) {
        /* Pre-transfer probe reads only, on the live BAR0 mapping. */
        if (write)
            error = -EACCES;
        else if (!pci_cfg_access_trylock(p->pdev))
            error = -EBUSY;
        else {
            unlock_cfg = true;
            if (!gp104_pci_current(p, true))
                error = -ESTALE;
        }
    } else
#endif
    {
        if (nv_rs_pci_is_removed(p)) error = -ENODEV;
        else if (!gp104_bar0_current(p)) error = -ESTALE;
    }
    if (!error) {
        if (p->length < 4 || offset > p->length - 4) error = -ERANGE;
        else if (write) writel(*value, p->bar0 + offset);
        else *value = readl(p->bar0 + offset);
    }
#ifdef NV_RS_GP104_PCI
    if (unlock_cfg)
        pci_cfg_access_unlock(p->pdev);
#endif
    mutex_unlock(&p->access);
    return error;
}
/* Direct bring-up only: map the first `bytes` of the BAR2 aperture (PCI
 * resource 3 on these GPUs). Uncached, not write-combined, so no flush is
 * needed after a store. The mapping is dropped by unmap or with the lease. */
int nv_rs_pci_bar2_map(struct nv_rs_pci *p, u64 bytes)
{
    int error = 0;
    int bar3;
    if (!p || !bytes || (bytes & 0xfff)) return -EINVAL;
#ifdef NV_RS_PCI_TEST_EDU
    return -ENODEV;
#else
    bar3 = nv_rs_pci_bar_index(p->pdev, 2);
    mutex_lock(&p->access);
    if (pci_direct_io_unavailable(p)) error = -ENODEV;
    else if (p->bar2) error = -EBUSY;
    else if (!(pci_resource_flags(p->pdev, bar3) & IORESOURCE_MEM) ||
             !pci_resource_start(p->pdev, bar3) || pci_resource_len(p->pdev, bar3) < bytes)
        error = -ENXIO;
    else {
        p->bar2 = pci_iomap(p->pdev, bar3, bytes);
        if (!p->bar2) error = -ENOMEM;
        else p->bar2_length = bytes;
    }
    mutex_unlock(&p->access);
    return error;
#endif
}
void nv_rs_pci_bar2_unmap(struct nv_rs_pci *p)
{
    if (!p) return;
    mutex_lock(&p->access);
    if (p->bar2) pci_iounmap(p->pdev, p->bar2);
    p->bar2 = NULL;
    p->bar2_length = 0;
    mutex_unlock(&p->access);
}
static int nv_rs_pci_bar2_access(struct nv_rs_pci *p, u64 offset, u32 *value, bool write)
{
    int error = 0;
    if (!p || !value || (offset & 3)) return -EINVAL;
    mutex_lock(&p->access);
    if (nv_rs_pci_is_removed(p)) error = -ENODEV;
    else if (!p->bar2) error = -ENXIO;
    else if (p->bar2_length < 4 || offset > p->bar2_length - 4) error = -ERANGE;
    else if (write) writel(*value, p->bar2 + offset);
    else *value = readl(p->bar2 + offset);
    mutex_unlock(&p->access);
    return error;
}
int nv_rs_pci_bar2_read32(struct nv_rs_pci *p, u64 offset, u32 *value)
{
    return nv_rs_pci_bar2_access(p, offset, value, false);
}
int nv_rs_pci_bar2_write32(struct nv_rs_pci *p, u64 offset, u32 value)
{
    return nv_rs_pci_bar2_access(p, offset, &value, true);
}
/* Direct bring-up only: the BAR1 aperture (resource 1, or 2 after a 64-bit BAR0).
 * `bytes` reports its PCI size. `map` maps `bytes` of it from `offset`,
 * uncached like the BAR2 window; accesses are relative to that window. The
 * mapping is dropped by unmap or with the lease. */
int nv_rs_pci_bar1_bytes(struct nv_rs_pci *p, u64 *bytes)
{
    if (!p || !bytes) return -EINVAL;
#ifdef NV_RS_PCI_TEST_EDU
    return -ENODEV;
#else
    if (nv_rs_pci_is_removed(p)) return -ENODEV;
    if (!(pci_resource_flags(p->pdev, nv_rs_pci_bar_index(p->pdev, 1)) & IORESOURCE_MEM) || !pci_resource_start(p->pdev, nv_rs_pci_bar_index(p->pdev, 1)))
        return -ENXIO;
    *bytes = pci_resource_len(p->pdev, nv_rs_pci_bar_index(p->pdev, 1));
    return 0;
#endif
}
int nv_rs_pci_bar1_map(struct nv_rs_pci *p, u64 offset, u64 bytes)
{
    int error = 0;
    if (!p || !bytes || ((offset | bytes) & 0xfff)) return -EINVAL;
#ifdef NV_RS_PCI_TEST_EDU
    return -ENODEV;
#else
    mutex_lock(&p->access);
#ifdef NV_RS_GP104_PCI
    /* The first-open task alone may map the Rust USERD span once. This
     * never publishes an address or enables generic BAR1 operations. */
    if (p->gp104_runtime) {
        error = gp104_compute_access_locked(p);
        if (!error && (p->gp104_userd_mapped_once || offset != GP104_USERD_VA ||
                       bytes != GP104_USERD_BYTES))
            error = -EACCES;
    } else
#endif
    if (pci_direct_io_unavailable(p)) error = -ENODEV;
    if (error)
        goto out;
    if (p->bar1) error = -EBUSY;
    else if (!(pci_resource_flags(p->pdev, nv_rs_pci_bar_index(p->pdev, 1)) & IORESOURCE_MEM) ||
             !pci_resource_start(p->pdev, nv_rs_pci_bar_index(p->pdev, 1)) || pci_resource_len(p->pdev, nv_rs_pci_bar_index(p->pdev, 1)) < bytes ||
             offset > pci_resource_len(p->pdev, nv_rs_pci_bar_index(p->pdev, 1)) - bytes)
        error = -ENXIO;
    else {
        p->bar1 = pci_iomap_range(p->pdev, nv_rs_pci_bar_index(p->pdev, 1), offset, bytes);
        if (!p->bar1) error = -ENOMEM;
        else {
            p->bar1_length = bytes;
#ifdef NV_RS_GP104_PCI
            if (p->gp104_runtime)
                p->gp104_userd_mapped_once = true;
#endif
        }
    }
out:
    mutex_unlock(&p->access);
    return error;
#endif
}
void nv_rs_pci_bar1_unmap(struct nv_rs_pci *p)
{
    if (!p) return;
    mutex_lock(&p->access);
#ifdef NV_RS_GP104_PCI
    if (p->gp104_runtime && gp104_compute_task_locked(p)) {
        mutex_unlock(&p->access);
        return;
    }
#endif
    if (p->bar1) pci_iounmap(p->pdev, p->bar1);
    p->bar1 = NULL;
    p->bar1_length = 0;
    mutex_unlock(&p->access);
}
#ifdef NV_RS_GP104_PCI
/* SD-34. Only the two bind_pascal_userd_bar1 samples, in order, within
 * the single private 2 MiB mapping. The generic write API stays closed. */
static bool gp104_userd_sample_matches(struct nv_rs_pci *p, u64 offset, u32 value)
{
    return p->gp104_userd_echoes < GP104_USERD_ECHO_COUNT &&
           offset == (p->gp104_userd_echoes ? GP104_USERD_BYTES - 4 : 0x400) &&
           value == 0x73c10001U + p->gp104_userd_echoes;
}
#endif

enum bar1_access_kind { BAR1_LOAD, BAR1_STORE, BAR1_USERD_ECHO };
static int nv_rs_pci_bar1_access(struct nv_rs_pci *p, u64 offset, u32 *value,
                                 enum bar1_access_kind kind)
{
    int error = 0;
    if (!p || !value || (offset & 3)) return -EINVAL;
    mutex_lock(&p->access);
#ifdef NV_RS_GP104_PCI
    if (p->gp104_runtime) {
        if (kind == BAR1_STORE)
            error = -EACCES;
        else if (kind == BAR1_USERD_ECHO) {
            error = gp104_compute_boundary_locked(p);
            if (!error && (!p->gp104_userd_sampled ||
                           !gp104_userd_sample_matches(p, offset, ~*value)))
                error = -EACCES;
        } else {
            error = gp104_compute_access_locked(p);
        }
        if (error) {
            mutex_unlock(&p->access);
            return error;
        }
    }
#endif
    if (nv_rs_pci_is_removed(p)) error = -ENODEV;
    else if (!p->bar1) error = -ENXIO;
    else if (p->bar1_length < 4 || offset > p->bar1_length - 4) error = -ERANGE;
    else if (kind != BAR1_LOAD) {
        writel(*value, p->bar1 + offset);
#ifdef NV_RS_GP104_PCI
        if (p->gp104_runtime) {
            p->gp104_userd_sampled = false;
            p->gp104_userd_echoes++;
        }
#endif
    } else {
        *value = readl(p->bar1 + offset);
#ifdef NV_RS_GP104_PCI
        if (p->gp104_runtime)
            p->gp104_userd_sampled = gp104_userd_sample_matches(p, offset, *value);
#endif
    }
    mutex_unlock(&p->access);
    return error;
}
int nv_rs_pci_bar1_read32(struct nv_rs_pci *p, u64 offset, u32 *value)
{
    return nv_rs_pci_bar1_access(p, offset, value, BAR1_LOAD);
}
int nv_rs_pci_bar1_write32(struct nv_rs_pci *p, u64 offset, u32 value)
{
    return nv_rs_pci_bar1_access(p, offset, &value, BAR1_STORE);
}
int nv_rs_pci_bar1_userd_echo(struct nv_rs_pci *p, u64 offset, u32 value)
{
    return nv_rs_pci_bar1_access(p, offset, &value, BAR1_USERD_ECHO);
}
int nv_rs_pci_bar1_zero_wc(struct nv_rs_pci *p, u64 offset, u64 bytes)
{
#if !defined(NV_RS_PCI_HOST_FIXTURE) && !defined(NV_RS_PCI_TEST_EDU)
    u64 pos = 0;
    resource_size_t bar1_start = 0;
    int err = 0;
#endif
    if (!p || ((offset | bytes) & 3))
        return -EINVAL;
    if (bytes == 0)
        return 0;
#if defined(NV_RS_PCI_HOST_FIXTURE) || defined(NV_RS_PCI_TEST_EDU)
    return -ENODEV;
#else
    mutex_lock(&p->access);
    if (pci_direct_io_unavailable(p))
        err = -ENODEV;
    else if (!(pci_resource_flags(p->pdev, nv_rs_pci_bar_index(p->pdev, 1)) & IORESOURCE_MEM) ||
             !pci_resource_start(p->pdev, nv_rs_pci_bar_index(p->pdev, 1)) ||
             bytes > pci_resource_len(p->pdev, nv_rs_pci_bar_index(p->pdev, 1)) ||
             offset > pci_resource_len(p->pdev, nv_rs_pci_bar_index(p->pdev, 1)) - bytes)
        err = -ENXIO;
    else
        bar1_start = pci_resource_start(p->pdev, nv_rs_pci_bar_index(p->pdev, 1));
    mutex_unlock(&p->access);
    if (err)
        return err;
    while (pos < bytes) {
        u64 want = min_t(u64, bytes - pos, 64ULL << 20);
        resource_size_t phys = bar1_start + offset + pos;
        void __iomem *map;
        u64 off = 0;

        mutex_lock(&p->access);
        if (nv_rs_pci_is_removed(p)) {
            mutex_unlock(&p->access);
            return -ENODEV;
        }
        mutex_unlock(&p->access);
        map = ioremap_wc(phys, (unsigned long)want);
        if (!map && want > (2ULL << 20)) {
            want = min_t(u64, bytes - pos, 2ULL << 20);
            map = ioremap_wc(phys, (unsigned long)want);
        }
        if (!map)
            return -ENOMEM;
        while (off < want) {
            u64 sub_end = min_t(u64, want, off + (2ULL << 20));
            char __iomem *dst = (char __iomem *)map;

            mutex_lock(&p->access);
            if (nv_rs_pci_is_removed(p)) {
                mutex_unlock(&p->access);
                iounmap(map);
                return -ENODEV;
            }
            while (off + 32 <= sub_end) {
                writeq(0, dst + off);
                writeq(0, dst + off + 8);
                writeq(0, dst + off + 16);
                writeq(0, dst + off + 24);
                off += 32;
            }
            while (off + 8 <= sub_end) {
                writeq(0, dst + off);
                off += 8;
            }
            while (off + 4 <= sub_end) {
                writel(0, dst + off);
                off += 4;
            }
            nv_rs_pci_context_wc_flush();
            mutex_unlock(&p->access);
            if (off < want)
                cond_resched();
        }
        iounmap(map);
        pos += want;
        if (pos < bytes)
            cond_resched();
    }
    return 0;
#endif
}
/* Zeroes BAR1 [offset, offset + bytes) through a mapping of its own. The read makes sure the writes have arrived. */
int nv_rs_pci_bar1_zero(struct nv_rs_pci *p, u64 offset, u64 bytes)
{
#if defined(NV_RS_PCI_TEST_EDU) || defined(NV_RS_PCI_HOST_FIXTURE)
    if (!p || !bytes || ((offset | bytes) & 0xfff)) return -EINVAL;
    return -ENODEV;
#else
    void __iomem *va;

    if (!p || !bytes || ((offset | bytes) & 0xfff)) return -EINVAL;
    if (pci_direct_io_unavailable(p)) return -ENODEV;
    if (!(pci_resource_flags(p->pdev, nv_rs_pci_bar_index(p->pdev, 1)) & IORESOURCE_MEM) ||
        !pci_resource_start(p->pdev, nv_rs_pci_bar_index(p->pdev, 1)) || pci_resource_len(p->pdev, nv_rs_pci_bar_index(p->pdev, 1)) < bytes ||
        offset > pci_resource_len(p->pdev, nv_rs_pci_bar_index(p->pdev, 1)) - bytes)
        return -ENXIO;
    va = ioremap_wc(pci_resource_start(p->pdev, nv_rs_pci_bar_index(p->pdev, 1)) + offset, bytes);
    if (!va) return -ENOMEM;
    memset_io(va, 0, bytes);
    nv_rs_pci_context_wc_flush();
    (void)readl((char __iomem *)va + bytes - 4);
    iounmap(va);
    cond_resched();
    return 0;
#endif
}
int nv_rs_pci_bar1_wc_map(struct nv_rs_pci *p, u64 offset, u64 bytes)
{
#if defined(NV_RS_PCI_TEST_EDU) || defined(NV_RS_PCI_HOST_FIXTURE)
    if (!p || !bytes || ((offset | bytes) & 0xfff)) return -EINVAL;
    return -ENODEV;
#else
    int error = 0;

    if (!p || !bytes || ((offset | bytes) & 0xfff)) return -EINVAL;
    mutex_lock(&p->access);
    if (pci_direct_io_unavailable(p)) error = -ENODEV;
    else if (p->bar1_wc) error = -EBUSY;
    else if (!(pci_resource_flags(p->pdev, nv_rs_pci_bar_index(p->pdev, 1)) & IORESOURCE_MEM) ||
             !pci_resource_start(p->pdev, nv_rs_pci_bar_index(p->pdev, 1)) || pci_resource_len(p->pdev, nv_rs_pci_bar_index(p->pdev, 1)) < bytes ||
             offset > pci_resource_len(p->pdev, nv_rs_pci_bar_index(p->pdev, 1)) - bytes)
        error = -ENXIO;
    else {
        p->bar1_wc = ioremap_wc(pci_resource_start(p->pdev, nv_rs_pci_bar_index(p->pdev, 1)) + offset, bytes);
        if (!p->bar1_wc) error = -ENOMEM;
        else p->bar1_wc_length = bytes;
    }
    mutex_unlock(&p->access);
    return error;
#endif
}
void nv_rs_pci_bar1_wc_unmap(struct nv_rs_pci *p)
{
    if (!p) return;
#if !defined(NV_RS_PCI_TEST_EDU) && !defined(NV_RS_PCI_HOST_FIXTURE)
    mutex_lock(&p->access);
    if (p->bar1_wc) iounmap(p->bar1_wc);
    p->bar1_wc = NULL;
    p->bar1_wc_length = 0;
    mutex_unlock(&p->access);
#endif
}
int nv_rs_pci_bar1_wc_read64(struct nv_rs_pci *p, u64 rel_off, u64 *value)
{
    if (!p || !value || (rel_off & 7)) return -EINVAL;
    if (nv_rs_pci_is_removed(p) || !p->bar1_wc) return -ENODEV;
    if (p->bar1_wc_length < 8 || rel_off > p->bar1_wc_length - 8) return -ERANGE;
    {
        char __iomem *src = (char __iomem *)p->bar1_wc + rel_off;
        u32 lo = readl(src);
        u32 hi = readl(src + 4);
        *value = (u64)lo | ((u64)hi << 32);
    }
    return 0;
}
static inline void nv_rs_pci_write_pte64(u64 pte, void __iomem *dst)
{
#if !defined(NV_RS_PCI_HOST_FIXTURE) && defined(CONFIG_64BIT)
    /* Single atomic 64-bit MMIO store so live MMU PTEs never tear across DWORDS. */
    writeq_relaxed(pte, dst);
#else
    writel_relaxed((u32)pte, dst);
    writel_relaxed((u32)(pte >> 32), (char __iomem *)dst + 4);
#endif
}
/*
 * 64-bit BAR1 WC PTE write/zero with a single trailing WC flush.
 * Non-tearing per PTE on native 64-bit kernel builds (`CONFIG_64BIT`, via
 * `writeq_relaxed`); the 32-bit/host-fixture `writel_relaxed` fallback emits
 * two 32-bit stores and is not atomic across DWORDs.
 */
static int nv_rs_pci_bar1_wc_write64_common(struct nv_rs_pci *p, u64 rel_off,
                                            const u64 *vals, u32 count, bool zero)
{
    u32 i;
    char __iomem *dst;
    if (!p || (!zero && !vals) || (rel_off & 7)) return -EINVAL;
    if (nv_rs_pci_is_removed(p) || !p->bar1_wc) return -ENODEV;
    if (!count) return 0;
    if (rel_off > p->bar1_wc_length || (u64)count * 8 > p->bar1_wc_length - rel_off)
        return -ERANGE;
    dst = (char __iomem *)p->bar1_wc + rel_off;
    for (i = 0; i < count; i++)
        nv_rs_pci_write_pte64(zero ? 0 : vals[i], dst + (u64)i * 8);
    nv_rs_pci_context_wc_flush();
    return 0;
}
int nv_rs_pci_bar1_wc_write64(struct nv_rs_pci *p, u64 rel_off, u64 value)
{
    return nv_rs_pci_bar1_wc_write64_common(p, rel_off, &value, 1, false);
}
int nv_rs_pci_bar1_wc_write64_batch(struct nv_rs_pci *p, u64 rel_off,
                                    const u64 *vals, u32 count)
{
    return nv_rs_pci_bar1_wc_write64_common(p, rel_off, vals, count, false);
}
int nv_rs_pci_bar1_wc_zero64_batch(struct nv_rs_pci *p, u64 rel_off, u32 count)
{
    return nv_rs_pci_bar1_wc_write64_common(p, rel_off, NULL, count, true);
}
int nv_rs_pci_bar1_wc_write_words(struct nv_rs_pci *p, u64 rel_off, const u32 *words, u32 count)
{
    u32 i;
    if (!p || !words || (rel_off & 3)) return -EINVAL;
    if (nv_rs_pci_is_removed(p) || !p->bar1_wc) return -ENODEV;
    if (rel_off > p->bar1_wc_length || (u64)count * 4 > p->bar1_wc_length - rel_off)
        return -ERANGE;
    {
        char __iomem *dst = (char __iomem *)p->bar1_wc + rel_off;
        for (i = 0; i < count; i++)
            writel_relaxed(words[i], dst + 4 * i);
        nv_rs_pci_context_wc_flush();
    }
    return 0;
}
int nv_rs_pci_bar1_wc_fill32(struct nv_rs_pci *p, u64 rel_off, u32 value, u32 count)
{
    u32 i;
    if (!p || (rel_off & 3)) return -EINVAL;
    if (nv_rs_pci_is_removed(p) || !p->bar1_wc) return -ENODEV;
    if (rel_off > p->bar1_wc_length || (u64)count * 4 > p->bar1_wc_length - rel_off)
        return -ERANGE;
    {
        char __iomem *dst = (char __iomem *)p->bar1_wc + rel_off;
        for (i = 0; i < count; i++)
            writel_relaxed(value, dst + 4 * i);
        nv_rs_pci_context_wc_flush();
    }
    return 0;
}
int nv_rs_pci_bar1_wc_write_vram_ptes(struct nv_rs_pci *p, u64 rel_off, u64 phys_start,
                                      u64 step_bytes, u64 flags, u32 count)
{
    u32 i;
    if (!p || (rel_off & 7)) return -EINVAL;
    if (nv_rs_pci_is_removed(p) || !p->bar1_wc) return -ENODEV;
    if (rel_off > p->bar1_wc_length || (u64)count * 8 > p->bar1_wc_length - rel_off)
        return -ERANGE;
    {
        char __iomem *dst = (char __iomem *)p->bar1_wc + rel_off;
        for (i = 0; i < count; i++) {
            u64 pa = phys_start + (u64)i * step_bytes;
            u64 pte = (pa >> 4) | flags;
            nv_rs_pci_write_pte64(pte, dst + 8 * i);
        }
        nv_rs_pci_context_wc_flush();
    }
    return 0;
}
int nv_rs_pci_bar1_wc_write_sysmem_ptes(struct nv_rs_pci *p, u64 rel_off, const u64 *dmas,
                                        u64 flags, u32 count)
{
    u32 i;
    if (!p || !dmas || (rel_off & 7)) return -EINVAL;
    if (nv_rs_pci_is_removed(p) || !p->bar1_wc) return -ENODEV;
    if (rel_off > p->bar1_wc_length || (u64)count * 8 > p->bar1_wc_length - rel_off)
        return -ERANGE;
    {
        char __iomem *dst = (char __iomem *)p->bar1_wc + rel_off;
        for (i = 0; i < count; i++) {
            u64 pte = (dmas[i] >> 4) | flags;
            nv_rs_pci_write_pte64(pte, dst + 8 * i);
        }
        nv_rs_pci_context_wc_flush();
    }
    return 0;
}
int nv_rs_pci_read32(struct nv_rs_pci *p, u64 offset, u32 *value)
{
    return nv_rs_pci_access(p, offset, value, false);
}
int nv_rs_pci_write32(struct nv_rs_pci *p, u64 offset, u32 value)
{
    return nv_rs_pci_access(p, offset, &value, true);
}
int nv_rs_pci_write32_unless_suspend_revoked(struct nv_rs_pci *p, u64 offset, u32 value)
{
    int error = 0;
    if (!p || (offset & 3)) return -EINVAL;
    mutex_lock(&p->access);
    if (pci_direct_io_unavailable(p))
        error = -ENODEV;
    else if (READ_ONCE(p->suspend_dma_revoked))
        error = -EIO;
    else if (p->length < 4 || offset > p->length - 4)
        error = -ERANGE;
    else
        writel(value, p->bar0 + offset);
    mutex_unlock(&p->access);
    return error;
}
int nv_rs_pci_call_unless_suspend_revoked(struct nv_rs_pci *p,
                                          void (*fn)(void *),
                                          void *ctx)
{
    int error = 0;
    if (!p)
        return -EINVAL;
    mutex_lock(&p->access);
    if (pci_direct_io_unavailable(p))
        error = -ENODEV;
    else if (READ_ONCE(p->suspend_dma_revoked))
        error = -EIO;
    else if (fn)
        fn(ctx);
    mutex_unlock(&p->access);
    return error;
}
/* A dedicated GP104 lease forbids the general callback above. Only the
 * worker that holds the verified ticket can complete runtime_ready, once,
 * after both USERD echoes and unmap. Keep revocation serialized through
 * the callback, including on the ordinary runtime path. */
int nv_rs_pci_publish_runtime_ready(struct nv_rs_pci *p, void (*fn)(void *), void *ctx)
{
    if (!p || !fn || !ctx)
        return -EINVAL;
#ifdef NV_RS_GP104_PCI
    if (p->gp104_runtime) {
        int error;

        mutex_lock(&p->access);
        error = p->gp104_ticket ? gp104_compute_boundary_locked(p) : -ESTALE;
        if (!error && (p->gp104_runtime_published || !gp104_userd_complete(p)))
            error = -ESTALE;
        if (!error) {
            p->gp104_runtime_published = true;
            if (p->gp104_execute)
                p->gp104_put_ticket = p->gp104_ticket;
            fn(ctx);
        }
        mutex_unlock(&p->access);
        return error;
    }
#endif
    return nv_rs_pci_call_unless_suspend_revoked(p, fn, ctx);
}

static int nv_rs_pci_store_u32_release_if_dma_live(struct nv_rs_pci *p, u32 *dst,
                                                   u32 value, const u64 *generation)
{
    int error = 0;
    if (!p || !dst)
        return -EINVAL;
    mutex_lock(&p->access);
    if (pci_direct_io_unavailable(p))
        error = -ENODEV;
    else if (p->suspend_dma_revoked)
        error = -EIO;
    else if (generation && *generation != p->suspend_dma_gen)
        error = -ESTALE;
    else
#ifdef NV_RS_PCI_HOST_FIXTURE
        __atomic_store_n(dst, value, __ATOMIC_RELEASE);
#else
        smp_store_release(dst, value);
#endif
    mutex_unlock(&p->access);
    return error;
}
int nv_rs_pci_store_u32_release_unless_suspend_revoked(struct nv_rs_pci *p,
                                                       u32 *dst, u32 value)
{
    return nv_rs_pci_store_u32_release_if_dma_live(p, dst, value, NULL);
}
int nv_rs_pci_store_u32_release_for_gen(struct nv_rs_pci *p, u32 *dst,
                                       u32 value, u64 generation)
{
    return nv_rs_pci_store_u32_release_if_dma_live(p, dst, value, &generation);
}
int nv_rs_pci_bar0_read64(struct nv_rs_pci *p, u64 offset, u64 *value)
{
    int error = 0;
    if (!p || !value || (offset & 3)) return -EINVAL;
    mutex_lock(&p->access);
    if (pci_direct_io_unavailable(p) || !p->bar0)
        error = -ENODEV;
    else if (p->length < 8 || offset > p->length - 8)
        error = -ERANGE;
    else {
        char __iomem *src = (char __iomem *)p->bar0 + offset;
        u32 lo = readl(src);
        u32 hi = readl(src + 4);
        *value = (u64)lo | ((u64)hi << 32);
    }
    mutex_unlock(&p->access);
    return error;
}
int nv_rs_pci_bar0_write64(struct nv_rs_pci *p, u64 offset, u64 value)
{
    int error = 0;
    if (!p || (offset & 3)) return -EINVAL;
    mutex_lock(&p->access);
    if (pci_direct_io_unavailable(p) || !p->bar0)
        error = -ENODEV;
    else if (p->length < 8 || offset > p->length - 8)
        error = -ERANGE;
    else {
        char __iomem *dst = (char __iomem *)p->bar0 + offset;
        writel((u32)value, dst);
        writel((u32)(value >> 32), dst + 4);
    }
    mutex_unlock(&p->access);
    return error;
}
int nv_rs_pci_bar0_is_zero64(struct nv_rs_pci *p, u64 offset, u32 count, bool *all_zero)
{
    u32 i;
    int error = 0;
    if (!p || !all_zero || (offset & 3)) return -EINVAL;
    *all_zero = true;
    if (count == 0) return 0;
    mutex_lock(&p->access);
    if (pci_direct_io_unavailable(p) || !p->bar0)
        error = -ENODEV;
    else if (offset > p->length || (u64)count * 8 > p->length - offset)
        error = -ERANGE;
    else {
        char __iomem *src = (char __iomem *)p->bar0 + offset;
        for (i = 0; i < count; i++) {
            if (readl(src + 8 * i) != 0 || readl(src + 8 * i + 4) != 0) {
                *all_zero = false;
                break;
            }
        }
    }
    mutex_unlock(&p->access);
    return error;
}
int nv_rs_pci_bar0_fill32(struct nv_rs_pci *p, u64 offset, u32 value, u32 count)
{
    u32 i;
    int error = 0;
    if (!p || (offset & 3)) return -EINVAL;
    mutex_lock(&p->access);
    if (pci_direct_io_unavailable(p) || !p->bar0)
        error = -ENODEV;
    else if (offset > p->length || (u64)count * 4 > p->length - offset)
        error = -ERANGE;
    else {
        char __iomem *dst = (char __iomem *)p->bar0 + offset;
        for (i = 0; i < count; i++) {
            writel(value, dst + 4 * i);
#ifndef NV_RS_PCI_HOST_FIXTURE
            if ((i & 0xffff) == 0xffff)
                cond_resched();
#endif
        }
    }
    mutex_unlock(&p->access);
    return error;
}
int nv_rs_pci_bar0_write_vram_ptes(struct nv_rs_pci *p, u64 offset, u64 phys_start,
                                   u64 step_bytes, u64 flags, u32 count)
{
    u32 i;
    int error = 0;
    if (!p || (offset & 7)) return -EINVAL;
    mutex_lock(&p->access);
    if (pci_direct_io_unavailable(p) || !p->bar0)
        error = -ENODEV;
    else if (offset > p->length || (u64)count * 8 > p->length - offset)
        error = -ERANGE;
    else {
        char __iomem *dst = (char __iomem *)p->bar0 + offset;
        for (i = 0; i < count; i++) {
            u64 pa = phys_start + (u64)i * step_bytes;
            u64 pte = (pa >> 4) | flags;
            nv_rs_pci_write_pte64(pte, dst + 8 * i);
        }
        wmb();
    }
    mutex_unlock(&p->access);
    return error;
}
int nv_rs_pci_bar0_write_sysmem_ptes(struct nv_rs_pci *p, u64 offset, const u64 *dmas,
                                     u64 flags, u32 count)
{
    u32 i;
    int error = 0;
    if (!p || !dmas || (offset & 7)) return -EINVAL;
    mutex_lock(&p->access);
    if (pci_direct_io_unavailable(p) || !p->bar0)
        error = -ENODEV;
    else if (offset > p->length || (u64)count * 8 > p->length - offset)
        error = -ERANGE;
    else {
        char __iomem *dst = (char __iomem *)p->bar0 + offset;
        for (i = 0; i < count; i++) {
            u64 pte = (dmas[i] >> 4) | flags;
            nv_rs_pci_write_pte64(pte, dst + 8 * i);
        }
        wmb();
    }
    mutex_unlock(&p->access);
    return error;
}
/* Explicit readback for a caller-selected safe register, never unconditional
 * offset-zero reads after writes: register side effects are chip-specific. */
int nv_rs_pci_flush32(struct nv_rs_pci *p, u64 offset, u32 *value)
{
    return nv_rs_pci_read32(p, offset, value);
}

/* BAR mappings remain alive under the IRQ owner's lease. Lifecycle contract:
 * mask, synchronize and close IRQs before mark_removed/drop. Control register
 * RMWs still require chip-specific locking by the HAL. */
static int nv_rs_pci_irq_access(struct nv_rs_pci *p, u64 offset, u32 *value, bool write)
{
    if (!p || !value || (offset & 3)) return -EINVAL;
    if (pci_direct_io_unavailable(p)) return -ENODEV;
    if (p->length < 4 || offset > p->length - 4) return -ERANGE;
    if (write) writel(*value, p->bar0 + offset);
    else *value = readl(p->bar0 + offset);
    return 0;
}
int nv_rs_pci_read32_irq(struct nv_rs_pci *p, u64 offset, u32 *value)
{ return nv_rs_pci_irq_access(p, offset, value, false); }
int nv_rs_pci_write32_irq(struct nv_rs_pci *p, u64 offset, u32 value)
{ return nv_rs_pci_irq_access(p, offset, &value, true); }

unsigned long nv_rs_pci_timer_irq_lock(struct nv_rs_pci *p)
{
    unsigned long flags;

    raw_spin_lock_irqsave(&p->timer_irq, flags);
    return flags;
}

void nv_rs_pci_timer_irq_unlock(struct nv_rs_pci *p, unsigned long flags)
{
    raw_spin_unlock_irqrestore(&p->timer_irq, flags);
}

unsigned long nv_rs_pci_fifo_irq_lock(struct nv_rs_pci *p)
{
    unsigned long flags;

    raw_spin_lock_irqsave(&p->fifo_irq, flags);
    return flags;
}

void nv_rs_pci_fifo_irq_unlock(struct nv_rs_pci *p, unsigned long flags)
{
    raw_spin_unlock_irqrestore(&p->fifo_irq, flags);
}

void nv_rs_pci_context_wc_flush(void)
{
#if defined(CONFIG_X86_64) || (defined(NV_RS_PCI_HOST_FIXTURE) && defined(__x86_64__))
    __asm__ __volatile__("sfence" ::: "memory");
#elif defined(CONFIG_ARM64) || (defined(NV_RS_PCI_HOST_FIXTURE) && defined(__aarch64__))
    __asm__ __volatile__("dsb st" ::: "memory");
#elif defined(NV_RS_PCI_HOST_FIXTURE)
    __sync_synchronize();
#else
    wmb();
#endif
}

unsigned long nv_rs_pci_context_irq_lock(struct nv_rs_pci *p)
{
    unsigned long flags;

    raw_spin_lock_irqsave(&p->fifo_context_irq, flags);
    return flags;
}

void nv_rs_pci_context_irq_unlock(struct nv_rs_pci *p, unsigned long flags)
{
    raw_spin_unlock_irqrestore(&p->fifo_context_irq, flags);
}

unsigned long nv_rs_pci_pmu_mutex_lock(struct nv_rs_pci *p)
{
    unsigned long flags;

    raw_spin_lock_irqsave(&p->pmu_mutex_irq, flags);
    return flags;
}

void nv_rs_pci_pmu_mutex_unlock(struct nv_rs_pci *p, unsigned long flags)
{
    raw_spin_unlock_irqrestore(&p->pmu_mutex_irq, flags);
}


unsigned long nv_rs_pci_pmu_dmem_lock(struct nv_rs_pci *p)
{
    unsigned long flags;

    raw_spin_lock_irqsave(&p->pmu_dmem_irq, flags);
    return flags;
}

void nv_rs_pci_pmu_dmem_unlock(struct nv_rs_pci *p, unsigned long flags)
{
    raw_spin_unlock_irqrestore(&p->pmu_dmem_irq, flags);
}
