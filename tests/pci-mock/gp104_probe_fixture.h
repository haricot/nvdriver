/* SPDX-License-Identifier: MIT */
/* Exercise the same synchronous PCI probe body as pci_driver.c. Linux binding,
 * the independent handover grant and KernelGpu registry are test doubles. */
typedef uint8_t u8;
#include "../../../kernel-open/nvidia/gpu_bridge.h"

enum probe_fault {
    WILDCARD, WRONG_BDF, WRONG_DRIVER, BUSY_DRIVER, NOT_ADMITTED, CONFLICT,
    REFUSE, BAD_GRANT, LATE_CONFLICT, MODULE_GOING, PRIMARY, RETAINED, BAR_BUSY,
    WRONG_CHIP, BAD_BOOT42, REGISTER_ERROR, REFUSE_TRANSFER, NO_BEGIN,
    ABANDONED, NO_END, REVOKED, END_ERROR, BAD_RESULT, LOST, RETIRE_ERROR,
    DMA_DEFERRED, PCI_PINNED, COMPLETE
};
static struct nv_rs_gpu_owner {
    struct nv_rs_pci *lease;
    unsigned int gpu;
} probe_owner;
static struct {
    enum probe_fault fault;
    unsigned int grants, registrations, transfers, removals;
} probe;
static const char *pci_target;
#define nv_rs_driver own
#define device_lock_assert(d) assert((d)->locked)
static const char *pci_name(struct pci_dev *p)
{
    assert(p == current);
    return probe.fault == WRONG_BDF ? "0000:01:00.1" : "0000:01:00.0";
}
static void *pci_get_drvdata(struct pci_dev *p) { return p->driver_data; }
static void pci_set_drvdata(struct pci_dev *p, void *owner) { p->driver_data = owner; }
static int nv_rs_probe_admitted(struct pci_dev *p)
{
    assert(p == current);
    return probe.fault == NOT_ADMITTED ? -ENODEV : 0;
}
static bool gp104_competing_paths(struct pci_dev *p)
{
    assert(p == current);
    return probe.fault == CONFLICT || (probe.fault == LATE_CONFLICT && probe.grants);
}
static void nv_rs_gp104_release_private(void *lease)
{
    nv_rs_pci_mark_removed(lease);
    nv_rs_pci_put(lease);
}
static int probe_authorize(void *ctx, void *dev)
{
    struct pci_dev *p = dev;

    CHECK(ctx == &probe && p == current && p->dev.locked && !p->driver_data);
    CHECK(!p->enables && !p->mappings && !p->region && !mock_pm_pins && !acquired);
    CHECK(!probe.grants++ && !probe.registrations && !probe.transfers);
    if (probe.fault == REFUSE)
        return -EPERM;
    return probe.fault == BAD_GRANT ? 1 : 0;
}
static void drop_preparation(struct nv_rs_pci *lease)
{
    nv_rs_pci_dma_release(lease);
    nv_rs_pci_put(lease);
}
static int nv_rs_gpu_owner_create(struct nv_rs_pci *lease, const struct nv_rs_probe_info *info,
                                   struct nv_rs_gpu_owner **out)
{
    CHECK(probe.grants == 1 && !probe.registrations++ && !probe.transfers);
    CHECK(!current->driver_data && !current->cfg_held && current->dev.locked);
    CHECK(lease->pdev == current && lease->refs.count == 2 && !lease->dma_users);
    CHECK(info->vendor == current->vendor && info->device == current->device &&
          info->subvendor == current->subsystem_vendor && info->subdevice == current->subsystem_device);
    CHECK(info->boot0 == mmio[0] && info->boot1 == mmio[1] && info->boot42 == mmio[0xa00/4]);
    CHECK(nv_rs_pci_get(lease) && !nv_rs_pci_dma_acquire(lease, 32));
    if (probe.fault == REGISTER_ERROR) {
        drop_preparation(lease);
        return -ENOSPC;
    }
    probe_owner.lease = lease;
    *out = &probe_owner;
    return 0;
}
static void *nv_rs_gpu_owner_state(struct nv_rs_gpu_owner *owner)
{
    return &owner->gpu;
}
static int probe_transfer(void *ctx, void *dev, void *pci, void *gpu)
{
    struct pci_dev *p = dev;
    struct nv_rs_pci *lease = pci;
    u64 token;

    CHECK(ctx == &probe && p == current && p->dev.locked && p->driver_data == &probe_owner);
    CHECK(probe.registrations == 1 && !probe.transfers++ && !probe.removals);
    CHECK(lease == probe_owner.lease && gpu == &probe_owner.gpu && lease->dma_users == 1);
    CHECK(p->region == 2 && acquired == 10 && mock_pm_pins == 1 && fixture_pci_module_refs == 1);
    if (probe.fault == REFUSE_TRANSFER)
        return -EPERM;
    if (probe.fault == NO_BEGIN)
        return 0;
    CHECK(!nv_rs_pci_gp104_compute_begin(lease, &token) && token);
    CHECK(!nv_rs_pci_gp104_compute_current(lease, token) && p->cfg_held);
    CHECK(!nv_rs_pci_gp104_compute_drain(lease, token));
    if (probe.fault == ABANDONED) {
        CHECK(!nv_rs_pci_gp104_compute_abandon(lease, token));
        return -EIO;
    }
    if (probe.fault == NO_END)
        return 0;
    if (probe.fault == REVOKED) {
        nv_rs_pci_gp104_compute_revoke(lease);
        return nv_rs_pci_gp104_compute_end(lease, token);
    }
    CHECK(!nv_rs_pci_gp104_compute_end(lease, token));
    if (probe.fault == PCI_PINNED)
        CHECK(nv_rs_pci_get(lease));
    if (probe.fault == LOST)
        p->disconnected = true;
    if (probe.fault == END_ERROR)
        return -EIO;
    return probe.fault == BAD_RESULT ? 1 : 0;
}
static void nv_rs_gpu_owner_remove(struct nv_rs_gpu_owner *owner)
{
    struct nv_rs_pci *lease = owner->lease;

    CHECK(owner == &probe_owner && probe.transfers == 1 && !probe.removals++);
    CHECK(current->dev.locked && !current->driver_data && !current->cfg_held);
    CHECK(!lease->gp104_task && !lease->removed && lease->dma_users == 1);
    CHECK(lease->gp104_compute == COMPUTE_REVOKED || lease->gp104_compute == COMPUTE_DONE);
    if (probe.fault == RETIRE_ERROR)
        return;
    nv_rs_pci_mark_removed(lease);
    if (probe.fault != DMA_DEFERRED)
        drop_preparation(lease);
    nv_rs_pci_put(lease);
}

#include "../../../kernel-open/nvidia/gp104_compute_probe.h"
static int gp104_attach_unbound(struct pci_dev *p);
#include "../../../kernel-open/nvidia/gp104_cession.h"
#undef nv_rs_driver

enum loan_fault { NO_MATCH, SENDER_BUSY, OTHER_TASK, WRONG_OBJECT,
                  REFUSED_LOAN, ACCEPT_LOAN, POSITIVE, INCONSISTENT, QUARANTINE };
static enum loan_fault loan_fault;
static unsigned int deliveries;

static int deliver_loan(void *ctx, void *raw, u32 *quarantine)
{
    struct pci_dev *p = raw;

    CHECK(ctx == &probe && p == current && p->dev.locked && !deliveries++);
    CHECK(gp104_dispatch(p) == -EBUSY);
    CHECK(nv_rs_pci_gp104_attach(p, ctx, deliver_loan) == -EBUSY);
    *quarantine = loan_fault == QUARANTINE;
    if (loan_fault == POSITIVE) return 1;
    if (loan_fault == REFUSED_LOAN) return -EPERM;
    if (loan_fault == ACCEPT_LOAN)
        return nv_rs_pci_gp104_compute_probe(p, ctx, probe_authorize, probe_transfer);
    return 0;
}

static int gp104_attach_unbound(struct pci_dev *p)
{
    int rc;

    CHECK(gp104_pending && !p->dev.locked);
    if (loan_fault == NO_MATCH) return -ENODEV;
    if (loan_fault == SENDER_BUSY) return -EBUSY;
    device_lock(&p->dev);
    if (loan_fault == OTHER_TASK) gp104_pending->task = NULL;
    if (loan_fault == WRONG_OBJECT) gp104_pending->pdev = NULL;
    rc = gp104_dispatch(p);
    device_unlock(&p->dev);
    return loan_fault == INCONSISTENT ? 0 : rc;
}

static void check_loan_dispatch(struct pci_dev *p)
{
    const int expected[] = {-ENODEV, -EBUSY, -EBUSY, -EBUSY, -EPERM, 0,
                            -ESTALE, -ESTALE, -EBUSY};

    memset(&probe, 0, sizeof(probe));
    probe.fault = COMPLETE;
    CHECK(!gp104_dispatch(p));
    CHECK(nv_rs_pci_gp104_attach(p, NULL, deliver_loan) == -EINVAL);
    CHECK(nv_rs_pci_gp104_attach(p, &probe, NULL) == -EINVAL);
    pci_target = "*";
    CHECK(nv_rs_pci_gp104_attach(p, &probe, deliver_loan) == -ENODEV);
    pci_target = "0000:01:00.0";
    for (loan_fault = NO_MATCH; loan_fault <= QUARANTINE; ++loan_fault) {
        deliveries = 0;
        CHECK(nv_rs_pci_gp104_attach(p, &probe, deliver_loan) == expected[loan_fault]);
        CHECK(deliveries == (loan_fault >= REFUSED_LOAN));
        CHECK(!gp104_pending && !p->dev.locked && !p->driver_data);
        CHECK(gp104_blocked == (loan_fault >= POSITIVE));
        if (gp104_blocked) {
            CHECK(gp104_dispatch(p) == -EBUSY);
            CHECK(nv_rs_pci_gp104_attach(p, &probe, deliver_loan) == -EBUSY);
            gp104_blocked = false; /* destroy this synthetic board */
        }
    }
    CHECK(probe.grants == 1 && probe.transfers == 1 && probe.removals == 1);
    CHECK(!mock_pm_pins && !fixture_pci_module_refs && !acquired && !p->region);
}

static void check_gp104_probe(struct pci_dev *p)
{
    const struct pci_dev saved = *p;
    struct pci_driver other = {"nvidia_rs"};
    struct nv_rs_pci retained = {.pdev = p, .removed = true};
    const u16 command = rebar_pci_cmd;
    const u32 boot0 = mmio[0], boot1 = mmio[1], boot42 = mmio[0xa00/4];
    const int expected[] = {
        [WILDCARD] = -ENODEV, [WRONG_BDF] = -ENODEV, [WRONG_DRIVER] = -ENODEV,
        [BUSY_DRIVER] = -EBUSY, [NOT_ADMITTED] = -ENODEV, [CONFLICT] = -EBUSY,
        [REFUSE] = -EPERM, [BAD_GRANT] = -EINVAL, [LATE_CONFLICT] = -EBUSY,
        [MODULE_GOING] = -ENODEV, [PRIMARY] = -ENODEV, [RETAINED] = -EBUSY,
        [BAR_BUSY] = -EBUSY, [WRONG_CHIP] = -ENODEV, [BAD_BOOT42] = -ENODEV,
        [REGISTER_ERROR] = -ENOSPC, [REFUSE_TRANSFER] = -EPERM, [NO_BEGIN] = -ESTALE,
        [ABANDONED] = -EIO, [NO_END] = -ESTALE, [REVOKED] = -ESTALE, [END_ERROR] = -EIO,
        [BAD_RESULT] = -EINVAL, [LOST] = -ESTALE, [RETIRE_ERROR] = -EBUSY,
        [DMA_DEFERRED] = -ESTALE, [PCI_PINNED] = -ESTALE, [COMPLETE] = 0,
    };

    CHECK(nv_rs_pci_gp104_compute_probe(NULL, &probe, probe_authorize, probe_transfer) == -EINVAL);
    CHECK(nv_rs_pci_gp104_compute_probe(p, NULL, probe_authorize, probe_transfer) == -EINVAL);
    CHECK(nv_rs_pci_gp104_compute_probe(p, &probe, NULL, probe_transfer) == -EINVAL);
    CHECK(nv_rs_pci_gp104_compute_probe(p, &probe, probe_authorize, NULL) == -EINVAL);
    for (enum probe_fault f = WILDCARD; f <= COMPLETE; ++f) {
        const unsigned int reads = mmio_reads, writes = mmio_writes;

        memset(&probe, 0, sizeof(probe));
        probe.fault = f;
        pci_target = f == WILDCARD ? "*" : "0000:01:00.0";
        p->driver = f == WRONG_DRIVER ? &other : &own;
        p->driver_data = f == BUSY_DRIVER ? p : NULL;
        fixture_pci_module_going = f == MODULE_GOING;
        rebar_vga_default = f == PRIMARY ? p : NULL;
        retained_pci = f == RETAINED ? &retained : NULL;
        busy_bar = f == BAR_BUSY ? 3 : 0;
        /* Same GP104 identity as the KernelGpu transfer fixture. */
        mmio[0] = f == WRONG_CHIP ? 0x13500000 : 0x134000a1;
        mmio[1] = 0;
        mmio[0xa00/4] = f == BAD_BOOT42 ? 0xbad00000 : 0x13400000;
        device_lock(&p->dev);
        CHECK(nv_rs_pci_gp104_compute_probe(p, &probe, probe_authorize, probe_transfer) == expected[f]);
        CHECK(p->dev.locked && !p->cfg_held && p->driver_data == (f == BUSY_DRIVER ? p : NULL));
        device_unlock(&p->dev);
        CHECK(probe.grants == (f >= REFUSE) && probe.registrations == (f >= REGISTER_ERROR));
        CHECK(probe.transfers == (f >= REFUSE_TRANSFER) && probe.removals == probe.transfers);
        CHECK(mmio_reads == reads + (f >= WRONG_CHIP ? 3 : 0) && mmio_writes == writes);
        /* Begin and drain, plus a drain on successful end. The adapter also
         * clears MASTER when releasing a connected, unpinned lease. */
        unsigned int drains = f < ABANDONED ? 0u : f <= REVOKED ? 2u : 3u;
        bool released = f >= BAR_BUSY && !mock_pm_pins && !p->disconnected;
        CHECK(p->master_clears == saved.master_clears + drains + released);
        /* Destroy intentionally retained test doubles only. */
        if (f == PCI_PINNED)
            nv_rs_pci_put(probe_owner.lease);
        if (f == RETIRE_ERROR || f == DMA_DEFERRED) {
            CHECK(mock_pm_pins == 1 && probe_owner.lease->dma_users == 1);
            drop_preparation(probe_owner.lease);
        }
        if (f == RETIRE_ERROR || f == ABANDONED || f == NO_END || f == REVOKED) {
            CHECK(fixture_pci_module_refs == 1 && probe_owner.lease->refs.count == 1);
            CHECK(mock_pm_pins == 1 && acquired == 10 && p->region == 2);
            nv_rs_pci_put(probe_owner.lease);
            module_put(THIS_MODULE);
        }
        CHECK(!fixture_pci_module_refs && !mock_pm_pins && !acquired && !p->region);
        CHECK(!p->mappings && !p->enables && p->references == 1);
        *p = saved;
        rebar_pci_cmd = command;
    }
    check_loan_dispatch(p);
    *p = saved;
    rebar_pci_cmd = command;
    mmio[0] = boot0;
    mmio[1] = boot1;
    mmio[0xa00/4] = boot42;
}
