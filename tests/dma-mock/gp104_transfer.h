/* SPDX-License-Identifier: MIT */
/* Synthetic host bridge. tests/pci-mock exercises the Linux implementation. */
static struct {
    bool ready, held, revoked, drained, returned, abandoned;
    unsigned wcursor, vcursor, ignore;
    u32 wpr[16], vpr[4], writes[14];
    struct nv_rs_pci *pci;
    void *gpu;
    unsigned probe_fault, opened;
} transfer;

void fixture_probe_gpu(void *gpu, unsigned fault)
{
    transfer.gpu = gpu;
    transfer.probe_fault = fault;
}

unsigned fixture_probe_opened(void) { return transfer.opened; }

/* The device core and contention on the pending request are exercised by
 * the separate PCI fixture. Preserve the synchronous Rust callback here. */
int nv_rs_pci_gp104_attach(void *dev, void *ctx,
                          int (*deliver)(void *, void *, u32 *))
{
    u32 quarantine = 1;
    int rc;
    assert(dev == mock_pci && ctx && !transfer.opened);
    if (transfer.probe_fault == 9) return -EBUSY;
    if (transfer.probe_fault == 10) return 0;
    rc = deliver(ctx, transfer.probe_fault == 11 ? NULL : dev, &quarantine);
    if (transfer.probe_fault == 12) return -ESTALE;
    if (transfer.probe_fault == 13) return deliver(ctx, dev, &quarantine);
    assert(!quarantine || rc < 0);
    return rc;
}

/* Deliberately break the callback contract to check the Rust boundary.
 * The Linux implementation and its own cleanup are tested in pci-mock. */
int nv_rs_pci_gp104_compute_probe(void *dev, void *ctx,
        int (*authorize)(void *, void *),
        int (*enter)(void *, void *, void *, void *))
{
    unsigned fault = transfer.probe_fault;
    int rc;
    assert(dev == mock_pci && ctx && transfer.gpu);
    if (fault == 1) return enter(ctx, dev, dev, transfer.gpu);
    if (fault == 2) return 0;
    rc = authorize(ctx, fault == 3 ? NULL : dev);
    if (rc) return rc;
    if (fault == 4) return authorize(ctx, dev);
    if (fault == 5) return 0;
    transfer.opened++;
    rc = enter(ctx, fault == 6 ? NULL : dev,
               fault == 7 ? (void *)&transfer : dev, transfer.gpu);
    if (rc) return rc;
    if (fault == 8) return -ESTALE;
    return transfer.returned && !transfer.held ? 0 : -ESTALE;
}

void fixture_transfer_init(const u32 *wpr, const u32 *vpr, unsigned ignore)
{
    memcpy(transfer.wpr, wpr, sizeof(transfer.wpr));
    memcpy(transfer.vpr, vpr, sizeof(transfer.vpr));
    transfer.ignore = ignore;
    transfer.ready = true;
}

void fixture_transfer_revoke(void) { transfer.revoked = true; }
void fixture_transfer_rotate(unsigned wpr, unsigned vpr)
{
    transfer.wcursor += wpr;
    transfer.vcursor += vpr;
}

unsigned fixture_transfer_result(u32 *out)
{
    memcpy(out, transfer.writes, sizeof(transfer.writes));
    return transfer.returned ? 1 : transfer.abandoned ? 2 : 0;
}

int nv_rs_pci_gp104_compute_begin(struct nv_rs_pci *p, u64 *ticket)
{
    if (!transfer.ready || nv_rs_pci_is_removed(p))
        return -ENODEV;
    transfer.ready = false;
    transfer.held = true;
    transfer.pci = p;
    *ticket = 42;
    return 0;
}

int nv_rs_pci_gp104_compute_current(struct nv_rs_pci *p, u64 ticket)
{
    return transfer.held && !transfer.revoked && transfer.pci == p &&
           !nv_rs_pci_is_removed(p) && ticket == 42 ? 0 : -ESTALE;
}

int nv_rs_pci_gp104_compute_drain(struct nv_rs_pci *p, u64 ticket)
{
    int rc = nv_rs_pci_gp104_compute_current(p, ticket);
    if (rc || fixture_dma_pending)
        return rc ? rc : -EBUSY;
    transfer.drained = true;
    return 0;
}

int nv_rs_pci_gp104_compute_end(struct nv_rs_pci *p, u64 ticket)
{
    int rc = nv_rs_pci_gp104_compute_current(p, ticket);
    if (rc || fixture_dma_pending || !transfer.drained)
        return rc ? rc : -EBUSY;
    assert(transfer.wcursor % 16 == 0 && transfer.vcursor % 4 == 0);
    transfer.returned = true;
    transfer.held = false;
    return 0;
}

int nv_rs_pci_gp104_compute_abandon(struct nv_rs_pci *p, u64 ticket)
{
    assert(transfer.held && transfer.pci == p && ticket == 42);
    transfer.held = false;
    transfer.abandoned = true;
    return 0;
}

/* The host bridge has no framebuffer and never runs a real RM thread.
 * Only explicitly staged, client-free transfer fixtures reach begin. */
int nv_rs_pci_gp104_runtime_handoff(struct nv_rs_pci *p)
{
    assert(p == mock_pci);
    transfer.opened++;
    return transfer.ready ? 0 : -ENODEV;
}

int nv_rs_pci_gp104_runtime_begin(struct nv_rs_pci *p, void *screen)
{
    u64 ticket;
    assert(screen);
    return nv_rs_pci_gp104_compute_begin(p, &ticket);
}

int nv_rs_pci_gp104_runtime_current(struct nv_rs_pci *p)
{
    return nv_rs_pci_gp104_compute_current(p, 42);
}

int nv_rs_pci_gp104_runtime_drain(struct nv_rs_pci *p)
{
    return nv_rs_pci_gp104_compute_drain(p, 42);
}

int nv_rs_pci_gp104_runtime_end(struct nv_rs_pci *p)
{
    return nv_rs_pci_gp104_compute_end(p, 42);
}

void nv_rs_pci_gp104_compute_revoke(struct nv_rs_pci *p)
{
    if (transfer.held)
        assert(!nv_rs_pci_gp104_compute_abandon(p, 42));
}
