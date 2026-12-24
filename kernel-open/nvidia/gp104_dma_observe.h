/* SPDX-License-Identifier: MIT */
#ifndef NV_RS_GP104_DMA_OBSERVE_H
#define NV_RS_GP104_DMA_OBSERVE_H
#include "gp104_pci_sample.h"

/* The driver core serializes this private probe. No owner, IRQ, open or
 * first-open worker has been published. Never arm bus mastering here. */
static int nv_rs_dma_checkpoint(struct pci_dev *pdev, struct nv_rs_pci *lease,
                                u32 code)
{
    u32 sample;
    int rc = nv_rs_dma_pci_sample(pdev, &sample);

    if (rc)
        return rc;
    nv_rs_bringup_note(lease, code, sample);
    if (code != 0x4c470401 && !gp104_dma_parked(sample))
        return -EBUSY;
    return 0;
}

static int nv_rs_dma_observe_once(struct pci_dev *pdev, struct nv_rs_pci *lease,
                                  void *scratch)
{
    int rc, end;

    nv_rs_bringup_note(lease, 0x4c470400, 1);
    rc = nv_rs_dma_checkpoint(pdev, lease, 0x4c470401);
    if (rc)
        return rc;
    rc = nv_rs_pci_quiesce_dma(lease);
    nv_rs_bringup_note(lease, 0x4c470402, rc);
    if (rc)
        return rc;
    rc = nv_rs_dma_checkpoint(pdev, lease, 0x4c470403);
    if (rc)
        return rc;
    rc = nv_rs_gp104_fifo_observe(lease, scratch);
    /* A FIFO refusal still allows one final PCI configuration check.
     * Do not issue any further BAR0 reads or retry the drain. */
    nv_rs_bringup_note(lease, 0x4c470481, rc);
    end = nv_rs_dma_checkpoint(pdev, lease, 0x4c470404);
    return end ? end : rc;
}

#endif
