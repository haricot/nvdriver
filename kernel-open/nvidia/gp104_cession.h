/* SPDX-License-Identifier: MIT */
/* Included by pci_driver.c only. One synchronous loan from a cooperating
 * owner of an already unbound board. Neither probe nor unbind creates one. */
#ifndef NV_RS_GP104_CESSION_H
#define NV_RS_GP104_CESSION_H

struct gp104_loan {
    struct pci_dev *pdev;
    void *task;
    void *context;
    int (*deliver)(void *, void *, u32 *);
    bool entered;
    int result;
    u32 quarantine;
};

static DEFINE_MUTEX(gp104_loan_lock);
static struct gp104_loan *gp104_pending;
static bool gp104_blocked;

/* Called under the PCI device lock. Never allow the default path to run
 * concurrently with a loan. Only the synchronous attaching task may touch
 * the borrowed context, even when hotplug reuses the same BDF. */
static int gp104_dispatch(struct pci_dev *pdev)
{
    struct gp104_loan *loan;
    int error = 0;

    if (strcmp(pci_name(pdev), "0000:01:00.0"))
        return 0;
    mutex_lock(&gp104_loan_lock);
    loan = gp104_pending;
    if (gp104_blocked)
        error = -EBUSY;
    else if (loan) {
        if (loan->pdev != pdev || loan->task != current || loan->entered)
            error = -EBUSY;
        else
            loan->entered = true;
    }
    mutex_unlock(&gp104_loan_lock);
    if (error || !loan)
        return error;

    loan->result = loan->deliver(loan->context, pdev, &loan->quarantine);
    /* The private probe has retired its drvdata. Never report a durable
     * Linux binding or let the PCI core retry a borrowed context. */
    return -ENODEV;
}

/* Requires a pinned pci_dev and a registered driver throughout, no device
 * lock held by the sender. Never detach, evict a framebuffer or scan a bus. */
int nv_rs_pci_gp104_attach(struct pci_dev *pdev, void *ctx,
                         int (*deliver)(void *, void *, u32 *))
{
    struct gp104_loan loan = {
        .pdev = pdev, .task = current, .context = ctx, .deliver = deliver,
        .result = -ESTALE, .quarantine = 1,
    };
    int error;

    if (!pdev || !ctx || !deliver)
        return -EINVAL;
    if (!pci_target || strcmp(pci_target, "0000:01:00.0") ||
        strcmp(pci_target, pci_name(pdev)) || !nv_rs_pci_gp104_maxq(pdev))
        return -ENODEV;
    mutex_lock(&gp104_loan_lock);
    if (gp104_blocked || gp104_pending) {
        mutex_unlock(&gp104_loan_lock);
        return -EBUSY;
    }
    gp104_pending = &loan;
    mutex_unlock(&gp104_loan_lock);

    /* Do not nest the loan mutex with device_lock, RM or GPU locks. The
     * device core rejects a bound device under its own device lock. */
    error = gp104_attach_unbound(pdev);
    mutex_lock(&gp104_loan_lock);
    gp104_pending = NULL;
    if (loan.entered && (error != -ENODEV || loan.quarantine || loan.result > 0))
        gp104_blocked = true;
    mutex_unlock(&gp104_loan_lock);
    if (!loan.entered)
        return error < 0 ? error : -ESTALE;
    if (error != -ENODEV || loan.result > 0)
        return -ESTALE;
    return loan.quarantine && !loan.result ? -EBUSY : loan.result;
}
#endif
