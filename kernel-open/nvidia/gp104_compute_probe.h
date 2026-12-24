/* SPDX-License-Identifier: MIT */
/* Private to pci_driver.c and its host fixture. No module parameter, user
 * entry point or fallback from the display and laboratory probes. */
#ifndef NV_RS_GP104_COMPUTE_PROBE_H
#define NV_RS_GP104_COMPUTE_PROBE_H

static int nv_rs_probe_boot(struct nv_rs_pci *lease, struct nv_rs_probe_info *info,
                            bool gp104)
{
    int error;

    error = nv_rs_pci_read32(lease, 0, &info->boot0);
    if (error) return error;
    error = nv_rs_pci_read32(lease, 4, &info->boot1);
    if (error) return error;
    error = nv_rs_pci_read32(lease, 0xa00, &info->boot42);
    if (error) return error;
    if (info->boot0 == U32_MAX || info->boot42 == U32_MAX ||
        (info->boot0 >> 20) == 0xbadU || (info->boot42 >> 20) == 0xbadU ||
        (gp104 && (info->boot0 >> 20) != 0x134))
        return -ENODEV;
    return 0;
}

static int nv_rs_register_probe(struct pci_dev *pdev, struct nv_rs_pci *lease,
                                struct nv_rs_probe_info *info,
                                struct nv_rs_gpu_owner **owner)
{
    info->vendor = pdev->vendor;
    info->device = pdev->device;
    info->subvendor = pdev->subsystem_vendor;
    info->subdevice = pdev->subsystem_device;
    return nv_rs_gpu_owner_create(lease, info, owner);
}

#ifndef NV_RS_PCI_TEST_EDU
int nv_rs_pci_gp104_compute_probe(struct pci_dev *pdev, void *ctx,
        int (*authorize)(void *, void *),
        int (*transfer)(void *, void *, void *, void *))
{
    struct nv_rs_probe_info info;
    struct nv_rs_gpu_owner *owner;
    struct nv_rs_pci *lease;
    int error, retired;

    if (!pdev || !ctx || !authorize || !transfer)
        return -EINVAL;
    device_lock_assert(&pdev->dev);
    if (pdev->driver != &nv_rs_driver || !pci_target ||
        strcmp(pci_target, "0000:01:00.0") || strcmp(pci_target, pci_name(pdev)) ||
        !nv_rs_pci_gp104_handoff_allowed(pdev))
        return -ENODEV;
    error = nv_rs_probe_admitted(pdev);
    if (error)
        return error;
    if (pci_get_drvdata(pdev) || gp104_competing_paths(pdev))
        return -EBUSY;
    /* No PCI mutation, owner or BAR reservation before independent approval.
     * The grant must cover this entire scope, including owner removal. */
    error = authorize(ctx, pdev);
    if (error)
        return error < 0 ? error : -EINVAL;
    if (pdev->driver != &nv_rs_driver || pci_get_drvdata(pdev) || gp104_competing_paths(pdev))
        return -EBUSY;
    if (!try_module_get(THIS_MODULE))
        return -ENODEV;
    error = nv_rs_pci_open_gp104_compute(pdev, &lease);
    if (error)
        goto put_module;
    error = nv_rs_probe_boot(lease, &info, true);
    if (error)
        goto release_private;
    /* Owner creation consumes the incoming lease only on success. Keep
     * our own inspection reference past synchronous registry retirement. */
    if (!nv_rs_pci_get(lease)) {
        error = -ENODEV;
        goto release_private;
    }
    error = nv_rs_register_probe(pdev, lease, &info, &owner);
    if (error) {
        nv_rs_pci_put(lease);
        goto release_private;
    }
    /* The driver base pins KernelGpu until remove. The private key never
     * reaches diagnostic open, RM nodes, ACPI or hwmon registration.
     * drvdata makes the existing PM/AER revocation hook see this lease. */
    pci_set_drvdata(pdev, owner);
    error = transfer(ctx, pdev, lease, nv_rs_gpu_owner_state(owner));
    if (error > 0)
        error = -EINVAL;
    nv_rs_pci_gp104_compute_revoke(lease);
    if (pci_get_drvdata(pdev) == owner)
        pci_set_drvdata(pdev, NULL);
    else
        error = -ESTALE;
    nv_rs_gpu_owner_remove(owner);
    retired = nv_rs_pci_gp104_compute_retired(lease);
    nv_rs_pci_put(lease);
    if (retired == -EBUSY)
        return retired; /* Unretired registry owns its base. Retain code. */
    if (!error)
        error = retired;
    goto put_module;

release_private:
    nv_rs_gp104_release_private(lease);
put_module:
    module_put(THIS_MODULE);
    return error;
}
#endif
#endif
