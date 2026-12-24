/* SPDX-License-Identifier: MIT */
#ifndef NV_RS_GP104_PCI_SAMPLE_H
#define NV_RS_GP104_PCI_SAMPLE_H

/* PCI only. A successful sample does not imply an idle GPU. */
static int nv_rs_dma_pci_sample(struct pci_dev *pdev, u32 *sample)
{
    u16 command, status;

    if (!pci_is_pcie(pdev) || pdev->current_state != PCI_D0 ||
        pci_read_config_word(pdev, PCI_COMMAND, &command) ||
        command == U16_MAX || !(command & PCI_COMMAND_MEMORY) ||
        pcie_capability_read_word(pdev, PCI_EXP_DEVSTA, &status) ||
        status == U16_MAX)
        return -EIO;
    *sample = ((u32)status << 16) | command;
    return 0;
}

static int gp104_dma_parked(u32 sample)
{
    return !(sample & (PCI_COMMAND_MASTER | (PCI_EXP_DEVSTA_TRPND << 16)));
}

#endif
