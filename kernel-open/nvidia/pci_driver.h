/* SPDX-License-Identifier: MIT */
#ifndef NV_RS_PCI_DRIVER_H
#define NV_RS_PCI_DRIVER_H
#include <linux/types.h>
bool nv_rs_gp104_rm_resident_end(void);
bool nv_rs_gp104_rm_ce_copy(void);
bool nv_rs_gp104_rm_sm61_compute(void);
bool nv_rs_gp104_rm_sm61_dma(void);
bool nv_rs_gp104_rm_context_prefix(void);
bool nv_rs_gp104_rm_client_gr(void);
int nv_rs_pci_driver_register(void);
void nv_rs_pci_driver_unregister(void);
void nv_rs_pci_notify_boot_ended(void);
#endif
