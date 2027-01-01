// SPDX-License-Identifier: MIT
/* Opt-in ownership path. A bound PCI device is not a CUDA-ready GPU. */
#include <linux/pci.h>
#include <linux/delay.h>
#include <linux/firmware.h>
#if IS_REACHABLE(CONFIG_CRYPTO_LIB_SHA256)
#include <crypto/sha2.h>
#endif
#include <linux/jiffies.h>
#include <linux/list.h>
#include <linux/pm.h>
#include <linux/pm_runtime.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/slab.h>
#include <linux/mm.h>
#include <linux/string.h>
#include <linux/wait.h>
#include <linux/workqueue.h>
#include "pci_adapter.h"
#include "gp104_pmu_observe.h"
#include "pci_driver.h"
#include "platform_driver.h"
#include "sriov_reveal.h"
#include "gpu_owner.h"
#include "rmapi_node.h"
#include "hwmon_adapter.h"
extern int nv_rs_gp104_fifo_observe(struct nv_rs_pci *lease, void *scratch);
extern int nv_rs_gp104_initial_admit(struct pci_dev *pdev, struct nv_rs_pci *pci,
                                     const u8 *ls_data, const u8 *scrubber_data,
                                     unsigned int initial_mode);
extern int nv_rs_gp104_client_admit(struct pci_dev *pdev, struct nv_rs_pci *pci,
                                    const u8 *ls_data, const u8 *scrubber_data,
                                    const u32 *client_gr_maps);
extern int nv_rs_gp104_runtime_admit(struct pci_dev *pdev, struct nv_rs_pci *pci);
extern int nv_rs_gp104_scan_observe(struct nv_rs_pci *lease, void *scratch, u32 pass);
extern int nv_rs_gp104_surface_observe(struct nv_rs_pci *lease, void *scratch, u32 pass);
#include "gp104_dma_observe.h"
#include "gp104_retained.h"
#include "acpi_power_adapter.h"
extern bool nv_rs_pci_admitted(u8 class, u32 subclass, u16 vendor, u16 device,
                               u16 subvendor, u16 subdevice);
extern int nv_rs_gpu_pm_suspend_begin(void *storage, u32 action,
                                      bool runtime_was_active, u32 *out_gpu_id);
extern void nv_rs_gpu_pm_suspend_rollback(void *storage);
extern int nv_rs_gpu_pm_resume_begin(void *storage, u32 *out_flags,
                                     u32 *out_gpu_id);
extern void nv_rs_gpu_pm_resume_finish(void *storage);
extern void nv_rs_gpu_pm_resume_fail(void *storage);
extern bool nv_rs_gpu_pm_is_suspended(const void *storage);
extern bool nv_rs_gpu_pm_is_runtime_suspended(const void *storage);
extern bool nv_rs_gpu_pm_has_resume_failed(const void *storage);
extern int nv_rs_gpu_pm_runtime_suspend(void *storage, bool runtime_was_active);
extern int nv_rs_gpu_pm_runtime_resume_begin(void *storage, u32 *out_flags);
extern void nv_rs_gpu_pm_runtime_resume_finish(void *storage);
extern int nv_rs_gpu_pm_verify_alive(void *storage);
extern int nv_rs_gpu_pm_suspend_cleanup(u32 gpu_id, bool removing);
extern void nv_rs_gpu_pm_mark_suspend_teardown_skipped(u32 gpu_id);
extern void nv_rs_gpu_pm_forget_heap_zero(u32 gpu_id);
extern u32 nv_rs_gpu_pm_quarantine_state(u32 gpu_id);
extern int nv_rs_gpu_pm_retry_retained_cleanup(u32 gpu_id);
extern void nv_rs_modeset_notify_suspend(u32 gpu_id);
extern void nv_rs_modeset_notify_resume(u32 gpu_id);
extern void nv_rs_modeset_dma_note_gpu_quiescence(u32 gpu_id, bool quiesced);

#define NV_RS_PM_ACTION_HIBERNATE 0u
#define NV_RS_PM_ACTION_STANDBY   1u
#define NV_RS_PM_RESUME_RESTART_RUNTIME (1u << 1)
#define NV_RS_PM_RESUME_FROM_SYSTEM     (1u << 2)
#define NV_RS_PM_QUARANTINE_NONE             0u
#define NV_RS_PM_QUARANTINE_PERMANENT        2u
#define NV_RS_PM_QUARANTINE_BOOT_IN_PROGRESS 3u
#ifdef NV_RS_PCI_TEST_EDU
static char *pci_target = "";
#else
static char *pci_target = "*";
#endif
module_param(pci_target, charp, 0400);
MODULE_PARM_DESC(pci_target, "Explicit BDF (or comma-separated BDF list, or * [default]) for ownership/bring-up; empty acquires no GPUs");

static bool gp104_rm_initial;
module_param(gp104_rm_initial, bool, 0400);
MODULE_PARM_DESC(gp104_rm_initial,
    "GP104 Max-Q firmware boot only, first RM owner requires gp104_rm_runtime and gp104_nvdec_scrub");

static bool gp104_rm_reserve_compute;
module_param(gp104_rm_reserve_compute, bool, 0400);
MODULE_PARM_DESC(gp104_rm_reserve_compute,
    "GP104 Max-Q first RM owner only, reserve 13 MiB with the 8 MiB boot limit and DMA disabled");

/* Stock divergence SD-34. Only the cold allocator may test its extension.
 * The ordinary 13 MiB reservation grants no additional write access. */
static bool gp104_rm_test_extension;
module_param(gp104_rm_test_extension, bool, 0400);
MODULE_PARM_DESC(gp104_rm_test_extension,
    "GP104 Max-Q first RM owner only, test and restore PRAMIN samples in the 5 MiB extension of gp104_rm_reserve_compute");

static bool gp104_rm_hold_gr;
module_param(gp104_rm_hold_gr, bool, 0400);
MODULE_PARM_DESC(gp104_rm_hold_gr,
    "GP104 Max-Q first RM owner only, retain GR with gp104_rm_reserve_compute and DMA disabled, exclusive with gp104_rm_test_extension");

/* This opt-in alone has no runnable consumer. Both profiles keep PCI
 * bus mastering off. */
static bool gp104_rm_pfifo;
module_param(gp104_rm_pfifo, bool, 0400);
MODULE_PARM_DESC(gp104_rm_pfifo,
    "Laboratory only, verify private PFIFO load and withdrawal under gp104_rm_hold_gr with all lists suspended");

static bool gp104_rm_execute;
module_param(gp104_rm_execute, bool, 0400);
MODULE_PARM_DESC(gp104_rm_execute,
    "Laboratory only, one private channel 0 host command at RM close with gp104_rm_pfifo, gp104_rm_shared_ce and gp104_rm_userd_l2");

/* Older launchers do not authorize both the shared engines and global
 * L2 maintenance. Require all three flags for private mode 29. */
static bool gp104_rm_shared_ce;
module_param(gp104_rm_shared_ce, bool, 0400);
MODULE_PARM_DESC(gp104_rm_shared_ce,
    "Laboratory only, temporarily enable CE0 and CE1 alongside GR for gp104_rm_execute, no copy commands");

static bool gp104_rm_userd_l2;
module_param(gp104_rm_userd_l2, bool, 0400);
MODULE_PARM_DESC(gp104_rm_userd_l2,
    "Laboratory only, allow one GPU-wide L2 clean and invalidate for a USERD visibility mismatch with gp104_rm_execute");

/* This opt-in changes neither the bootstrap mode nor the published PCI
 * owner. The normal execution profile still requires active USERD agreement. */
static bool gp104_rm_resident_end;
module_param(gp104_rm_resident_end, bool, 0400);
MODULE_PARM_DESC(gp104_rm_resident_end,
    "Laboratory only, require resident channel evidence for deferred USERD comparison with gp104_rm_execute");

static bool gp104_rm_ce_copy;
module_param(gp104_rm_ce_copy, bool, 0400);
MODULE_PARM_DESC(gp104_rm_ce_copy,
    "Laboratory only, execute two 4 KiB VRAM-to-VRAM CE copies on GRCE with gp104_rm_resident_end");

static bool gp104_rm_sm61_compute;
module_param(gp104_rm_sm61_compute, bool, 0400);
MODULE_PARM_DESC(gp104_rm_sm61_compute,
    "Laboratory only, execute single-block add_sm61 kernel in VRAM on 0xc1c0 with gp104_rm_resident_end");

static bool gp104_rm_sm61_dma;
module_param(gp104_rm_sm61_dma, bool, 0400);
MODULE_PARM_DESC(gp104_rm_sm61_dma,
    "Laboratory only, execute add_sm61 with coherent sysmem INPUT/OUTPUT DMA on 0xc1c0 and strict IOMMU");

static bool gp104_rm_context_prefix;
module_param(gp104_rm_context_prefix, bool, 0400);
MODULE_PARM_DESC(gp104_rm_context_prefix,
    "Laboratory only, reserve an extra private 8 MiB below the 13 MiB arena with gp104_rm_sm61_dma");

static bool gp104_rm_client_gr;
module_param(gp104_rm_client_gr, bool, 0400);
MODULE_PARM_DESC(gp104_rm_client_gr,
    "Laboratory only, GP104 first RM owner with client GR images, excludes private PFIFO tests");

static bool gp104_display_handoff;
module_param(gp104_display_handoff, bool, 0400);
MODULE_PARM_DESC(gp104_display_handoff,
    "Laboratory only: detach firmware display during GP104 Max-Q probe (loses local console)");

static bool gp104_pmu_observe;
module_param(gp104_pmu_observe, bool, 0400);
MODULE_PARM_DESC(gp104_pmu_observe, "Read GP104 Max-Q PMU state once during Laboratory handoff");

static bool gp104_retained_console;
module_param(gp104_retained_console, bool, 0400);
MODULE_PARM_DESC(gp104_retained_console, "Laboratory only: test retained GP104 BOOTFB and register a fixed text console");
static bool gp104_schedule_window;
module_param(gp104_schedule_window, bool, 0400);
MODULE_PARM_DESC(gp104_schedule_window,
    "Laboratory only: temporarily suspend GP104 scheduling and read indexed protections with fbcon retained");
static bool gp104_nvdec_observe;
module_param(gp104_nvdec_observe, bool, 0400);
MODULE_PARM_DESC(gp104_nvdec_observe,
    "Laboratory only: sample GP104 NVDEC prerequisites only, unless the separate capacity option is set");

static bool gp104_nvdec_capacity;
module_param(gp104_nvdec_capacity, bool, 0400);
MODULE_PARM_DESC(gp104_nvdec_capacity,
    "Laboratory only: temporarily enable NVDEC for HWCFG readback, without firmware or VRAM access");

static bool gp104_nvdec_qualify;
module_param(gp104_nvdec_qualify, bool, 0400);
MODULE_PARM_DESC(gp104_nvdec_qualify,
    "Laboratory only: retain GP104 LSFM/ACR host objects and active power after stopped NVDEC checks, no upload or start");

static bool gp104_nvdec_scrub;
module_param(gp104_nvdec_scrub, bool, 0400);
MODULE_PARM_DESC(gp104_nvdec_scrub,
    "Opt in to the signed GP104 NVDEC scrubber for the Laboratory or first RM owner");

static bool gp104_vram_check;
module_param(gp104_vram_check, bool, 0400);
MODULE_PARM_DESC(gp104_vram_check,
    "Laboratory only: opt-in safe-page PRAMIN VRAM roundtrip after clean signed NVDEC scrub");

static bool gp104_acr_check;
module_param(gp104_acr_check, bool, 0400);
MODULE_PARM_DESC(gp104_acr_check,
    "Laboratory only: opt-in 3-client linux-firmware SEC2 ACR load/unload check after clean NVDEC scrub");

static bool gp104_fecs_check;
module_param(gp104_fecs_check, bool, 0400);
MODULE_PARM_DESC(gp104_fecs_check,
    "Laboratory only: opt-in bounded ACR + GR non-context + SEC2 LS -> FECS/GPCCS bootstrap check");

static bool gp104_golden_check;
module_param(gp104_golden_check, bool, 0400);
MODULE_PARM_DESC(gp104_golden_check,
    "Laboratory only: opt-in bounded Phase 5 GP104 GR golden context create/readback/scrub check");

static bool gp104_residency_check;
module_param(gp104_residency_check, bool, 0400);
MODULE_PARM_DESC(gp104_residency_check,
    "Laboratory only: measure GP104 FECS to PRAMIN visibility and retain a private host copy without submission");

/* The exact 580.178.04 GP104 +450 image after _nv016965rm, production
 * signature, including the entire data segment. No hash supplied by the
 * file or by userspace. This never attests to Falcon execution. */
struct gp104_acr_slice {
    const u8 *ptr;
    size_t len;
};

struct gp104_acr_spec {
    const char *path;
    size_t size;
    u8 sha256[32];
};

#define GP104_ACR_FW_COUNT 15
#define GP104_GR_GOLDEN_COUNT 3
/* GOLDEN_MAX_CTX_ALLOC in gp104_fecs_lifecycle.rs. FECS supplies the actual size. */
#define GP104_GR_SHADOW_BYTES (2u << 20)
#define GP104_ACR_WS_BYTES ((262144u) + (65536u) + (24576u) + (0x4cu * 2u))

struct gp104_images {
    const struct firmware *hs;
    const struct firmware *ls;
    const struct firmware *scrubber;
    const struct firmware *acr[GP104_ACR_FW_COUNT];
    const struct firmware *gr_nonctx;
    const struct firmware *gr_golden[GP104_GR_GOLDEN_COUNT];
    const struct firmware *client_gr_maps;
    u8 *shadow;
};

static const struct gp104_acr_spec gp104_gr_golden_specs[GP104_GR_GOLDEN_COUNT] = {
    { "nvidia/gp104/gr/sw_ctx.bin", 6216,
      { 0xee,0xc9,0x7c,0x35,0xcc,0xf2,0xc6,0x61,0x25,0xc4,0x90,0xc1,0x2a,0x33,0xf7,0x3d,
        0x8a,0x44,0xfd,0x68,0x26,0xd0,0x83,0x10,0x0c,0x6e,0xf7,0xf1,0x1f,0x0e,0xd0,0xe6 } },
    { "nvidia/gp104/gr/sw_bundle_init.bin", 7680,
      { 0x5f,0x54,0x38,0x72,0xe7,0x27,0x31,0xf1,0x64,0xe9,0xe9,0xf1,0xfc,0x19,0xfc,0x30,
        0xe7,0x3a,0x50,0x86,0x29,0xd2,0xc6,0xd0,0x72,0x4f,0xe6,0x24,0x7c,0x97,0x6c,0x50 } },
    { "nvidia/gp104/gr/sw_method_init.bin", 12288,
      { 0x11,0x23,0x17,0x6e,0xc9,0x3d,0xf9,0x04,0x6b,0x3f,0xb5,0x07,0x11,0x41,0x23,0x54,
        0x24,0xc1,0x01,0xe4,0x05,0x29,0x4f,0x50,0x54,0x94,0xe0,0x0b,0xa9,0x25,0xa7,0x19 } },
};

static const struct gp104_acr_spec gp104_gr_nonctx_spec = {
    "nvidia/gp104/gr/sw_nonctx.bin", 2496,
    { 0x29,0xb2,0x24,0x45,0xed,0x53,0x6a,0x85,0x29,0x08,0xec,0x6f,0x16,0x00,0xfe,0x75,
      0x79,0x51,0xde,0x7d,0xd7,0xef,0xf7,0x3c,0x62,0x7f,0x61,0x46,0x39,0x54,0x31,0x72 }
};

static const struct gp104_acr_spec gp104_acr_specs[GP104_ACR_FW_COUNT] = {
    { "nvidia/gp104/gr/fecs_bl.bin", 576,
      { 0x58,0xa1,0x49,0x06,0xa9,0xad,0x69,0xa1,0x41,0xea,0x41,0x74,0x81,0xa9,0x46,0x49,
        0x28,0xaa,0x0e,0x56,0xcf,0xf9,0x8a,0x35,0x75,0x3d,0x71,0x2a,0x91,0x02,0x9a,0xc7 } },
    { "nvidia/gp104/gr/fecs_inst.bin", 22760,
      { 0xd4,0xf0,0x70,0x6e,0x22,0x6f,0xd4,0x47,0x89,0x9f,0xa0,0x5b,0xdc,0x94,0xa6,0xed,
        0x3f,0x71,0xc6,0x7e,0x3e,0xbd,0xb8,0x81,0xf4,0x7e,0xcd,0x0c,0x7d,0x29,0x4e,0x63 } },
    { "nvidia/gp104/gr/fecs_data.bin", 2576,
      { 0x5d,0xc0,0x52,0x87,0x18,0xdc,0xff,0x24,0xa2,0x92,0xfb,0x4a,0x92,0xbd,0x1d,0x73,
        0x96,0x7e,0xeb,0x11,0xe2,0xe8,0x38,0x85,0x28,0x53,0x49,0x6e,0xde,0x46,0xde,0xa0 } },
    { "nvidia/gp104/gr/fecs_sig.bin", 192,
      { 0x9a,0x47,0x56,0x0b,0x4a,0x60,0xc6,0xc2,0x03,0xfe,0xd3,0xe4,0xdb,0xbf,0x5d,0xb5,
        0xda,0x48,0x14,0x00,0xee,0x13,0xb9,0x4c,0x92,0x1f,0xf9,0xf7,0x03,0x60,0x9b,0x9f } },
    { "nvidia/gp104/gr/gpccs_bl.bin", 576,
      { 0xaf,0x1d,0x42,0x21,0x9e,0x81,0x84,0xc1,0x0a,0xb8,0x9f,0xcd,0x93,0x60,0x7b,0x36,
        0xb2,0x24,0x0c,0x9c,0x56,0xe2,0x39,0xec,0x79,0x79,0x46,0x89,0x0c,0x80,0x64,0xc2 } },
    { "nvidia/gp104/gr/gpccs_inst.bin", 13307,
      { 0x36,0xad,0x0e,0xe7,0x4d,0xe6,0xb7,0x9a,0x41,0x01,0xcc,0x6c,0x4d,0x4a,0xa7,0x61,
        0x8c,0x49,0xa9,0x67,0x57,0x1c,0x04,0x4b,0x37,0xf5,0x1d,0x0f,0x53,0x6c,0xd5,0x2c } },
    { "nvidia/gp104/gr/gpccs_data.bin", 1832,
      { 0x6d,0xb5,0x4b,0x7a,0x0b,0x75,0xac,0x9f,0xbb,0x8f,0xeb,0x64,0x48,0x8c,0x36,0xc8,
        0x43,0xee,0xc4,0x7b,0xf4,0xdc,0xcd,0x72,0xb2,0x9b,0x7f,0x4c,0x55,0xbd,0xee,0x5e } },
    { "nvidia/gp104/gr/gpccs_sig.bin", 192,
      { 0x34,0x68,0x06,0x2a,0x8f,0x2e,0x02,0xb4,0x7a,0x00,0x99,0x3e,0x61,0x90,0xfb,0xd2,
        0x56,0x97,0x47,0xb4,0x30,0x4f,0xe9,0xeb,0x06,0xf9,0x3f,0xda,0xcb,0x62,0x62,0x99 } },
    { "nvidia/gp104/sec2/desc-1.bin", 656,
      { 0x0d,0x0c,0xe7,0x98,0x82,0x81,0xfc,0x91,0x15,0xd3,0xc6,0x32,0x0e,0x7b,0x90,0x4d,
        0x53,0x07,0x19,0xdd,0xea,0xcd,0xd8,0x5e,0xa2,0x9f,0x74,0x4b,0xa7,0xb0,0x39,0xee } },
    { "nvidia/gp104/sec2/image-1.bin", 109568,
      { 0x90,0x40,0x4a,0x9c,0x36,0x5e,0xb9,0xb2,0xd3,0xf6,0x92,0xc2,0x55,0xbc,0x3b,0x50,
        0xaf,0x93,0x13,0xcc,0xae,0x73,0x30,0x6d,0xf3,0x69,0xec,0x71,0x2c,0x4b,0x51,0x1e } },
    { "nvidia/gp104/sec2/sig-1.bin", 192,
      { 0x14,0xc3,0x52,0x44,0x27,0xb0,0x8a,0x6d,0xca,0x1f,0xc8,0x46,0xf3,0x83,0x03,0x87,
        0xee,0x83,0x5c,0x32,0x57,0x79,0x28,0x60,0x78,0x3e,0x5e,0x41,0x48,0x83,0x3e,0xbb } },
    { "nvidia/gp104/acr/bl.bin", 1280,
      { 0x01,0x32,0x6c,0xc9,0x97,0x71,0x6b,0xeb,0xb0,0xea,0xb9,0xfe,0x1f,0x46,0x3f,0xff,
        0xa0,0xee,0x58,0x60,0x79,0xe4,0xca,0x0e,0x5b,0xb0,0x96,0xab,0x6f,0xcf,0xed,0xab } },
    { "nvidia/gp104/acr/ucode_load.bin", 17152,
      { 0x5d,0x2c,0xe9,0x2a,0x78,0x1c,0x6c,0x42,0xa7,0x81,0xa5,0x0b,0xad,0xfb,0xfc,0x7d,
        0xb9,0x26,0x79,0x45,0x99,0x6e,0xe4,0x6a,0xaa,0x15,0x42,0x9f,0xac,0xdf,0x29,0x20 } },
    { "nvidia/gp104/acr/ucode_unload.bin", 3328,
      { 0x1f,0x13,0x9e,0x5a,0xda,0x19,0x3f,0xc1,0x91,0xed,0x9a,0x23,0x5a,0x53,0x90,0x10,
        0x76,0xd0,0x00,0x8f,0x3e,0xa1,0x5a,0xb7,0xca,0x66,0xd3,0x37,0x48,0xea,0x6a,0x03 } },
    { "nvidia/gp104/acr/unload_bl.bin", 1280,
      { 0xdc,0xee,0x20,0xbf,0xa5,0x64,0xda,0x6a,0x8f,0xad,0xc2,0x1d,0xd9,0xe0,0x08,0x7d,
        0x45,0xf6,0x30,0xb8,0xb1,0x8f,0x8e,0x29,0x69,0x54,0xa3,0xb8,0xf0,0xe2,0x81,0x73 } },
};

static int gp104_verify_acr_fw(const struct gp104_images *images)
{
#if IS_REACHABLE(CONFIG_CRYPTO_LIB_SHA256) && defined(NV_RS_RETAINED_AVAILABLE) && !defined(NV_RS_PCI_TEST_EDU)
    u8 digest[SHA256_DIGEST_SIZE];
    unsigned int i;

    for (i = 0; i < GP104_ACR_FW_COUNT; i++) {
        const struct firmware *f = images->acr[i];

        if (!f || !f->data || f->size != gp104_acr_specs[i].size)
            return -EBADMSG;
        sha256(f->data, f->size, digest);
        if (memcmp(digest, gp104_acr_specs[i].sha256, sizeof(digest)))
            return -EKEYREJECTED;
    }
    return 0;
#else
    return -EOPNOTSUPP;
#endif
}

static int gp104_verify_gr_nonctx(const struct firmware *f)
{
#if IS_REACHABLE(CONFIG_CRYPTO_LIB_SHA256) && defined(NV_RS_RETAINED_AVAILABLE) && !defined(NV_RS_PCI_TEST_EDU)
    u8 digest[SHA256_DIGEST_SIZE];

    if (!f || !f->data || f->size != gp104_gr_nonctx_spec.size)
        return -EBADMSG;
    sha256(f->data, f->size, digest);
    return memcmp(digest, gp104_gr_nonctx_spec.sha256, sizeof(digest)) ? -EKEYREJECTED : 0;
#else
    return -EOPNOTSUPP;
#endif
}

static int gp104_verify_gr_golden(const struct gp104_images *images)
{
#if IS_REACHABLE(CONFIG_CRYPTO_LIB_SHA256) && defined(NV_RS_RETAINED_AVAILABLE) && !defined(NV_RS_PCI_TEST_EDU)
    u8 digest[SHA256_DIGEST_SIZE];
    unsigned int i;

    for (i = 0; i < GP104_GR_GOLDEN_COUNT; i++) {
        const struct firmware *f = images->gr_golden[i];

        if (!f || !f->data || f->size != gp104_gr_golden_specs[i].size)
            return -EBADMSG;
        sha256(f->data, f->size, digest);
        if (memcmp(digest, gp104_gr_golden_specs[i].sha256, sizeof(digest)))
            return -EKEYREJECTED;
    }
    return 0;
#else
    return -EOPNOTSUPP;
#endif
}

/* 580.178.04 GP104. _nv030768rm gives each map's size. _nv031196rm
 * applies the selected policy to the first copy of _nv030785rm's base,
 * leaving the second copy intact. Only accept that exact ordered pair. */
static int gp104_verify_client_gr_maps(const struct firmware *maps)
{
#if IS_REACHABLE(CONFIG_CRYPTO_LIB_SHA256) && defined(NV_RS_RETAINED_AVAILABLE) && !defined(NV_RS_PCI_TEST_EDU)
    static const u8 expected[2][SHA256_DIGEST_SIZE] = {
        { 0x79,0xf7,0xa7,0x14,0x54,0x89,0xf7,0xd5,0xa7,0x09,0xe6,0x05,0xd9,0xf8,0x29,0x6b,
          0x44,0x27,0x4b,0x94,0x3b,0x0a,0x3b,0x7a,0xd5,0xbb,0x96,0x1e,0x04,0x93,0x82,0xe7 },
        { 0x5e,0x59,0xa1,0x64,0x58,0x03,0x30,0xef,0xd5,0x5b,0x8b,0x8f,0x49,0xfa,0xd9,0xc8,
          0xb3,0x3b,0x83,0xe9,0x27,0xd9,0x18,0xc4,0xd8,0xc3,0x5e,0x47,0x24,0x39,0x8b,0x29 },
    };
    const size_t bytes = 0x80000;
    u8 digest[SHA256_DIGEST_SIZE];
    unsigned int i;

    if (!maps || !maps->data || maps->size != ARRAY_SIZE(expected) * bytes ||
        !IS_ALIGNED((unsigned long)maps->data, sizeof(u32)))
        return -EBADMSG;
    for (i = 0; i < ARRAY_SIZE(expected); i++) {
        sha256(maps->data + i * bytes, bytes, digest);
        if (memcmp(digest, expected[i], sizeof(digest)))
            return -EKEYREJECTED;
    }
    return 0;
#else
    return -EOPNOTSUPP;
#endif
}

static void gp104_release_shadow(struct gp104_images *images)
{
    if (images->shadow) {
        memzero_explicit(images->shadow, GP104_GR_SHADOW_BYTES);
        kvfree(images->shadow);
        images->shadow = NULL;
    }
}

static void gp104_release_acr_fw(struct gp104_images *images)
{
    unsigned int i;

    gp104_release_shadow(images);
    for (i = 0; i < GP104_ACR_FW_COUNT; i++) {
        release_firmware(images->acr[i]);
        images->acr[i] = NULL;
    }
    for (i = 0; i < GP104_GR_GOLDEN_COUNT; i++) {
        release_firmware(images->gr_golden[i]);
        images->gr_golden[i] = NULL;
    }
    release_firmware(images->gr_nonctx);
    images->gr_nonctx = NULL;
}

static int gp104_scrubber_image(const struct firmware *scrubber)
{
#if IS_REACHABLE(CONFIG_CRYPTO_LIB_SHA256) && defined(NV_RS_RETAINED_AVAILABLE) && !defined(NV_RS_PCI_TEST_EDU)
    static const u8 expected[SHA256_DIGEST_SIZE] = {
        0x0f, 0x70, 0xa4, 0x3c, 0x18, 0x4d, 0x6d, 0xb4,
        0xc4, 0xc4, 0xf1, 0x82, 0x1b, 0xc5, 0x15, 0x76,
        0xde, 0xcc, 0x9e, 0x3d, 0x61, 0xf4, 0x53, 0x49,
        0xed, 0x11, 0x36, 0x21, 0xdf, 0x1e, 0x06, 0xe7,
    };
    u8 digest[SHA256_DIGEST_SIZE];

    if (!scrubber || !scrubber->data || scrubber->size != 3840)
        return -EBADMSG;
    sha256(scrubber->data, scrubber->size, digest);
    return memcmp(digest, expected, sizeof(digest)) ? -EKEYREJECTED : 0;
#else
    return -EOPNOTSUPP;
#endif
}

static int gp104_nvdec_image(const struct gp104_images *images)
{
#if IS_REACHABLE(CONFIG_CRYPTO_LIB_SHA256) && defined(NV_RS_RETAINED_AVAILABLE) && !defined(NV_RS_PCI_TEST_EDU)
    static const u8 production[SHA256_DIGEST_SIZE] = {
        0x70, 0x6a, 0x20, 0x51, 0xb6, 0xfa, 0x0b, 0xde,
        0x34, 0x54, 0x9b, 0xfd, 0x07, 0x12, 0x83, 0xae,
        0x33, 0xec, 0x42, 0x32, 0x2b, 0x10, 0x30, 0xea,
        0x8d, 0xce, 0x9e, 0xb3, 0xf6, 0xb0, 0x55, 0xe3,
    };
    /* Five 192-byte LS records, in GPU registration order. */
    static const u8 records[SHA256_DIGEST_SIZE] = {
        0x97, 0x9b, 0xcb, 0xd7, 0x10, 0xba, 0xb9, 0x2a,
        0x85, 0xc2, 0x45, 0xd5, 0x73, 0x1f, 0x60, 0xa6,
        0x3f, 0xfe, 0x1f, 0x8c, 0xc1, 0x3b, 0x09, 0x5e,
        0xc9, 0x26, 0x5b, 0xae, 0x6c, 0x90, 0xa7, 0xef,
    };
    const struct firmware *fw = images->hs, *ls = images->ls;
    u8 digest[SHA256_DIGEST_SIZE];

    if (!fw || !fw->data || fw->size != 3584 ||
        !ls || !ls->data || ls->size != 960)
        return -EBADMSG;
    sha256(fw->data, fw->size, digest);
    if (memcmp(digest, production, sizeof(digest)))
        return -EKEYREJECTED;
    sha256(ls->data, ls->size, digest);
    return memcmp(digest, records, sizeof(digest)) ? -EKEYREJECTED : 0;
#else
    return -EOPNOTSUPP;
#endif
}

#if defined(NV_RS_RETAINED_AVAILABLE) && !defined(NV_RS_PCI_TEST_EDU)
extern int nv_rs_gp104_window(void *lease, void *owner, void *memory,
                              int (*check)(void *, void *), unsigned int nvdec_mode,
                              const u8 *records);
extern int nv_rs_gp104_scrub_window(void *lease, void *owner, void *memory,
                                    int (*check)(void *, void *),
                                    const u8 *records, const u8 *scrubber,
                                    size_t scrubber_len);
extern int nv_rs_gp104_vram_check_window(void *lease, void *owner, void *memory,
                                         int (*check)(void *, void *),
                                         const u8 *records, const u8 *scrubber,
                                         size_t scrubber_len);
extern int nv_rs_gp104_acr_check_window(void *lease, void *owner, void *memory,
                                        int (*check)(void *, void *),
                                        const u8 *records, const u8 *scrubber,
                                        size_t scrubber_len,
                                        const struct gp104_acr_slice *slices,
                                        void *workspace, size_t workspace_len);
extern int nv_rs_gp104_fecs_check_window(void *lease, void *owner, void *memory,
                                         int (*check)(void *, void *),
                                         const u8 *records, const u8 *scrubber,
                                         size_t scrubber_len,
                                         const struct gp104_acr_slice *slices,
                                         const u8 *gr_nonctx, size_t gr_nonctx_len,
                                         void *workspace, size_t workspace_len);
extern int nv_rs_gp104_golden_check_window(void *lease, void *owner, void *memory,
                                           int (*check)(void *, void *),
                                           const u8 *records, const u8 *scrubber,
                                           size_t scrubber_len,
                                           const struct gp104_acr_slice *slices,
                                           const u8 *gr_nonctx, size_t gr_nonctx_len,
                                           const struct gp104_acr_slice *golden_slices,
                                           void *workspace, size_t workspace_len,
                                           u8 *shadow, size_t shadow_len);
extern int nv_rs_gp104_provider_valid(void *lease, void *owner, const void *memory,
                                      const u8 *records);

/* This devres never occupies PCI drvdata, which belongs to nv_rs_gpu_owner.
 * Install it after the framebuffer action and before the read-only attribute.
 * Removal drains readers before releasing the files, PM pin, fb and BARs. */
enum gp104_provider_state { GP104_PENDING, GP104_RETAINED, GP104_REVOKED };
struct gp104_provider {
    struct nv_rs_retained *console;
    void *memory;
    struct gp104_images images;
    atomic_t state;
};

static void gp104_provider_release(struct device *dev, void *data)
{
    struct gp104_provider *provider = data;

    atomic_set(&provider->state, GP104_REVOKED);
    if (provider->images.hs) {
        gp104_release_acr_fw(&provider->images);
        release_firmware(provider->images.scrubber);
        release_firmware(provider->images.ls);
        release_firmware(provider->images.hs);
        pm_runtime_put_noidle(dev);
    }
}

/* Called during serialized PCI lifecycle callbacks, or by the younger
 * managed sysfs attribute. No pointer escapes either lifetime. */
static struct gp104_provider *gp104_provider_find(struct device *dev)
{
    return devres_find(dev, gp104_provider_release, NULL, NULL);
}

static void gp104_provider_invalidate(struct gp104_provider *provider)
{
    /* Only the first revoker of a committed provider owns the shadow.
     * During capture the probe still owns it, including on a failed commit. */
    if (atomic_xchg(&provider->state, GP104_REVOKED) == GP104_RETAINED)
        gp104_release_shadow(&provider->images);
}

static void gp104_provider_revoke(struct pci_dev *pdev)
{
    struct gp104_provider *provider;

    if (!gp104_nvdec_qualify)
        return;
    provider = gp104_provider_find(&pdev->dev);
    if (provider)
        gp104_provider_invalidate(provider);
}

/* No PCI configuration or MMIO read, power transition, command or retry.
 * This reports retained software objects only. A future hardware user
 * would need fresh exclusion, PCI drain and hardware authentication. */
static ssize_t gp104_lsfm_show(struct device *dev, struct device_attribute *attr, char *buf)
{
    struct gp104_provider *provider = gp104_provider_find(dev);
    struct pci_dev *pdev = to_pci_dev(dev);
    struct nv_rs_gp104_screen screen;
    struct nv_rs_retained *p;

    if (!provider || atomic_read_acquire(&provider->state) != GP104_RETAINED)
        return sysfs_emit(buf, "unavailable\n");
    p = provider->console;
    if (p->pdev != pdev || !p->registered || !p->fb->screen_base ||
        pci_get_drvdata(pdev) || pci_channel_offline(pdev) ||
        READ_ONCE(pdev->current_state) != PCI_D0 || !pm_runtime_active(dev) ||
        nv_rs_pci_gp104_bootfb_owned(p->lease, 0xc0000000, &screen) ||
        gp104_nvdec_image(&provider->images) ||
        (provider->images.scrubber && gp104_scrubber_image(provider->images.scrubber)) ||
        nv_rs_gp104_provider_valid(p->lease, p, provider->memory, provider->images.ls->data) ||
        atomic_read_acquire(&p->console_opens) <= 0 || READ_ONCE(p->console_released))
        gp104_provider_invalidate(provider);
    return sysfs_emit(buf, "%s\n", atomic_read_acquire(&provider->state) == GP104_RETAINED ?
                      "host-retained" : "unavailable");
}
static DEVICE_ATTR_RO(gp104_lsfm);
static struct attribute *gp104_provider_attrs[] = { &dev_attr_gp104_lsfm.attr, NULL };
static const struct attribute_group gp104_provider_group = { .attrs = gp104_provider_attrs };

static int gp104_provider_prepare(struct nv_rs_retained *p, void *memory)
{
    struct device *dev = &p->pdev->dev;
    struct gp104_provider *provider;

    if (!memory || gp104_provider_find(dev))
        return -EBUSY;
    provider = devres_alloc(gp104_provider_release, sizeof(*provider), GFP_KERNEL);
    if (!provider)
        return -ENOMEM;
    provider->console = p;
    provider->memory = memory;
    provider->images.hs = NULL;
    provider->images.ls = NULL;
    provider->images.scrubber = NULL;
    provider->images.shadow = NULL;
    atomic_set(&provider->state, GP104_PENDING);
    devres_add(dev, provider);
    return devm_device_add_group(dev, &gp104_provider_group);
}

static struct gp104_provider *gp104_provider_pending(struct nv_rs_retained *p, void *memory)
{
    struct gp104_provider *provider = gp104_provider_find(&p->pdev->dev);

    if (!provider || provider->console != p || provider->memory != memory ||
        atomic_read_acquire(&provider->state) != GP104_PENDING)
        return NULL;
    return provider;
}

/* Transfer firmware, the optional private GR image and the PM pin together.
 * All fallible work precedes publication under the PCI configuration lock. */
static int gp104_provider_commit(struct nv_rs_retained *p, void *memory,
                                 struct gp104_images *images)
{
    struct gp104_provider *provider = gp104_provider_pending(p, memory);

    if (!provider || images->client_gr_maps || (gp104_residency_check && p->capture != provider) ||
        gp104_residency_check != !!images->shadow ||
        nv_rs_gp104_provider_valid(p->lease, p, memory, images->ls->data) ||
        READ_ONCE(p->console_released))
        return -ESTALE;
    provider->images = *images;
    if (atomic_cmpxchg(&provider->state, GP104_PENDING, GP104_RETAINED) != GP104_PENDING) {
        unsigned int i;

        provider->images.hs = NULL;
        provider->images.ls = NULL;
        provider->images.scrubber = NULL;
        provider->images.shadow = NULL;
        for (i = 0; i < GP104_ACR_FW_COUNT; i++)
            provider->images.acr[i] = NULL;
        return -ESTALE;
    }
    images->hs = NULL;
    images->ls = NULL;
    images->scrubber = NULL;
    images->shadow = NULL;
    {
        unsigned int i;

        for (i = 0; i < GP104_ACR_FW_COUNT; i++)
            images->acr[i] = NULL;
    }
    return 0;
}

/* Private probe under the PCI device lock. fbcon can use the fixed CPU
 * mapping, but no RM owner, interrupt, DMA producer or user BAR mapping
 * exists. Revalidate PCI ownership and the drain before every MMIO store. */
static int window_owned(void *lease, void *owner)
{
    struct nv_rs_retained *p = owner;
    struct nv_rs_gp104_screen screen;
    int rc;

    if (!gp104_schedule_window || !p || p->lease != lease ||
        !p->registered || atomic_read_acquire(&p->console_opens) <= 0 ||
        !p->fb->screen_base || pci_get_drvdata(p->pdev) ||
        pci_channel_offline(p->pdev))
        return -ESTALE;
    rc = retained_owned(p, &screen);
    if (gp104_nvdec_qualify &&
        (READ_ONCE(p->console_released) || !pm_runtime_active(&p->pdev->dev)))
        return -ESTALE;
    return rc;
}

/* The probe installs this exact provider after taking pci_cfg_access_trylock
 * and clears it before unlocking. A historical provider cannot pass this gate. */
static int gp104_capture_owned(void *lease, void *owner)
{
    struct nv_rs_retained *p = owner;
    int rc = window_owned(lease, owner);

    if (rc)
        return rc;
    if (!p->capture || p->capture->console != p ||
        atomic_read_acquire(&p->capture->state) != GP104_PENDING)
        return -ESTALE;
    return 0;
}

static int window_run(struct nv_rs_retained *p, void *memory, struct gp104_images *fw)
{
    struct nv_rs_gp104_screen screen;
    const bool qualify = fw != NULL;
    u32 primary;
    int rc = nv_rs_pci_gp104_claim_framebuffer(p->lease, &primary);

    if (rc || primary != 1 || retained_owned(p, &screen))
        return -ESTALE;
    rc = nv_rs_gp104_signal(p->lease);
    if (rc)
        return rc;
    p->fb->fix.smem_start = screen.base;
    p->fb->screen_base = ioremap_wc(screen.base, RS_FRAME);
    if (!p->fb->screen_base)
        return -ENOMEM;
    /* Register first. No test pattern or dependency on a later modeset. */
    rc = nv_rs_gp104_screen_io(p, 3, p->live, RS_FRAME);
    retained_scrub(p);
    if (rc || window_owned(p->lease, p))
        return rc ? rc : -ESTALE;
    rc = nv_rs_gp104_signal(p->lease);
    if (rc)
        return rc;
    if (qualify) {
        rc = gp104_nvdec_image(fw);
        if (rc)
            return rc;
        /* Probe owns the device lock and the unpublished exclusive BAR0.
         * Exclude userspace PCI config changes across suspension, sampling
         * and recovery. No waiting on another config owner or retry. */
        if (!pci_cfg_access_trylock(p->pdev))
            return -EBUSY;
        if (gp104_residency_check) {
            p->capture = gp104_provider_pending(p, memory);
            if (!p->capture || !fw->shadow) {
                rc = -ESTALE;
                goto out;
            }
        }
        rc = window_owned(p->lease, p);
        if (rc)
            goto out;
        nv_rs_bringup_note(p->lease, 0x4c470d7d, 1);
        nv_rs_bringup_note(p->lease, 0x4c470d77, fw->hs->size);
    }
    nv_rs_bringup_note(p->lease, 0x4c470d00, 1);
    if (gp104_nvdec_scrub) {
        if (!fw || !fw->scrubber) {
            rc = -EINVAL;
            goto out;
        }
        rc = gp104_scrubber_image(fw->scrubber);
        if (rc)
            goto out;
        if (gp104_fecs_check) {
            struct gp104_acr_slice slices[GP104_ACR_FW_COUNT];
            struct gp104_acr_slice golden_slices[GP104_GR_GOLDEN_COUNT];
            void *ws;
            unsigned int i;

            rc = gp104_verify_acr_fw(fw);
            if (!rc)
                rc = gp104_verify_gr_nonctx(fw->gr_nonctx);
            if (!rc && gp104_golden_check)
                rc = gp104_verify_gr_golden(fw);
            if (rc)
                goto out;
            for (i = 0; i < GP104_ACR_FW_COUNT; i++) {
                slices[i].ptr = fw->acr[i]->data;
                slices[i].len = fw->acr[i]->size;
            }
            ws = kvzalloc(GP104_ACR_WS_BYTES, GFP_KERNEL);
            if (!ws) {
                rc = -ENOMEM;
                goto out;
            }
            if (gp104_golden_check) {
                for (i = 0; i < GP104_GR_GOLDEN_COUNT; i++) {
                    golden_slices[i].ptr = fw->gr_golden[i]->data;
                    golden_slices[i].len = fw->gr_golden[i]->size;
                }
                rc = nv_rs_gp104_golden_check_window(p->lease, p, memory,
                                                     gp104_residency_check ?
                                                         gp104_capture_owned : window_owned,
                                                     fw->ls->data, fw->scrubber->data,
                                                     fw->scrubber->size, slices,
                                                     fw->gr_nonctx->data, fw->gr_nonctx->size,
                                                     golden_slices, ws, GP104_ACR_WS_BYTES,
                                                     fw->shadow,
                                                     fw->shadow ? GP104_GR_SHADOW_BYTES : 0);
            } else {
                rc = nv_rs_gp104_fecs_check_window(p->lease, p, memory, window_owned,
                                                   fw->ls->data, fw->scrubber->data,
                                                   fw->scrubber->size, slices,
                                                   fw->gr_nonctx->data, fw->gr_nonctx->size,
                                                   ws, GP104_ACR_WS_BYTES);
            }
            kvfree(ws);
        } else if (gp104_acr_check) {
            struct gp104_acr_slice slices[GP104_ACR_FW_COUNT];
            void *ws;
            unsigned int i;

            rc = gp104_verify_acr_fw(fw);
            if (rc)
                goto out;
            for (i = 0; i < GP104_ACR_FW_COUNT; i++) {
                slices[i].ptr = fw->acr[i]->data;
                slices[i].len = fw->acr[i]->size;
            }
            ws = kvzalloc(GP104_ACR_WS_BYTES, GFP_KERNEL);
            if (!ws) {
                rc = -ENOMEM;
                goto out;
            }
            rc = nv_rs_gp104_acr_check_window(p->lease, p, memory, window_owned,
                                              fw->ls->data, fw->scrubber->data,
                                              fw->scrubber->size, slices,
                                              ws, GP104_ACR_WS_BYTES);
            kvfree(ws);
        } else if (gp104_vram_check) {
            rc = nv_rs_gp104_vram_check_window(p->lease, p, memory, window_owned,
                                               fw->ls->data, fw->scrubber->data,
                                               fw->scrubber->size);
        } else {
            rc = nv_rs_gp104_scrub_window(p->lease, p, memory, window_owned,
                                          fw->ls->data, fw->scrubber->data,
                                          fw->scrubber->size);
        }
    } else {
        rc = nv_rs_gp104_window(p->lease, p, memory, window_owned,
                                qualify ? 3 :
                                gp104_nvdec_capacity ? 2 : gp104_nvdec_observe,
                                qualify ? fw->ls->data : NULL);
    }
    if (!rc)
        rc = window_owned(p->lease, p);
    if (!rc && qualify)
        rc = gp104_nvdec_image(fw);
    if (!rc)
        rc = nv_rs_gp104_signal(p->lease);
    if (!rc && qualify) {
        rc = window_owned(p->lease, p);
        if (!rc)
            rc = gp104_provider_commit(p, memory, fw);
        if (!rc) {
            nv_rs_bringup_note(p->lease, 0x4c470d7e, 1);
            if (gp104_residency_check)
                nv_rs_bringup_note(p->lease, 0x4c470e76, 2);
        }
    }
out:
    if (qualify) {
        p->capture = NULL;
        pci_cfg_access_unlock(p->pdev);
    }
    if (!rc)
        nv_rs_bringup_note(p->lease, 0x4c470d60, 1);
    return rc;
}
#else
static void gp104_provider_revoke(struct pci_dev *pdev) {}
static int gp104_provider_prepare(struct nv_rs_retained *p, void *memory) { return -EOPNOTSUPP; }
static int window_run(struct nv_rs_retained *p, void *memory,
                      struct gp104_images *fw) { return -EOPNOTSUPP; }
#endif

/* Called before PCI removal, power transitions, shutdown and AER. A
 * registered compute lease never shares the private console provider. */
static void gp104_revoke(struct pci_dev *pdev)
{
    gp104_provider_revoke(pdev);
#ifndef NV_RS_PCI_TEST_EDU
    if (nv_rs_pci_gp104_maxq(pdev)) {
        struct nv_rs_pci *lease = nv_rs_gpu_owner_pci_get(pci_get_drvdata(pdev));

        if (lease) {
            nv_rs_pci_gp104_compute_revoke(lease);
            nv_rs_pci_put(lease);
        }
    }
#endif
}

static bool gp104_dma_observe;
module_param(gp104_dma_observe, bool, 0400);
MODULE_PARM_DESC(gp104_dma_observe, "Laboratory only: drain GP104 PCI DMA and sample FIFO without runtime ownership");
static bool gp104_scan_observe;
module_param(gp104_scan_observe, bool, 0400);
MODULE_PARM_DESC(gp104_scan_observe, "Laboratory only: sample inherited GP104 display and channel state after DMA drain");
static bool gp104_surface_observe;
module_param(gp104_surface_observe, bool, 0400);
MODULE_PARM_DESC(gp104_surface_observe, "Laboratory only: read GP104 surfaces and 0208 EVO channel and class context after both channel scans");

static bool nv_rs_pci_target_matches(const char *target, const char *bdf)
{
    size_t bdf_len;
    const char *p;

    if (!target || !target[0] || !bdf)
        return false;
    if (target[0] == '*' && target[1] == '\0')
        return true;
    bdf_len = strlen(bdf);
    p = target;
    while (*p) {
        const char *comma = strchr(p, ',');
        size_t tok_len = comma ? (size_t)(comma - p) : strlen(p);
        if (tok_len == bdf_len && strncmp(p, bdf, bdf_len) == 0)
            return true;
        if (!comma)
            break;
        p = comma + 1;
    }
    return false;
}
/* Register reads for the RM API device node: the locked BAR0 read of the PCI lease. The
 * node only reads (rmapi_node.h); the lease reference taken at probe is dropped by it. */
static int nv_rs_rmapi_read32(void *cookie, u64 offset, u32 *value)
{
    if ((nv_rs_gp104_rm_attach_check() || nv_rs_gp104_rm_runtime()) &&
        offset != 0 && offset != 0xa00 && offset != 0x100ce0)
        return -EOPNOTSUPP;
    return nv_rs_pci_read32(cookie, offset, value);
}
static void nv_rs_rmapi_release(void *cookie)
{
    nv_rs_pci_put(cookie);
}
static void nv_rs_gp104_release_private(void *lease)
{
    nv_rs_pci_mark_removed(lease);
    nv_rs_pci_put(lease);
}

static int nv_rs_probe_selected(struct pci_dev *pdev, struct gp104_images *fw);
static int gp104_probe_with_images(struct pci_dev *pdev);
static struct pci_driver nv_rs_driver;

#ifdef CONFIG_PCI_IOV
static struct workqueue_struct *nv_rs_sriov_wq;
static DEFINE_MUTEX(nv_rs_sriov_guard_lock);
static LIST_HEAD(nv_rs_sriov_disabling_list);
static DECLARE_WAIT_QUEUE_HEAD(nv_rs_sriov_drain_wq);

struct nv_rs_sriov_disable_work {
    struct delayed_work dwork;
    struct list_head node;
    struct pci_dev *pdev;
};

static bool nv_rs_sriov_disabling_empty(void)
{
    bool empty;

    mutex_lock(&nv_rs_sriov_guard_lock);
    empty = list_empty(&nv_rs_sriov_disabling_list);
    mutex_unlock(&nv_rs_sriov_guard_lock);
    return empty;
}

static void nv_rs_sriov_drain_and_destroy_wq(void)
{
    if (!nv_rs_sriov_wq)
        return;
    /* Wait for all tracked deferred VF teardowns (including any armed 10 ms
     * delayed_work retry timers) to complete and unlink themselves before
     * calling destroy_workqueue(), since destroy_workqueue() on Linux 6.6
     * does not drain timer-pending delayed work. */
    wait_event(nv_rs_sriov_drain_wq, nv_rs_sriov_disabling_empty());
    destroy_workqueue(nv_rs_sriov_wq);
    nv_rs_sriov_wq = NULL;
}

static bool nv_rs_sriov_teardown_pending(const struct pci_dev *pdev)
{
    struct nv_rs_sriov_disable_work *dw;
    bool pending = false;

    mutex_lock(&nv_rs_sriov_guard_lock);
    list_for_each_entry(dw, &nv_rs_sriov_disabling_list, node) {
        if (dw->pdev == pdev) {
            pending = true;
            break;
        }
    }
    mutex_unlock(&nv_rs_sriov_guard_lock);
    return pending;
}
#endif

static int nv_rs_probe_admitted(struct pci_dev *pdev)
{
#ifdef CONFIG_PCI_IOV
    if (nv_rs_sriov_teardown_pending(pdev)) {
        dev_info(&pdev->dev,
                 "deferring PF probe while prior deferred SR-IOV teardown is in progress\n");
        return -EBUSY;
    }
#endif
    if (!nv_rs_pci_admitted((pdev->class >> 16) & 0xff,
            (pdev->class >> 8) & 0xff, pdev->vendor, pdev->device,
            pdev->subsystem_vendor, pdev->subsystem_device)) {
        dev_info(&pdev->dev,
                 "nvdriver: pci_admitted rejected class=0x%02x subclass=0x%02x vendor=0x%04x device=0x%04x subsys=0x%04x:0x%04x\n",
                 (pdev->class >> 16) & 0xff, (pdev->class >> 8) & 0xff,
                 pdev->vendor, pdev->device,
                 pdev->subsystem_vendor, pdev->subsystem_device);
        return -ENODEV;
    }
    return 0;
}

#ifndef NV_RS_PCI_TEST_EDU
static u32 nv_rs_pdev_gpu_id(struct pci_dev *pdev);

static bool gp104_other_parameters(bool runtime)
{
    return gp104_display_handoff != runtime || gp104_pmu_observe || gp104_retained_console ||
           gp104_schedule_window || gp104_nvdec_observe || gp104_nvdec_capacity ||
           gp104_nvdec_qualify || gp104_nvdec_scrub != (runtime && gp104_rm_initial) ||
           gp104_vram_check ||
           gp104_acr_check || gp104_fecs_check || gp104_golden_check ||
           gp104_residency_check || gp104_dma_observe || gp104_scan_observe ||
           gp104_surface_observe || nv_rs_runtime_engines() != runtime || nv_rs_live_pci_irq() ||
           nv_rs_gp104_cold_topology() || nv_rs_gp104_protection_diagnostic() ||
           nv_rs_pascal_cold_post_unverified() || nv_rs_hardware_inventory() ||
           nv_rs_bringup_level() || nv_rs_bringup_bar1();
}

static bool gp104_other_paths(struct pci_dev *pdev, bool runtime)
{
    return gp104_other_parameters(runtime) ||
           nv_rs_gpu_pm_quarantine_state(nv_rs_pdev_gpu_id(pdev)) != NV_RS_PM_QUARANTINE_NONE;
}

static bool gp104_competing_paths(struct pci_dev *pdev)
{
    return gp104_rm_client_gr || gp104_rm_context_prefix ||
           gp104_rm_sm61_dma || gp104_rm_sm61_compute || gp104_rm_ce_copy ||
           gp104_rm_resident_end || gp104_rm_userd_l2 || gp104_rm_shared_ce ||
           gp104_rm_execute || gp104_rm_pfifo || gp104_rm_hold_gr ||
           gp104_rm_test_extension || gp104_rm_reserve_compute ||
           nv_rs_gp104_rm_attach_check() || nv_rs_gp104_rm_runtime() ||
           gp104_other_paths(pdev, false);
}

static unsigned int gp104_initial_mode(void)
{
    return (gp104_rm_reserve_compute ? 1u : 0u) |
           (gp104_rm_test_extension ? 2u : 0u) |
           (gp104_rm_hold_gr ? 4u : 0u) |
           (gp104_rm_pfifo ? 8u : 0u) |
           (gp104_rm_execute ? 16u : 0u) |
           (gp104_rm_sm61_dma ? 32u : 0u) |
           (gp104_rm_context_prefix ? 64u : 0u) |
           (gp104_rm_client_gr ? 128u : 0u);
}
#endif

/* Immutable parameter policy only. The caller must independently own the
 * device and validate the current private channel and drain generation. */
static bool gp104_guarded_gr_owner(void)
{
#ifdef NV_RS_PCI_TEST_EDU
    return false;
#else
    return gp104_rm_hold_gr && gp104_rm_reserve_compute && !gp104_rm_test_extension && gp104_rm_initial &&
           nv_rs_gp104_rm_runtime() && !nv_rs_gp104_rm_attach_check() &&
           pci_target && !strcmp(pci_target, "0000:01:00.0") &&
           !nv_rs_pci_resizable_bar_enabled() && !gp104_other_parameters(true);
#endif
}

bool nv_rs_gp104_rm_client_gr(void)
{
    return gp104_rm_client_gr && !gp104_rm_pfifo && !gp104_rm_execute &&
           !gp104_rm_shared_ce && !gp104_rm_userd_l2 && !gp104_rm_resident_end &&
           !gp104_rm_ce_copy && !gp104_rm_sm61_compute && !gp104_rm_sm61_dma &&
           !gp104_rm_context_prefix && gp104_guarded_gr_owner();
}

bool nv_rs_gp104_rm_resident_end(void)
{
    return gp104_rm_resident_end && gp104_rm_execute && gp104_rm_shared_ce &&
           gp104_rm_userd_l2 && gp104_rm_pfifo && !gp104_rm_client_gr &&
           gp104_guarded_gr_owner();
}

bool nv_rs_gp104_rm_ce_copy(void)
{
#ifdef NV_RS_PCI_TEST_EDU
    return false;
#else
    return gp104_rm_ce_copy && !gp104_rm_sm61_compute && !gp104_rm_sm61_dma &&
           nv_rs_gp104_rm_resident_end();
#endif
}

bool nv_rs_gp104_rm_sm61_compute(void)
{
#ifdef NV_RS_PCI_TEST_EDU
    return false;
#else
    return gp104_rm_sm61_compute && !gp104_rm_ce_copy && !gp104_rm_sm61_dma &&
           nv_rs_gp104_rm_resident_end();
#endif
}

bool nv_rs_gp104_rm_sm61_dma(void)
{
#ifdef NV_RS_PCI_TEST_EDU
    return false;
#else
    return gp104_rm_sm61_dma && !gp104_rm_ce_copy && !gp104_rm_sm61_compute &&
           nv_rs_gp104_rm_resident_end();
#endif
}

bool nv_rs_gp104_rm_context_prefix(void)
{
    return gp104_rm_context_prefix && nv_rs_gp104_rm_sm61_dma();
}

#include "gp104_compute_probe.h"

#ifndef NV_RS_PCI_TEST_EDU
static int gp104_attach_unbound(struct pci_dev *pdev)
{
    return device_driver_attach(&nv_rs_driver.driver, &pdev->dev);
}
#include "gp104_cession.h"
#endif

static int nv_rs_probe(struct pci_dev *pdev, const struct pci_device_id *id)
{
    const bool rm_attach = nv_rs_gp104_rm_attach_check();
    const bool rm_runtime = nv_rs_gp104_rm_runtime();
    int error;
    (void)id;
    if (!nv_rs_pci_target_matches(pci_target, pci_name(pdev))) return -ENODEV;
    error = nv_rs_probe_admitted(pdev);
    if (error) return error;
    if ((gp104_rm_client_gr && !nv_rs_gp104_rm_client_gr()) ||
        (gp104_rm_context_prefix && !nv_rs_gp104_rm_context_prefix()) ||
        (gp104_rm_sm61_dma && !nv_rs_gp104_rm_sm61_dma()) ||
        (gp104_rm_sm61_compute && !nv_rs_gp104_rm_sm61_compute()) ||
        (gp104_rm_ce_copy && !nv_rs_gp104_rm_ce_copy()) ||
        (gp104_rm_resident_end && !nv_rs_gp104_rm_resident_end()) ||
        gp104_rm_shared_ce != gp104_rm_execute ||
        gp104_rm_userd_l2 != gp104_rm_execute ||
        (gp104_rm_execute && !gp104_rm_pfifo) ||
        (gp104_rm_pfifo && !gp104_rm_hold_gr) ||
        (gp104_rm_test_extension && gp104_rm_hold_gr) ||
        ((gp104_rm_test_extension || gp104_rm_hold_gr) && !gp104_rm_reserve_compute) ||
        (gp104_rm_reserve_compute && !gp104_rm_initial))
        return -EINVAL;
#ifndef NV_RS_PCI_TEST_EDU
    if (gp104_rm_initial && (!rm_runtime || !gp104_nvdec_scrub))
        return -EINVAL;
    if (rm_attach || rm_runtime) {
        if (!pci_target || strcmp(pci_target, "0000:01:00.0") ||
            strcmp(pci_name(pdev), pci_target) ||
            (rm_attach && rm_runtime) || gp104_other_paths(pdev, rm_runtime) ||
            !nv_rs_pci_gp104_handoff_allowed(pdev))
            return -EINVAL;
    }
    if (gp104_rm_test_extension || gp104_rm_hold_gr) {
        /* Both cold profiles must reject even the attaching task's own SD-33 loan.
         * Check its quarantine under the same lock without delivery. */
        mutex_lock(&gp104_loan_lock);
        error = (gp104_blocked || gp104_pending) ? -EBUSY : 0;
        mutex_unlock(&gp104_loan_lock);
    } else {
        error = gp104_dispatch(pdev);
    }
    if (error) return error;
    if (rm_attach || rm_runtime)
        return gp104_rm_initial ? gp104_probe_with_images(pdev) :
                                  nv_rs_probe_selected(pdev, NULL);
#else
    if (gp104_rm_initial || rm_attach || rm_runtime)
        return -EINVAL;
#endif
    /* Never evict a console via wildcard binding, normal startup or a
     * userspace open. Validate policy before even considering ReBAR. */
    if ((gp104_pmu_observe || gp104_dma_observe) && !gp104_display_handoff)
        return -EINVAL;
    if (gp104_residency_check && !gp104_golden_check)
        return -EINVAL;
    if (gp104_golden_check && (!gp104_fecs_check || gp104_vram_check || gp104_acr_check))
        return -EINVAL;
    if (gp104_fecs_check && (!gp104_nvdec_scrub || gp104_vram_check || gp104_acr_check))
        return -EINVAL;
    if (gp104_acr_check && (!gp104_nvdec_scrub || gp104_vram_check))
        return -EINVAL;
    if (gp104_vram_check && !gp104_nvdec_scrub)
        return -EINVAL;
    if (gp104_nvdec_scrub && !gp104_nvdec_qualify)
        return -EINVAL;
    if (gp104_nvdec_qualify && !gp104_nvdec_capacity)
        return -EINVAL;
    if (gp104_nvdec_capacity && !gp104_nvdec_observe)
        return -EINVAL;
    if (gp104_nvdec_observe && !gp104_schedule_window)
        return -EINVAL;
    if (gp104_schedule_window && !gp104_retained_console)
        return -EINVAL;
    if (gp104_retained_console && (!gp104_dma_observe || gp104_scan_observe ||
                                   gp104_surface_observe || gp104_pmu_observe))
        return -EINVAL;
    if ((gp104_dma_observe && gp104_pmu_observe) ||
        (gp104_scan_observe && !gp104_dma_observe) ||
        (gp104_surface_observe && !gp104_scan_observe))
        return -EINVAL;
    if (gp104_display_handoff &&
        (strcmp(pci_target, "0000:01:00.0") ||
         nv_rs_gp104_protection_diagnostic() == gp104_dma_observe ||
         nv_rs_runtime_engines() == gp104_dma_observe ||
         nv_rs_live_pci_irq() || nv_rs_gp104_cold_topology() ||
         nv_rs_hardware_inventory() || nv_rs_bringup_level() ||
         !nv_rs_pci_gp104_handoff_allowed(pdev)))
        return -EINVAL;
    if (!gp104_nvdec_qualify)
        return nv_rs_probe_selected(pdev, NULL);
    return gp104_probe_with_images(pdev);
}

/* Load and check every required image before handing off the display.
 * The initial owner copies the verified records and scrubber synchronously.
 * Only the retained Laboratory provider can take the files and PM pin. */
static int gp104_probe_with_images(struct pci_dev *pdev)
{
    struct gp104_images fw = {0};
    int error;

    error = request_firmware_direct(&fw.hs, "nvidia-rs/580.178.04/gp104-nvdec-prod.bin",
                                    &pdev->dev);
    if (error)
        return error;
    error = request_firmware_direct(&fw.ls, "nvidia-rs/580.178.04/gp104-lsfm.bin",
                                    &pdev->dev);
    if (error) {
        release_firmware(fw.hs);
        return error;
    }
    error = gp104_nvdec_image(&fw);
    if (!error && gp104_nvdec_scrub) {
        error = request_firmware_direct(&fw.scrubber, "nvidia/gp104/nvdec/scrubber.bin",
                                        &pdev->dev);
        if (!error)
            error = gp104_scrubber_image(fw.scrubber);
    }
    if (!error && gp104_rm_client_gr) {
        error = request_firmware_direct(&fw.client_gr_maps,
                                       "nvidia-rs/580.178.04/gp104-client-gr-maps.bin",
                                       &pdev->dev);
        if (!error)
            error = gp104_verify_client_gr_maps(fw.client_gr_maps);
    }
    if (!error && (gp104_acr_check || gp104_fecs_check)) {
        unsigned int i;

        for (i = 0; i < GP104_ACR_FW_COUNT && !error; i++)
            error = request_firmware_direct(&fw.acr[i], gp104_acr_specs[i].path,
                                            &pdev->dev);
        if (!error)
            error = gp104_verify_acr_fw(&fw);
        if (!error && gp104_fecs_check) {
            error = request_firmware_direct(&fw.gr_nonctx, gp104_gr_nonctx_spec.path,
                                            &pdev->dev);
            if (!error)
                error = gp104_verify_gr_nonctx(fw.gr_nonctx);
            if (!error && gp104_golden_check) {
                for (i = 0; i < GP104_GR_GOLDEN_COUNT && !error; i++)
                    error = request_firmware_direct(&fw.gr_golden[i],
                                                    gp104_gr_golden_specs[i].path,
                                                    &pdev->dev);
                if (!error)
                    error = gp104_verify_gr_golden(&fw);
            }
        }
    }
    /* Allocate before the display handoff. Until commit, every exit from
     * this probe still has fw.hs and scrubs the copy in gp104_release_acr_fw,
     * even if nv_rs_probe_selected returns success to preserve fbcon. */
    if (!error && gp104_residency_check) {
        fw.shadow = kvzalloc(GP104_GR_SHADOW_BYTES, GFP_KERNEL);
        if (!fw.shadow)
            error = -ENOMEM;
    }
    if (!error) {
        /* Pin the already active device across the private lease, FIFO
         * construction, PMC return and final checks. Never request resume
         * or schedule autosuspend from this diagnostic. */
        pm_runtime_get_noresume(&pdev->dev);
        if (READ_ONCE(pdev->current_state) != PCI_D0 ||
            !pm_runtime_active(&pdev->dev) || pci_channel_offline(pdev))
            error = -ESTALE;
        else
            error = nv_rs_probe_selected(pdev, &fw);
        if (!fw.hs)
            return error; /* provider owns files and the power pin */
        pm_runtime_put_noidle(&pdev->dev);
    }
    release_firmware(fw.client_gr_maps);
    gp104_release_acr_fw(&fw);
    release_firmware(fw.scrubber);
    release_firmware(fw.ls);
    release_firmware(fw.hs);
    return error;
}

static int nv_rs_probe_selected(struct pci_dev *pdev, struct gp104_images *fw)
{
    const bool rm_runtime = nv_rs_gp104_rm_runtime();
    const bool rm_check = nv_rs_gp104_rm_attach_check() || rm_runtime;
    struct nv_rs_gpu_owner *owner;
    struct nv_rs_pci *lease;
    struct nv_rs_probe_info info;
    int error;

    if ((gp104_nvdec_qualify || gp104_rm_initial) != !!fw ||
        gp104_rm_client_gr != (fw && fw->client_gr_maps))
        return -EINVAL;
#ifndef NV_RS_PCI_TEST_EDU
    if (rm_runtime)
        error = nv_rs_pci_open_gp104_runtime(pdev, &lease, gp104_initial_mode());
    else
#endif
        error = (fw || rm_check) ? nv_rs_pci_open_gp104_exclusive(pdev, &lease) :
                                   nv_rs_pci_open(pdev, &lease);
    if (error) return error;
    if (!rm_runtime)
        nv_rs_sriov_maybe_unhide_msix(pdev);
#ifdef CONFIG_PCI_IOV
    if (nv_rs_sriov_is_armed() && nv_rs_sriov_is_target_dev(pdev) && !pdev->is_physfn) {
        dev_warn(&pdev->dev,
                 "sriov_reveal: SR-IOV is uninitialized on this device (is_physfn=0); "
                 "verify hardware support and follow the approved SR-IOV bring-up procedure before enabling VFs\n");
    }
#endif
    error = nv_rs_probe_boot(lease, &info, rm_check || gp104_pmu_observe || gp104_dma_observe);
    if (error) goto fail_lease;
    if (rm_check && (info.boot0 != 0x134000a1 || info.boot42 != 0x134a1000)) {
        error = -ENODEV;
        goto fail_lease;
    }
    /* The BAR0 lease is valid but still private. No owner, RM node,
     * operation mutex or open callback can race the platform removal. */
    if (gp104_dma_observe) {
        u32 config, pass;
        void *scan = NULL, *window = NULL;
        struct nv_rs_retained *retained = NULL;
        /* Rust TopologyScratch, repr(C), 16 masks and 64 PTOP words. */
        void *scratch = devm_kcalloc(&pdev->dev, 80, sizeof(u32), GFP_KERNEL);

        if (!scratch) {
            error = -ENOMEM;
            goto fail_lease;
        }
        if (gp104_schedule_window) {
            window = devm_kzalloc(&pdev->dev, 4096, GFP_KERNEL);
            if (!window) {
                error = -ENOMEM;
                goto fail_lease;
            }
        }
        if (gp104_scan_observe) {
            scan = devm_kcalloc(&pdev->dev, 4098, sizeof(u64), GFP_KERNEL);
            if (!scan) {
                error = -ENOMEM;
                goto fail_lease;
            }
        }
        error = nv_rs_dma_pci_sample(pdev, &config);
        if (error) goto fail_lease;
        error = devm_add_action_or_reset(&pdev->dev, nv_rs_gp104_release_private, lease);
        if (error) return error;
        if (gp104_retained_console) {
            error = retained_prepare(pdev, lease, &retained);
            if (error) {
                dev_info(&pdev->dev, "gp104 retained preflight rc=%d\n", error);
                return error;
            }
            if (fw) {
                error = gp104_provider_prepare(retained, window);
                if (error)
                    return error;
            }
        }
        error = nv_rs_pci_gp104_handoff(lease);
        if (error) {
            if (!retained)
                return error;
            dev_info(&pdev->dev, "gp104 retained handoff rc=%d\n", error);
            return 0;
        }
        error = nv_rs_dma_observe_once(pdev, lease, scratch);
        nv_rs_bringup_note(lease, 0x4c470405, error);
        if (retained) {
            if (!error)
                error = window ? window_run(retained, window, fw) : retained_run(retained);
            nv_rs_bringup_note(lease, window ? 0x4c470dff : 0x4c470cff, error);
            return 0;
        }
        for (pass = 0; scan && !error && pass < (gp104_surface_observe ? 4 : 2); pass++) {
            u32 base = 0x4c470500 + pass * 0x100;
            int end;

            if (pass)
                usleep_range(2300, 2800);
            error = nv_rs_dma_checkpoint(pdev, lease, base + 0xf0);
            if (!error) {
                if (pass < 2)
                    error = nv_rs_gp104_scan_observe(lease, scan, pass);
                else
                    error = nv_rs_gp104_surface_observe(lease, scan, pass - 2);
                end = nv_rs_dma_checkpoint(pdev, lease, base + 0xf1);
                if (end)
                    error = end;
            }
            nv_rs_bringup_note(lease, base + 0xff, error);
        }
        /* Even a timeout retains the private lease until removal. Binding
         * success is never evidence that the measurement succeeded. */
        return 0;
    }
    if (rm_runtime) {
#ifndef NV_RS_PCI_TEST_EDU
        /* Stock divergences SD-33 and SD-34. The initial allocator checks
         * the protected firmware boot. A transfer needs a pinned lender.
         * Neither may fall back to the other after a failed admission.
         * Initial mode 0 is control, 1 reserves 13 MiB, 3 tests the
         * extension, 5 retains GR, 13 checks the suspended PFIFO
         * and 29 permits a single private submission at close.
         * Mode 133 takes a separate synchronous copy of the GR maps.
         * Firmware pointers cannot escape this call. */
        error = nv_rs_pci_gp104_runtime_ready(lease);
        if (!error) {
            if (gp104_rm_client_gr)
                error = nv_rs_gp104_client_admit(pdev, lease, fw->ls->data,
                                                 fw->scrubber->data,
                                                 (const u32 *)fw->client_gr_maps->data);
            else if (gp104_rm_initial)
                error = nv_rs_gp104_initial_admit(pdev, lease, fw->ls->data,
                                                   fw->scrubber->data, gp104_initial_mode());
            else
                error = nv_rs_gp104_runtime_admit(pdev, lease);
        }
        if (gp104_rm_initial)
            dev_info(&pdev->dev, "gp104 rm initial admission rc=%d\n", error);
        if (error) goto fail_lease;
#else
        error = -EINVAL;
        goto fail_lease;
#endif
    } else if (gp104_display_handoff) {
        error = nv_rs_pci_gp104_handoff(lease);
        if (error) goto fail_lease;
        if (gp104_pmu_observe) {
            struct nv_rs_pmu_sample sample = {0};

            error = nv_rs_pmu_sample_once(lease, &sample);
            if (error) {
                dev_info(&pdev->dev, "gp104 pmu refused offset=%08x rc=%d\n",
                         sample.offset, error);
                goto fail_lease;
            }
            dev_info(&pdev->dev, "gp104 pmu observe reset=%08x allowed=%08x cpuctl=%08x dmactl=%08x idle=%08x\n",
                     sample.reset, sample.allowed, sample.cpuctl, sample.dmactl, sample.idle);
            dev_info(&pdev->dev, "gp104 wpr inputs boot0=%08x boot42=%08x hwcfg=%08x debug=%08x nvdec=%08x sec2=%08x capacity=%08x\n",
                     info.boot0, info.boot42, sample.hwcfg, sample.debug,
                     sample.nvdec, sample.sec2_hwcfg, sample.capacity);
            dev_info(&pdev->dev, "gp104 pmu end cpuctl=%08x dmactl=%08x idle=%08x\n",
                     sample.cpuctl_end, sample.dmactl_end, sample.idle_end);
        }
    }
    error = nv_rs_register_probe(pdev, lease, &info, &owner);
    if (error) goto fail_lease;
    /* No diagnostic open, sensors or power callbacks in the RM-only profile. */
    if (!rm_check) {
        if (nv_rs_acpi_power_register(pdev) < 0)
            dev_warn(&pdev->dev, "failed to register ACPI power notifier\n");
        error = nv_rs_gpu_owner_register_open(owner);
        if (error) {
            nv_rs_acpi_power_unregister(pdev);
            nv_rs_gpu_owner_remove(owner);
            return error;
        }
    }
    pci_set_drvdata(pdev, owner);
#ifdef CONFIG_PM_SLEEP
    /* Honor nv_rs_pmops_prepare()'s return value in pci_pm_prepare() so a
     * failed system resume can disable direct_complete while cleanly
     * runtime-suspended GPUs still preserve direct_complete. */
    dev_pm_set_driver_flags(&pdev->dev, DPM_FLAG_SMART_PREPARE);
#endif
    /* Runtime PM stays off: probe keeps local_pci_probe's usage reference and never
     * allows runtime PM. A runtime suspend forgets the client heap zero, so
     * enabling RTD3 would re-zero the whole heap (~95 GiB on GB202) per resume. */
    /* RM API inventory (NV_ESC_CARD_INFO, probed ids). Failure only hides the GPU there. */
    if (!nv_rs_pci_get(lease)) {
        error = -ENODEV;
    } else {
        error = nv_rs_rmapi_node_gpu_add(pdev, info.boot0, owner, nv_rs_rmapi_read32,
                                         nv_rs_rmapi_release, lease);
        if (error < 0)
            nv_rs_pci_put(lease);
    }
    if (error < 0 && rm_check) {
        pci_set_drvdata(pdev, NULL);
        nv_rs_gpu_owner_remove(owner);
        return error;
    }
    if (error < 0)
        dev_warn(&pdev->dev, "not listed on the RM API control node (%d)\n", error);
    if (!rm_check && nv_rs_hwmon_register(pdev) < 0)
        dev_warn(&pdev->dev, "failed to register /sys/class/hwmon sensor node\n");
    dev_info(&pdev->dev,
             nv_rs_runtime_engines()
                 ? "Rust PCI/DMA preparation complete; runtime engines armed for first open\n"
                 : "Rust PCI/DMA preparation complete; runtime_engines=0 (engine initialization and CUDA disabled)\n");
    return 0;
fail_lease:
    nv_rs_gp104_release_private(lease);
    return error;
}
#ifdef CONFIG_PCI_IOV
static void nv_rs_sriov_disable_work_fn(struct work_struct *work)
{
    struct nv_rs_sriov_disable_work *dw =
        container_of(to_delayed_work(work), struct nv_rs_sriov_disable_work, dwork);
    struct pci_dev *pdev = dw->pdev;
    bool should_disable;

    /* Acquire device_lock without blocking so we never stall the workqueue or
     * ABBA-deadlock with concurrent PF removal (pci_rescan_remove_lock ->
     * device_lock). If device_lock is busy (e.g., nv_rs_remove() is still
     * unwinding inside device_release_driver() after clearing pdev->driver),
     * requeue this work item and keep dw->node on nv_rs_sriov_disabling_list
     * until we acquire device_lock and decide whether disable is needed.
     * Never hold device_lock across pci_disable_sriov()/sriov_del_vfs(). */
    if (!device_trylock(&pdev->dev)) {
        queue_delayed_work(nv_rs_sriov_wq, &dw->dwork, msecs_to_jiffies(10));
        return;
    }

    should_disable = !pdev->driver && pdev->is_physfn && pci_num_vf(pdev) > 0;
    device_unlock(&pdev->dev);

    if (should_disable) {
        if (pci_vfs_assigned(pdev)) {
            dev_warn(&pdev->dev,
                     "leaving %d assigned SR-IOV VF(s) enabled after PF unbind\n",
                     pci_num_vf(pdev));
        } else {
            pci_disable_sriov(pdev);
        }
    }

    mutex_lock(&nv_rs_sriov_guard_lock);
    list_del(&dw->node);
    mutex_unlock(&nv_rs_sriov_guard_lock);
    wake_up_all(&nv_rs_sriov_drain_wq);

    pci_dev_put(pdev);
    kfree(dw);
}
#endif

static u32 nv_rs_pdev_gpu_id(struct pci_dev *pdev)
{
    if (!pdev || !pdev->bus)
        return 0;
    return (((u32)pci_domain_nr(pdev->bus) & 0xffffu) << 16) |
           ((u32)pdev->bus->number << 8) |
           (u32)PCI_SLOT(pdev->devfn);
}

static void nv_rs_remove(struct pci_dev *pdev)
{
    struct nv_rs_gpu_owner *owner = pci_get_drvdata(pdev);
    gp104_revoke(pdev);
    if (!owner) return;
#ifdef CONFIG_PCI_IOV
    if (pdev->is_physfn && pci_num_vf(pdev) > 0) {
        if (pci_vfs_assigned(pdev)) {
            dev_warn(&pdev->dev,
                     "removing PF with %d assigned VFs enabled; leaving assigned VFs intact\n",
                     pci_num_vf(pdev));
        } else if (nv_rs_sriov_wq) {
            /* Defer pci_disable_sriov() to nv_rs_sriov_wq while recording pdev on
             * nv_rs_sriov_disabling_list BEFORE returning so rebind cannot race
             * teardown and neither .remove() nor the worker holds device_lock
             * across pci_disable_sriov()/sriov_del_vfs(). */
            struct nv_rs_sriov_disable_work *dw = kzalloc(sizeof(*dw), GFP_KERNEL);
            if (dw) {
                INIT_DELAYED_WORK(&dw->dwork, nv_rs_sriov_disable_work_fn);
                INIT_LIST_HEAD(&dw->node);
                dw->pdev = pci_dev_get(pdev);
                mutex_lock(&nv_rs_sriov_guard_lock);
                list_add_tail(&dw->node, &nv_rs_sriov_disabling_list);
                queue_delayed_work(nv_rs_sriov_wq, &dw->dwork, 0);
                mutex_unlock(&nv_rs_sriov_guard_lock);
            } else {
                dev_warn(&pdev->dev,
                         "failed to queue deferred SR-IOV disable for %d unassigned VFs; disable via sriov_numvfs=0 after rebind\n",
                         pci_num_vf(pdev));
            }
        }
    }
#endif
    /* No engines/IRQs are active during current preparation. Future runtime
     * must quiesce them before this final driver-reference handoff. */
    nv_rs_open_trace("remove-enter");
    nv_rs_acpi_power_unregister(pdev);
    nv_rs_hwmon_unregister(pdev);
    /* Block new diagnostic /dev/nvidia-rs-<bdf> opens and join any in-flight
     * diagnostic open before tearing down RMAPI/GA10x state so a diagnostic
     * open in BOOTING cannot publish ACTIVE via LeaveActive after ga10x::end. */
    nv_rs_gpu_owner_unregister_open(owner);
    nv_rs_rmapi_node_gpu_remove(pdev);
    pci_set_drvdata(pdev, NULL);
#ifdef CONFIG_PM
    {
        struct nv_rs_pci *lease = nv_rs_gpu_owner_pci_get(owner);
        /* Wait for any in-flight runtime PM callback to return before canceling
         * deferred runtime-PM error recovery so it cannot be re-scheduled. */
        pm_runtime_barrier(&pdev->dev);
        if (lease) {
            nv_rs_pci_pm_runtime_err_stop(lease);
            nv_rs_pci_put(lease);
        }
    }
#endif
    /* Ensure any runtime worker and any remaining diagnostic GA10x or native
     * GSP-RM session are torn down under nv_rs_rmapi_node_lock BEFORE
     * nv_rs_gpu_owner_remove() retires PCI access. */
    {
        int stop_err = nv_rs_gpu_owner_runtime_stop(owner);
        u32 gpu_id = nv_rs_pdev_gpu_id(pdev);
        int clean_err = nv_rs_gpu_pm_suspend_cleanup(gpu_id, true);
        if (stop_err)
            dev_warn(&pdev->dev,
                     "runtime worker teardown reported error during remove (%d)\n",
                     stop_err);
        if (clean_err)
            dev_warn(&pdev->dev,
                     "final GSP/GA10x teardown reported error during remove (%d)\n",
                     clean_err);
        /* A teardown that failed may have left the firmware able to keep writing through the
         * ctxdmas it still owns.  Parked display buffers of this GPU must then not be returned to
         * the allocator, including by the drain that runs when this module unloads. */
        nv_rs_modeset_dma_note_gpu_quiescence(gpu_id, clean_err == 0);
    }
#ifndef NV_RS_PCI_TEST_EDU
    {
        struct nv_rs_pci *lease = nv_rs_gpu_owner_pci_get(owner);

        if (lease) {
            if (!nv_rs_rmapi_defer_pci_dma_unmap(lease))
                nv_rs_rmapi_unmap_pci_dma(lease);
            nv_rs_pci_put(lease);
        }
    }
#endif
    nv_rs_gpu_owner_remove(owner);
    nv_rs_open_trace("remove-exit");
}

#ifdef CONFIG_PCI_IOV
static int nv_rs_sriov_configure(struct pci_dev *pdev, int num_vfs)
{
    int error;
    int max_vfs;

    if (num_vfs < 0)
        return -EINVAL;
    if (num_vfs == 0) {
        if (pci_vfs_assigned(pdev)) {
            dev_warn(&pdev->dev, "cannot disable SR-IOV while VFs are assigned\n");
            return -EBUSY;
        }
        pci_disable_sriov(pdev);
        return 0;
    }

    if (!pdev->is_physfn) {
        dev_err(&pdev->dev,
                "SR-IOV is uninitialized on this device (is_physfn=0); "
                "verify hardware support and follow the approved SR-IOV bring-up procedure before enabling VFs\n");
        return -ENODEV;
    }

    max_vfs = nv_rs_sriov_effective_limit(pdev);
    if (max_vfs < 0) {
        dev_err(&pdev->dev,
                "failed to verify SR-IOV capability layout/InitialVFs (%d); refusing to enable VFs\n",
                max_vfs);
        return max_vfs;
    }
    if (max_vfs > 0 && num_vfs > max_vfs) {
        dev_err(&pdev->dev,
                "requested %d VFs exceeds effective SR-IOV limit %d (ARI=%d)\n",
                num_vfs, max_vfs,
                (pdev->bus && pci_ari_enabled(pdev->bus)) ? 1 : 0);
        return -ERANGE;
    }

    error = pci_enable_sriov(pdev, num_vfs);
    if (error)
        return error;
    return pci_num_vf(pdev);
}
#endif

#ifdef CONFIG_PM
static bool nv_rs_pm_runtime_can_retry(struct pci_dev *pdev)
{
    struct nv_rs_gpu_owner *owner;
    void *gpu;

    if (!pdev)
        return false;
    if (nv_rs_gpu_pm_quarantine_state(nv_rs_pdev_gpu_id(pdev)) ==
        NV_RS_PM_QUARANTINE_PERMANENT)
        return false;
    owner = pci_get_drvdata(pdev);
    if (!owner)
        return false;
    gpu = nv_rs_gpu_owner_state(owner);
    return nv_rs_gpu_pm_is_runtime_suspended(gpu) ||
           nv_rs_gpu_pm_is_suspended(gpu);
}

static void nv_rs_pm_return_to_d3hot(struct pci_dev *pdev, bool disable_device)
{
    int pm_err;

    pci_clear_master(pdev);
    if (nv_rs_pci_save_state_master_disabled(pdev))
        dev_warn(&pdev->dev, "PM rollback could not save PCI state with Bus Master disabled\n");
    if (disable_device && pci_is_enabled(pdev))
        pci_disable_device(pdev);
    pm_err = pci_set_power_state(pdev, PCI_D3hot);
    if (pm_err || READ_ONCE(pdev->current_state) != PCI_D3hot) {
        dev_warn(&pdev->dev,
                 "PM rollback to D3hot did not complete (err=%d, state=%d); device left with bus mastering disabled\n",
                 pm_err, (int)READ_ONCE(pdev->current_state));
    }
}

static void nv_rs_pm_flush_runtime_err_recovery(struct nv_rs_gpu_owner *owner)
{
    struct nv_rs_pci *lease;

    if (!owner)
        return;
    lease = nv_rs_gpu_owner_pci_get(owner);
    if (!lease)
        return;
    nv_rs_pci_pm_runtime_err_flush(lease);
    nv_rs_pci_put(lease);
}

static void nv_rs_pm_schedule_runtime_err_recovery(struct nv_rs_gpu_owner *owner,
                                                   u32 gpu_id)
{
    struct nv_rs_pci *lease;

    if (!owner ||
        nv_rs_gpu_pm_quarantine_state(gpu_id) == NV_RS_PM_QUARANTINE_PERMANENT)
        return;
    lease = nv_rs_gpu_owner_pci_get(owner);
    if (!lease)
        return;
    nv_rs_pci_pm_runtime_err_schedule(lease, nv_rs_pm_runtime_can_retry);
    nv_rs_pci_put(lease);
}

static void nv_rs_pm_mark_runtime_suspended_for_retry(struct device *dev,
                                                      u32 gpu_id)
{
    int err;

    if (nv_rs_gpu_pm_quarantine_state(gpu_id) == NV_RS_PM_QUARANTINE_PERMANENT)
        return;

    /* System resume runs with runtime PM disabled by the PM core
     * (dpm_prepare / __device_suspend incremented disable_depth). Wrap with
     * pm_runtime_disable()/pm_runtime_enable() so this helper is also safe if
     * invoked outside dpm_resume(). Reconciling to RPM_SUSPENDED ensures a
     * device that was RPM_ACTIVE at system suspend invokes
     * nv_rs_pmops_runtime_resume() on the very next pm_runtime_resume_and_get()
     * with no async window, while preserving RPM_SUSPENDED (and clearing any
     * stale runtime_error) if the device was already runtime-suspended. */
    pm_runtime_disable(dev);
    err = pm_runtime_set_suspended(dev);
    pm_runtime_enable(dev);
    if (err) {
        dev_warn(dev,
                 "failed to reconcile runtime PM state to RPM_SUSPENDED after system resume failure (%d)\n",
                 err);
    }
}

static int nv_rs_pm_enter_d3hot(struct pci_dev *pdev)
{
    pci_power_t state;
    int error;

    pci_clear_master(pdev);
    error = nv_rs_pci_save_state_master_disabled(pdev);
    if (pci_is_enabled(pdev))
        pci_disable_device(pdev);
    if (error)
        return error;
    error = pci_set_power_state(pdev, PCI_D3hot);
    if (error)
        return error;

    state = READ_ONCE(pdev->current_state);
    if (state != PCI_D3hot)
        dev_warn(&pdev->dev,
                 "PM suspend did not reach D3hot (state=%d); device left with bus mastering disabled\n",
                 (int)state);

    /* A device left in D0 is already quiesced. Resume still restores PCI
     * configuration and verifies the device before enabling Bus Master. */
    return state == PCI_D3hot || state == PCI_D0 ? 0 : -EIO;
}

static int nv_rs_pm_suspend_alive(struct pci_dev *pdev,
                                  struct nv_rs_gpu_owner *owner, u32 gpu_id)
{
    struct nv_rs_pci *lease = nv_rs_gpu_owner_pci_get(owner);
    int stop_err, clean_err;

    stop_err = nv_rs_gpu_owner_runtime_stop(owner);
    clean_err = nv_rs_gpu_pm_suspend_cleanup(gpu_id, false);
    if (stop_err)
        dev_warn(&pdev->dev, "runtime worker teardown reported error during PM suspend (%d)\n",
                 stop_err);
    if (clean_err)
        dev_warn(&pdev->dev, "diagnostic session cleanup reported error during PM suspend (%d)\n",
                 clean_err);

    nv_rs_pci_advance_suspend_dma_gen(lease);
    nv_rs_pci_put(lease);
    return nv_rs_pm_enter_d3hot(pdev);
}

static int nv_rs_pm_suspend_lost(struct pci_dev *pdev,
                                 struct nv_rs_gpu_owner *owner, u32 gpu_id)
{
    struct nv_rs_pci *lease = nv_rs_gpu_owner_pci_get(owner);

    dev_warn(&pdev->dev, "GPU appears lost during PM suspend; skipping engine teardown\n");
    nv_rs_pci_revoke_bus_master_for_suspend(lease);
    nv_rs_pci_put(lease);
    nv_rs_gpu_pm_mark_suspend_teardown_skipped(gpu_id);
    if (!nv_rs_gpu_owner_runtime_stop_bounded(owner, 10000))
        dev_warn(&pdev->dev, "runtime worker did not retire during lost-GPU PM suspend\n");
    return nv_rs_pm_enter_d3hot(pdev);
}

static int nv_rs_pm_do_resume(struct device *dev);

/* Faithful 580.178.04 S3/S4 & RTD3 power-management lifecycle matching
 * nvidia/nv.c (nv_pmops_*, nvidia_suspend/resume, nvidia_transition_dynamic_power)
 * and nv-kernel.o_binary (rm_power_management @ 0x6ee4bd0,
 * rm_transition_dynamic_power @ 0x6ee4ee0). */
static int nv_rs_pm_do_suspend(struct device *dev, u32 action)
{
    struct pci_dev *pdev = to_pci_dev(dev);
    struct nv_rs_gpu_owner *owner = pci_get_drvdata(pdev);
    void *gpu;
    u32 gpu_id = 0;
    int decision, error;
    bool diagnostic_locked, lost;

    gp104_revoke(pdev);
    if (!owner)
        return 0;
    nv_rs_pm_flush_runtime_err_recovery(owner);
    gpu = nv_rs_gpu_owner_state(owner);
    decision = nv_rs_gpu_pm_suspend_begin(gpu, action,
                                          nv_rs_gpu_owner_runtime_active(owner), &gpu_id);
    if (decision < 0)
        return -EIO;
    if (decision == 0) {
        nv_rs_gpu_pm_forget_heap_zero(gpu_id);
        if (action == NV_RS_PM_ACTION_STANDBY && nv_rs_pci_save_state_master_disabled(pdev)) {
            nv_rs_pm_do_resume(dev);
            return -EIO;
        }
        return 0;
    }

    diagnostic_locked = nv_rs_gpu_owner_trylock_diagnostic_open(owner);
    if (!diagnostic_locked && nv_rs_gpu_pm_verify_alive(gpu) == 0) {
        nv_rs_gpu_pm_suspend_rollback(gpu);
        return -EBUSY;
    }

    nv_rs_modeset_notify_suspend(gpu_id);
    lost = !diagnostic_locked || nv_rs_gpu_pm_verify_alive(gpu) != 0;
    nv_rs_rmapi_revoke_runtime_userd(gpu_id, lost);
    error = lost ? nv_rs_pm_suspend_lost(pdev, owner, gpu_id)
                 : nv_rs_pm_suspend_alive(pdev, owner, gpu_id);

    if (error)
        nv_rs_pm_do_resume(dev);
    if (diagnostic_locked)
        nv_rs_gpu_owner_unlock_diagnostic_open(owner);
    return error ? -EIO : 0;
}

/* Keep Bus Master disabled through resume's BAR0 and quarantine checks.
 * Restore it through the PCI lease after clearing suspend DMA revocation. */
static int nv_rs_pm_power_on_and_verify(struct device *dev,
                                        struct pci_dev *pdev,
                                        struct nv_rs_gpu_owner *owner,
                                        void *gpu,
                                        u32 gpu_id,
                                        u32 quarantine_state,
                                        bool *out_was_revoked)
{
    struct nv_rs_pci *lease;
    bool was_revoked = false;
    int error;

    if (out_was_revoked)
        *out_was_revoked = false;

    if (quarantine_state == NV_RS_PM_QUARANTINE_BOOT_IN_PROGRESS) {
        nv_rs_pm_return_to_d3hot(pdev, false);
        return -EBUSY;
    }

    pci_set_power_state(pdev, PCI_D0);
    pci_restore_state(pdev);
    error = pci_enable_device_mem(pdev);
    if (error) {
        dev_err(dev, "pci_enable_device_mem failed on PM resume (%d)\n", error);
        nv_rs_pm_return_to_d3hot(pdev, false);
        return -EIO;
    }
    pci_clear_master(pdev);
    error = nv_rs_gpu_pm_verify_alive(gpu);
    if (error) {
        dev_err(dev, "GPU BAR0 PMC_BOOT_0 verification failed on PM resume (%d)\n", error);
        nv_rs_pm_return_to_d3hot(pdev, true);
        return -EIO;
    }
    if (nv_rs_gpu_pm_quarantine_state(gpu_id) != NV_RS_PM_QUARANTINE_NONE) {
        dev_err(dev,
                "PM resume quarantine verification failed (gpu_id=0x%08x); leaving device in D3hot with bus mastering disabled\n",
                gpu_id);
        nv_rs_pm_return_to_d3hot(pdev, true);
        return -EIO;
    }
    lease = nv_rs_gpu_owner_pci_get(owner);
    if (!lease) {
        dev_err(dev,
                "PCI lease unavailable on PM resume (gpu_id=0x%08x); leaving device in D3hot with bus mastering disabled\n",
                gpu_id);
        nv_rs_pm_return_to_d3hot(pdev, true);
        return -EIO;
    }
    if (nv_rs_pci_is_suspend_dma_revoked(lease)) {
        if (!nv_rs_gpu_owner_runtime_stop_bounded(owner, 0) ||
            nv_rs_gpu_pm_quarantine_state(gpu_id) != NV_RS_PM_QUARANTINE_NONE) {
            nv_rs_pci_put(lease);
            dev_err(dev,
                    "PM resume cannot clear suspend DMA revocation (gpu_id=0x%08x); leaving device in D3hot with bus mastering disabled\n",
                    gpu_id);
            nv_rs_pm_return_to_d3hot(pdev, true);
            return -EIO;
        }
    }
    was_revoked = nv_rs_pci_clear_suspend_dma_revoked(lease);
    error = nv_rs_pci_bus_master(lease, true);
    if (error) {
        if (was_revoked)
            nv_rs_pci_revoke_bus_master_for_suspend(lease);
        nv_rs_pci_put(lease);
        dev_err(dev,
                "PM resume Bus Master restore via PCI lease failed (gpu_id=0x%08x, err=%d); leaving device in D3hot with bus mastering disabled\n",
                gpu_id, error);
        nv_rs_pm_return_to_d3hot(pdev, true);
        return -EIO;
    }
    nv_rs_pci_put(lease);
    if (out_was_revoked)
        *out_was_revoked = was_revoked;
    return 0;
}

static int nv_rs_pm_do_resume(struct device *dev)
{
    struct pci_dev *pdev = to_pci_dev(dev);
    struct nv_rs_gpu_owner *owner = pci_get_drvdata(pdev);
    void *gpu;
    u32 flags = 0;
    u32 gpu_id = 0;
    u32 quarantine_state;
    bool was_revoked = false;
    int decision, error;

    gp104_revoke(pdev);
    if (!owner)
        return 0;
    nv_rs_pm_flush_runtime_err_recovery(owner);
    gpu = nv_rs_gpu_owner_state(owner);
    decision = nv_rs_gpu_pm_resume_begin(gpu, &flags, &gpu_id);
    if (decision < 0)
        return -EIO;
    if (decision == 0)
        return 0;

    quarantine_state = nv_rs_gpu_pm_quarantine_state(gpu_id);
    if (quarantine_state == NV_RS_PM_QUARANTINE_PERMANENT) {
        nv_rs_gpu_pm_retry_retained_cleanup(gpu_id);
        nv_rs_pm_return_to_d3hot(pdev, false);
        nv_rs_gpu_pm_resume_fail(gpu);
        dev_err(dev,
                "refusing PM resume for permanently DMA-quarantined GSP session (gpu_id=0x%08x); leaving device in D3hot with bus mastering disabled\n",
                gpu_id);
        return -EIO;
    }
    {
        struct nv_rs_pci *lease = nv_rs_gpu_owner_pci_get(owner);
        bool suspend_revoked = lease && nv_rs_pci_is_suspend_dma_revoked(lease);
        if (lease)
            nv_rs_pci_put(lease);
        if (suspend_revoked) {
            /* Never re-enable Bus Master or clear lost-device state while a
             * pre-suspend runtime worker that missed the suspend stop deadline
             * has not yet retired and been joined. */
            if (!nv_rs_gpu_owner_runtime_stop_bounded(owner, 0)) {
                dev_warn(dev,
                         "pre-suspend runtime worker still active on PM resume (gpu_id=0x%08x); leaving device in D3hot with bus mastering disabled\n",
                         gpu_id);
                nv_rs_pm_return_to_d3hot(pdev, false);
                nv_rs_gpu_pm_resume_fail(gpu);
                nv_rs_pm_mark_runtime_suspended_for_retry(dev, gpu_id);
                return -EIO;
            }
            quarantine_state = nv_rs_gpu_pm_quarantine_state(gpu_id);
            if (quarantine_state == NV_RS_PM_QUARANTINE_PERMANENT) {
                nv_rs_gpu_pm_retry_retained_cleanup(gpu_id);
                nv_rs_pm_return_to_d3hot(pdev, false);
                nv_rs_gpu_pm_resume_fail(gpu);
                dev_err(dev,
                        "refusing PM resume for permanently DMA-quarantined GSP session (gpu_id=0x%08x); leaving device in D3hot with bus mastering disabled\n",
                        gpu_id);
                return -EIO;
            }
        }
    }

    error = nv_rs_pm_power_on_and_verify(dev, pdev, owner, gpu, gpu_id,
                                         quarantine_state, &was_revoked);
    if (error) {
        /* Preserve suspended / pending-resume state (never clear PM flags) and
         * reconcile Linux runtime PM to RPM_SUSPENDED (when retryable) so either
         * a subsequent system resume or the very next runtime PM wakeup retries
         * power-on instead of returning AlreadyRunning / Noop while in D3hot. */
        nv_rs_gpu_pm_resume_fail(gpu);
        nv_rs_pm_mark_runtime_suspended_for_retry(dev, gpu_id);
        return -EIO;
    }

    nv_rs_rmapi_runtime_userd_ready(gpu_id, true);
    if ((flags & NV_RS_PM_RESUME_RESTART_RUNTIME) && nv_rs_runtime_engines()) {
        struct nv_rs_pci *lease = nv_rs_gpu_owner_pci_get(owner);
        if (lease)
            nv_rs_pci_pm_resume_enter(lease);
        error = nv_rs_gpu_owner_runtime_start(owner);
        if (error && was_revoked && lease)
            nv_rs_pci_revoke_bus_master_for_suspend(lease);
        if (lease) {
            nv_rs_pci_pm_resume_leave(lease);
            nv_rs_pci_put(lease);
        }
        if (error) {
            dev_err(dev, "runtime engine bring-up failed on PM resume (%d)\n", error);
            nv_rs_pm_return_to_d3hot(pdev, true);
            nv_rs_gpu_pm_resume_fail(gpu);
            nv_rs_pm_mark_runtime_suspended_for_retry(dev, gpu_id);
            return -EIO;
        }
    }

    if (was_revoked)
        nv_rs_rmapi_engine_events_later();
    nv_rs_gpu_pm_resume_finish(gpu);
    /* Hardware is back in D0 and PmState is active; reconcile Linux runtime PM
     * to RPM_ACTIVE so a subsequent suspend does not direct_complete-skip a
     * running GPU if an earlier failed resume had marked it RPM_SUSPENDED. */
    pm_runtime_disable(dev);
    (void)pm_runtime_set_active(dev);
    pm_runtime_enable(dev);
    /* Notify modeset after GPU and runtime engines are restored (nv.c:4590). */
    nv_rs_modeset_notify_resume(gpu_id);
    return 0;
}

#ifdef CONFIG_PM_SLEEP
static int nv_rs_pmops_prepare(struct device *dev)
{
    struct pci_dev *pdev = to_pci_dev(dev);
    struct nv_rs_gpu_owner *owner = pci_get_drvdata(pdev);
    void *gpu;

    if (!owner)
        return 1;
    gpu = nv_rs_gpu_owner_state(owner);
    /* With DPM_FLAG_SMART_PREPARE set at probe, returning 0 forces
     * pci_pm_prepare() to disable direct_complete so a GPU whose prior system
     * resume failed (and was marked RPM_SUSPENDED for runtime retry) still
     * executes suspend/resume callbacks on the next suspend-to-idle cycle.
     * Returning 1 lets pci_pm_prepare() fall through to pci_dev_keep_suspended()
     * so cleanly runtime-suspended GPUs preserve direct_complete. */
    if (nv_rs_gpu_pm_has_resume_failed(gpu) || nv_rs_gpu_pm_is_suspended(gpu))
        return 0;
    return 1;
}
#endif

static int nv_rs_pmops_suspend(struct device *dev)
{
    return nv_rs_pm_do_suspend(dev, NV_RS_PM_ACTION_STANDBY);
}

static int nv_rs_pmops_resume(struct device *dev)
{
    return nv_rs_pm_do_resume(dev) ? -EIO : 0;
}

static int nv_rs_pmops_freeze(struct device *dev)
{
    return nv_rs_pm_do_suspend(dev, NV_RS_PM_ACTION_HIBERNATE);
}

static int nv_rs_pmops_thaw(struct device *dev)
{
    gp104_revoke(to_pci_dev(dev));
    return 0;
}

static int nv_rs_pmops_poweroff(struct device *dev)
{
    gp104_revoke(to_pci_dev(dev));
    return 0;
}

static int nv_rs_pmops_restore(struct device *dev)
{
    return nv_rs_pm_do_resume(dev) ? -EIO : 0;
}

static int nv_rs_pmops_runtime_resume(struct device *dev);

static int nv_rs_pmops_runtime_suspend(struct device *dev)
{
    struct pci_dev *pdev = to_pci_dev(dev);
    struct nv_rs_gpu_owner *owner = pci_get_drvdata(pdev);
    void *gpu;
    u32 gpu_id;
    int decision, error = 0;

    gp104_revoke(pdev);
    if (!owner)
        return 0;
    if (!nv_rs_gpu_owner_trylock_diagnostic_open(owner))
        return -EBUSY;

    gpu = nv_rs_gpu_owner_state(owner);
    gpu_id = nv_rs_pdev_gpu_id(pdev);
    decision = nv_rs_gpu_pm_runtime_suspend(gpu, nv_rs_gpu_owner_runtime_active(owner));
    if (decision == 1) {
        if (nv_rs_gpu_pm_verify_alive(gpu)) {
            nv_rs_rmapi_revoke_runtime_userd(gpu_id, true);
            error = nv_rs_pm_suspend_lost(pdev, owner, gpu_id);
        } else {
            error = nv_rs_pm_suspend_alive(pdev, owner, gpu_id);
        }
        if (error)
            error = nv_rs_pmops_runtime_resume(dev) ? -EIO : -EBUSY;
    } else if (decision < 0) {
        error = decision == -EAGAIN ? -EAGAIN : -EIO;
    }
    nv_rs_gpu_owner_unlock_diagnostic_open(owner);
    return error;
}

static int nv_rs_pmops_runtime_resume(struct device *dev)
{
    struct pci_dev *pdev = to_pci_dev(dev);
    struct nv_rs_gpu_owner *owner = pci_get_drvdata(pdev);
    void *gpu;
    u32 flags = 0;
    u32 gpu_id;
    u32 quarantine_state;
    int decision, error;

    gp104_revoke(pdev);
    if (!owner)
        return 0;
    gpu_id = nv_rs_pdev_gpu_id(pdev);
    quarantine_state = nv_rs_gpu_pm_quarantine_state(gpu_id);
    if (quarantine_state == NV_RS_PM_QUARANTINE_PERMANENT) {
        nv_rs_gpu_pm_retry_retained_cleanup(gpu_id);
        nv_rs_pm_return_to_d3hot(pdev, false);
        dev_err(dev,
                "refusing runtime PM resume for permanently DMA-quarantined GSP session (gpu_id=0x%08x); leaving device in D3hot with bus mastering disabled\n",
                gpu_id);
        return -EIO;
    }
    {
        struct nv_rs_pci *lease = nv_rs_gpu_owner_pci_get(owner);
        bool suspend_revoked = lease && nv_rs_pci_is_suspend_dma_revoked(lease);
        if (lease)
            nv_rs_pci_put(lease);
        if (suspend_revoked) {
            if (!nv_rs_gpu_owner_runtime_stop_bounded(owner, 0)) {
                dev_warn(dev,
                         "pre-suspend runtime worker still active on runtime PM resume (gpu_id=0x%08x); leaving device in D3hot with bus mastering disabled\n",
                         gpu_id);
                nv_rs_pm_return_to_d3hot(pdev, false);
                nv_rs_pm_schedule_runtime_err_recovery(owner, gpu_id);
                return -EIO;
            }
            quarantine_state = nv_rs_gpu_pm_quarantine_state(gpu_id);
            if (quarantine_state == NV_RS_PM_QUARANTINE_PERMANENT) {
                nv_rs_gpu_pm_retry_retained_cleanup(gpu_id);
                nv_rs_pm_return_to_d3hot(pdev, false);
                dev_err(dev,
                        "refusing runtime PM resume for permanently DMA-quarantined GSP session (gpu_id=0x%08x); leaving device in D3hot with bus mastering disabled\n",
                        gpu_id);
                return -EIO;
            }
        }
    }
    gpu = nv_rs_gpu_owner_state(owner);
    decision = nv_rs_gpu_pm_runtime_resume_begin(gpu, &flags);
    if (decision < 0)
        return -EIO;
    if (decision == 1) {
        bool was_revoked = false;
        error = nv_rs_pm_power_on_and_verify(dev, pdev, owner, gpu, gpu_id,
                                             quarantine_state, &was_revoked);
        if (error) {
            /* Keep runtime-suspended state and restart_runtime intent intact when
             * power-on, retained-DMA recovery, BAR0 liveness, or lease verification
             * fails (device is back in D3hot with bus mastering disabled) and schedule
             * post-callback PM runtime error recovery so a later runtime resume invokes
             * this callback again. */
            nv_rs_pm_schedule_runtime_err_recovery(owner, gpu_id);
            return -EIO;
        }
        if (was_revoked || (flags & NV_RS_PM_RESUME_FROM_SYSTEM))
            nv_rs_rmapi_runtime_userd_ready(gpu_id, true);
        if ((flags & NV_RS_PM_RESUME_RESTART_RUNTIME) && nv_rs_runtime_engines()) {
            struct nv_rs_pci *lease = nv_rs_gpu_owner_pci_get(owner);
            if (lease)
                nv_rs_pci_pm_resume_enter(lease);
            error = nv_rs_gpu_owner_runtime_start(owner);
            if (error && was_revoked && lease)
                nv_rs_pci_revoke_bus_master_for_suspend(lease);
            if (lease) {
                nv_rs_pci_pm_resume_leave(lease);
                nv_rs_pci_put(lease);
            }
            if (error) {
                dev_err(dev, "runtime engine bring-up failed on runtime PM resume (%d)\n",
                        error);
                nv_rs_pm_return_to_d3hot(pdev, true);
                nv_rs_pm_schedule_runtime_err_recovery(owner, gpu_id);
                return -EIO;
            }
        }
        if (was_revoked)
            nv_rs_rmapi_engine_events_later();
        nv_rs_gpu_pm_runtime_resume_finish(gpu);
        if (flags & NV_RS_PM_RESUME_FROM_SYSTEM)
            nv_rs_modeset_notify_resume(gpu_id);
    }
    return 0;
}

static const struct dev_pm_ops nv_rs_pm_ops = {
#ifdef CONFIG_PM_SLEEP
    .prepare         = nv_rs_pmops_prepare,
#endif
    .suspend         = nv_rs_pmops_suspend,
    .resume          = nv_rs_pmops_resume,
    .freeze          = nv_rs_pmops_freeze,
    .thaw            = nv_rs_pmops_thaw,
    .poweroff        = nv_rs_pmops_poweroff,
    .restore         = nv_rs_pmops_restore,
    .runtime_suspend = nv_rs_pmops_runtime_suspend,
    .runtime_resume  = nv_rs_pmops_runtime_resume,
};
#endif /* CONFIG_PM */

/* Match stock 580.178.04 nv_pci_shutdown (nvidia/nv-pci.c:786-816): detach
 * modeset first (nvidia_modeset_remove), keep Bus Master enabled while the
 * bounded runtime-worker stop cleanly unloads any active GSP session, then
 * clear Bus Master Enable once the stop completes or its deadline expires. */
extern bool nv_rs_modeset_unregister_gpu(u32 gpu_id);
static void nv_rs_shutdown(struct pci_dev *pdev)
{
    struct nv_rs_gpu_owner *owner = pci_get_drvdata(pdev);
    gp104_revoke(pdev);
    if (owner) {
        /* shutdown does not wait for modeset opens: stock nv_pci_shutdown calls nv_pci_remove_helper with
         * block_if_gpu_in_use = false (615.71.09 nv-pci.c:2739, 2985) */
        (void)nv_rs_modeset_unregister_gpu(nv_rs_pdev_gpu_id(pdev));
        (void)nv_rs_gpu_owner_runtime_stop_bounded(owner, 3000);
    }
    pci_clear_master(pdev);
    udelay(1);
}

static pci_ers_result_t nv_rs_aer_error_detected(struct pci_dev *pdev,
                                                 pci_channel_state_t state)
{
    struct nv_rs_gpu_owner *owner = pci_get_drvdata(pdev);
    bool worker_stopped = true;
    gp104_revoke(pdev);
    dev_err(&pdev->dev, "nvidia_rs: PCIe AER error detected (state=%d)\n", state);
    /* Contain DMA immediately before waiting on the runtime worker, bound the
     * wait so PCIe AER receives the recovery decision promptly, and reassert
     * Bus Master clear afterward in case an in-flight bring-up re-enabled it. */
    pci_clear_master(pdev);
    if (owner) {
        nv_rs_gpu_owner_set_aer_recovering(owner, true);
        if (nv_rs_gpu_owner_trylock_diagnostic_open(owner)) {
            nv_rs_gpu_owner_unlock_diagnostic_open(owner);
        } else {
            struct nv_rs_pci *lease = nv_rs_gpu_owner_pci_get(owner);

            nv_rs_pci_revoke_bus_master_for_suspend(lease);
            nv_rs_pci_put(lease);
            nv_rs_gpu_pm_mark_suspend_teardown_skipped(nv_rs_pdev_gpu_id(pdev));
        }
        worker_stopped = nv_rs_gpu_owner_runtime_stop_bounded(owner, 10000);
    }
    pci_clear_master(pdev);
    if (gp104_dma_observe || state == pci_channel_io_perm_failure)
        return PCI_ERS_RESULT_DISCONNECT;
    /* Refuse slot reset if the runtime worker did not retire before the
     * deadline so the PCI core never resets the device while the worker can
     * still issue MMIO or re-enable Bus Master. */
    if (!worker_stopped) {
        dev_err(&pdev->dev,
                "nvidia_rs: runtime worker did not retire during AER; disconnecting device\n");
        return PCI_ERS_RESULT_DISCONNECT;
    }
    return PCI_ERS_RESULT_NEED_RESET;
}

static DECLARE_WAIT_QUEUE_HEAD(nv_rs_aer_boot_wait);

void nv_rs_pci_notify_boot_ended(void)
{
    wake_up_all(&nv_rs_aer_boot_wait);
}

static pci_ers_result_t nv_rs_aer_slot_reset(struct pci_dev *pdev)
{
    struct nv_rs_gpu_owner *owner = pci_get_drvdata(pdev);
    u32 gpu_id = nv_rs_pdev_gpu_id(pdev);
    u32 quarantine_state;

    gp104_revoke(pdev);
    if (gp104_dma_observe)
        return PCI_ERS_RESULT_DISCONNECT;
    /* An admitted diagnostic open can still be on its way to reserving a boot slot. */
    if (!owner || !nv_rs_gpu_owner_wait_diagnostic_open(owner, 10000)) {
        pci_clear_master(pdev);
        dev_err(&pdev->dev, "nvidia_rs: diagnostic open did not retire during AER slot_reset; disconnecting device\n");
        return PCI_ERS_RESULT_DISCONNECT;
    }
    quarantine_state = nv_rs_gpu_pm_quarantine_state(gpu_id);
    if (quarantine_state == NV_RS_PM_QUARANTINE_BOOT_IN_PROGRESS) {
        pci_clear_master(pdev);
        if (!wait_event_timeout(nv_rs_aer_boot_wait,
                                (quarantine_state = nv_rs_gpu_pm_quarantine_state(gpu_id)) !=
                                    NV_RS_PM_QUARANTINE_BOOT_IN_PROGRESS,
                                msecs_to_jiffies(10000))) {
            dev_err(&pdev->dev,
                    "nvidia_rs: GA10x boot did not retire during AER slot_reset (gpu_id=0x%08x); disconnecting device\n",
                    gpu_id);
            return PCI_ERS_RESULT_DISCONNECT;
        }
    }

    if (quarantine_state == NV_RS_PM_QUARANTINE_PERMANENT) {
        u16 cmd;

        pci_clear_master(pdev);
        if (pci_read_config_word(pdev, PCI_COMMAND, &cmd) ||
            cmd == U16_MAX || (cmd & PCI_COMMAND_MASTER)) {
            dev_err(&pdev->dev,
                    "nvidia_rs: could not confirm Bus Master disabled on AER slot_reset; disconnecting device\n");
            return PCI_ERS_RESULT_DISCONNECT;
        }
        nv_rs_gpu_pm_retry_retained_cleanup(gpu_id);
        dev_err(&pdev->dev,
                "nvidia_rs: refusing AER slot_reset for permanently DMA-quarantined GSP session (gpu_id=0x%08x); disconnecting device\n",
                gpu_id);
        return PCI_ERS_RESULT_DISCONNECT;
    }

    if (pci_enable_device_mem(pdev)) {
        pci_clear_master(pdev);
        return PCI_ERS_RESULT_DISCONNECT;
    }

    pci_clear_master(pdev);

    quarantine_state = nv_rs_gpu_pm_quarantine_state(gpu_id);
    if (quarantine_state != NV_RS_PM_QUARANTINE_NONE) {
        pci_disable_device(pdev);
        dev_err(&pdev->dev,
                "nvidia_rs: AER slot_reset found DMA quarantine (gpu_id=0x%08x, state=%u); disconnecting device\n",
                gpu_id, quarantine_state);
        return PCI_ERS_RESULT_DISCONNECT;
    }

    {
        void *gpu = nv_rs_gpu_owner_state(owner);
        struct nv_rs_pci *lease;

        if (nv_rs_gpu_pm_verify_alive(gpu) != 0) {
            pci_clear_master(pdev);
            if (pci_is_enabled(pdev))
                pci_disable_device(pdev);
            dev_err(&pdev->dev,
                    "nvidia_rs: GPU BAR0 PMC_BOOT_0 verification failed on AER slot_reset (gpu_id=0x%08x); preserving DMA revocation and disconnecting device\n",
                    gpu_id);
            return PCI_ERS_RESULT_DISCONNECT;
        }

        lease = nv_rs_gpu_owner_pci_get(owner);
        if (!lease) {
            pci_clear_master(pdev);
            if (pci_is_enabled(pdev))
                pci_disable_device(pdev);
            dev_err(&pdev->dev,
                    "nvidia_rs: PCI lease unavailable on AER slot_reset (gpu_id=0x%08x); keeping bus mastering disabled and disconnecting device\n",
                    gpu_id);
            return PCI_ERS_RESULT_DISCONNECT;
        }
        {
            bool was_revoked = false;
            int bm_err;

            if (nv_rs_pci_is_suspend_dma_revoked(lease)) {
                if (!nv_rs_gpu_owner_runtime_stop_bounded(owner, 0) ||
                    nv_rs_gpu_pm_quarantine_state(gpu_id) != NV_RS_PM_QUARANTINE_NONE) {
                    nv_rs_pci_put(lease);
                    pci_clear_master(pdev);
                    if (pci_is_enabled(pdev))
                        pci_disable_device(pdev);
                    dev_err(&pdev->dev,
                            "nvidia_rs: AER slot_reset cannot clear suspend DMA revocation (gpu_id=0x%08x); keeping bus mastering disabled and disconnecting device\n",
                            gpu_id);
                    return PCI_ERS_RESULT_DISCONNECT;
                }
                was_revoked = nv_rs_pci_clear_suspend_dma_revoked(lease);
            }
            bm_err = nv_rs_pci_bus_master(lease, true);
            if (bm_err) {
                if (was_revoked)
                    nv_rs_pci_revoke_bus_master_for_suspend(lease);
                nv_rs_pci_put(lease);
                pci_clear_master(pdev);
                if (pci_is_enabled(pdev))
                    pci_disable_device(pdev);
                dev_err(&pdev->dev,
                        "nvidia_rs: AER slot_reset Bus Master restore via PCI lease failed (gpu_id=0x%08x, err=%d); disconnecting device\n",
                        gpu_id, bm_err);
                return PCI_ERS_RESULT_DISCONNECT;
            }
            nv_rs_pci_put(lease);
            if (was_revoked)
                nv_rs_rmapi_engine_events_later();
        }
    }

    return PCI_ERS_RESULT_RECOVERED;
}

static void nv_rs_aer_resume(struct pci_dev *pdev)
{
    struct nv_rs_gpu_owner *owner = pci_get_drvdata(pdev);
    gp104_revoke(pdev);
    if (owner) {
        /* Reclaim any runtime worker whose stop timed out during error_detected
         * and retired while the PCIe slot was being reset. */
        (void)nv_rs_gpu_owner_runtime_stop_bounded(owner, 10000);
        nv_rs_gpu_owner_set_aer_recovering(owner, false);
    }
    dev_info(&pdev->dev, "nvidia_rs: PCIe AER resume complete\n");
}

static const struct pci_error_handlers nv_rs_err_handlers = {
    .error_detected = nv_rs_aer_error_detected,
    .slot_reset     = nv_rs_aer_slot_reset,
    .resume         = nv_rs_aer_resume,
};

static const struct pci_device_id nv_rs_ids[] = {
    { .vendor = 0x10de, .device = PCI_ANY_ID, .subvendor = PCI_ANY_ID,
      .subdevice = PCI_ANY_ID, .class = PCI_BASE_CLASS_DISPLAY << 16,
      .class_mask = 0xff0000 },
    {0}
};
/* No MODULE_DEVICE_TABLE: do not autoload/compete for devices by product list. */
static struct pci_driver nv_rs_driver = {
    .name = "nvidia_rs", .id_table = nv_rs_ids,
    .probe = nv_rs_probe, .remove = nv_rs_remove,
#ifdef CONFIG_PCI_IOV
    .sriov_configure = nv_rs_sriov_configure,
#endif
    .shutdown = nv_rs_shutdown,
    .err_handler = &nv_rs_err_handlers,
#ifdef CONFIG_PM
    .driver.pm = &nv_rs_pm_ops,
#endif
};
int nv_rs_pci_driver_register(void)
{
    int error;
#ifdef CONFIG_PCI_IOV
    nv_rs_sriov_wq = alloc_ordered_workqueue("nv_rs_sriov", 0);
    if (!nv_rs_sriov_wq)
        return -ENOMEM;
#endif
    error = nv_rs_gpu_owner_queue_init();
    if (error) {
#ifdef CONFIG_PCI_IOV
        nv_rs_sriov_drain_and_destroy_wq();
#endif
        return error;
    }
    nv_rs_acpi_power_init();
    error = pci_register_driver(&nv_rs_driver);
    if (error) {
        nv_rs_gsp_clk_override_exit();
        nv_rs_laptop_tgp_exit();
        nv_rs_acpi_power_exit();
#ifdef CONFIG_PCI_IOV
        nv_rs_sriov_drain_and_destroy_wq();
#endif
        nv_rs_gpu_owner_queue_destroy();
        return error;
    }
    error = nv_rs_platform_driver_register();
    if (error) {
        nv_rs_rmapi_stop_backing_reclaim();
        pci_unregister_driver(&nv_rs_driver);
        nv_rs_gsp_clk_override_exit();
        nv_rs_laptop_tgp_exit();
        nv_rs_acpi_power_exit();
#ifdef CONFIG_PCI_IOV
        nv_rs_sriov_drain_and_destroy_wq();
#endif
        nv_rs_gpu_owner_queue_destroy();
        nv_rs_pci_ro_exit();
    }
    return error;
}
void nv_rs_pci_driver_unregister(void)
{
    nv_rs_rmapi_stop_backing_reclaim();
    nv_rs_platform_driver_unregister();
    pci_unregister_driver(&nv_rs_driver);
    nv_rs_gsp_clk_override_exit();
    nv_rs_laptop_tgp_exit();
    nv_rs_acpi_power_exit();
#ifdef CONFIG_PCI_IOV
    nv_rs_sriov_drain_and_destroy_wq();
#endif
    /* External GPU leases and active/unrestored GV100 P0/VOLT recovery slots
     * pin THIS_MODULE so rmmod returns -EBUSY until the same die rebinds with
     * verified restoration or completes a verified cold reset (a permanently
     * removed die keeps the pin until host reboot). PCI DMA also pins the module
     * until the function is unbound and any retained DMA drains or disconnects. */
    nv_rs_gpu_owner_queue_destroy();
    nv_rs_pci_ro_exit();
}
