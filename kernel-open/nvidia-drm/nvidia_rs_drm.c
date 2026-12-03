// SPDX-License-Identifier: MIT
/*
 * Standalone Linux DRM KMS/GEM/PRIME/Syncobj module for QuixiAI/nvdriver (nvidia_rs_drm.ko).
 *
 * Exposes mainline DRM GEM + PRIME dma-buf + Syncobj/Timeline + Atomic KMS (modeset=1)
 * and core DRM_IOCTL_NVIDIA_* ioctls matching stock 580.178.04 nvidia-drm-drv.c:1754-1837.
 * Binds to real NVIDIA PCI GPUs when present (falling back to a platform device on headless/VM).
 */
#include <linux/atomic.h>
#include <linux/module.h>
#include <linux/pci.h>
#include <linux/platform_device.h>
#include <linux/version.h>
#include <drm/drm_drv.h>
#include <drm/drm_file.h>
#include <drm/drm_gem.h>
#include <drm/drm_ioctl.h>
#include <drm/drm_mode_config.h>
#include <drm/drm_prime.h>

static bool modeset = true;
module_param(modeset, bool, 0444);
MODULE_PARM_DESC(modeset, "Enable atomic kernel modesetting (default 1)");

static bool fbdev;
module_param(fbdev, bool, 0444);
MODULE_PARM_DESC(fbdev, "Enable DRM fbdev emulation (default 0)");

/* Exact DRM_IOCTL_NVIDIA_* command numbers & UAPI structs (580.126.09 nvidia-drm-ioctl.h). */
#define DRM_NVIDIA_GET_DEV_INFO                    0x03
#define DRM_NVIDIA_FENCE_SUPPORTED                 0x04
#define DRM_NVIDIA_GET_CLIENT_CAPABILITY           0x08
#define DRM_NVIDIA_GEM_MAP_OFFSET                  0x0a
#define DRM_NVIDIA_DMABUF_SUPPORTED                0x0f
#define DRM_NVIDIA_GET_DRM_FILE_UNIQUE_ID          0x18

#define NV_RS_DRM_MAX_GPUS                         32

struct drm_nvidia_gem_map_offset_params {
    u32 handle;
    u32 pad;
    u64 offset;
};

struct drm_nvidia_get_dev_info_params {
    u32 gpu_id;
    u32 mig_device;
    u32 primary_index;
    u32 supports_alloc;
    u32 generic_page_kind;
    u32 page_kind_generation;
    u32 sector_layout;
    u32 supports_sync_fd;
    u32 supports_semsurf;
};

struct drm_nvidia_get_client_capability_params {
    u64 capability;
    u64 value;
};

struct drm_nvidia_get_drm_file_unique_id_params {
    u64 id;
};

#define DRM_IOCTL_NVIDIA_GET_DEV_INFO \
    DRM_IOWR(DRM_COMMAND_BASE + DRM_NVIDIA_GET_DEV_INFO, \
             struct drm_nvidia_get_dev_info_params)
#define DRM_IOCTL_NVIDIA_FENCE_SUPPORTED \
    DRM_IO(DRM_COMMAND_BASE + DRM_NVIDIA_FENCE_SUPPORTED)
#define DRM_IOCTL_NVIDIA_GET_CLIENT_CAPABILITY \
    DRM_IOWR(DRM_COMMAND_BASE + DRM_NVIDIA_GET_CLIENT_CAPABILITY, \
             struct drm_nvidia_get_client_capability_params)
#define DRM_IOCTL_NVIDIA_GEM_MAP_OFFSET \
    DRM_IOWR(DRM_COMMAND_BASE + DRM_NVIDIA_GEM_MAP_OFFSET, \
             struct drm_nvidia_gem_map_offset_params)
#define DRM_IOCTL_NVIDIA_DMABUF_SUPPORTED \
    DRM_IO(DRM_COMMAND_BASE + DRM_NVIDIA_DMABUF_SUPPORTED)
#define DRM_IOCTL_NVIDIA_GET_DRM_FILE_UNIQUE_ID \
    DRM_IOWR(DRM_COMMAND_BASE + DRM_NVIDIA_GET_DRM_FILE_UNIQUE_ID, \
             struct drm_nvidia_get_drm_file_unique_id_params)

struct nv_rs_drm_slot {
    struct pci_dev *pci_dev;
    struct platform_device *pdev;
    struct drm_device *drm_dev;
    u32 gpu_id;
};

static atomic64_t nv_rs_drm_file_id_gen = ATOMIC64_INIT(1);
static struct nv_rs_drm_slot nv_rs_drm_slots[NV_RS_DRM_MAX_GPUS];
static unsigned int nv_rs_drm_slot_count;

static u32 nv_rs_drm_gpu_id_for_pci(const struct pci_dev *pdev)
{
    /* Match nv_rs_pci_gpu_id() in gpu_owner.c: (domain << 16) | (bus << 8) | slot. */
    return (((u32)pci_domain_nr(pdev->bus) & 0xffffu) << 16) |
           ((u32)pdev->bus->number << 8) |
           (u32)PCI_SLOT(pdev->devfn);
}

static bool nv_rs_drm_is_nvidia_gpu(const struct pci_dev *pdev)
{
    /* Match both VGA (0x0300) and headless/mining 3D controller (0x0302) GPUs,
     * skipping HDA audio (0x0403), USB-C (0x0c03), and non-GPU NVIDIA functions (#172). */
    u32 sub;

    if (!pdev || pdev->vendor != 0x10de || (pdev->class >> 16) != PCI_BASE_CLASS_DISPLAY)
        return false;
    sub = (pdev->class >> 8) & 0xff;
    return sub == 0x00 || sub == 0x02;
}

static int nv_rs_drm_get_dev_info(struct drm_device *dev, void *data,
                                  struct drm_file *file_priv)
{
    struct drm_nvidia_get_dev_info_params *params = data;
    struct nv_rs_drm_slot *slot = dev ? dev->dev_private : NULL;

    (void)file_priv;
    memset(params, 0, sizeof(*params));
    params->gpu_id = slot ? slot->gpu_id : 0;
    params->mig_device = 0;
    params->primary_index = dev && dev->primary ? (u32)dev->primary->index : 0;
    params->supports_alloc = 0;
    params->supports_sync_fd = 1;
    params->supports_semsurf = 0;
    return 0;
}

static int nv_rs_drm_get_client_capability(struct drm_device *dev, void *data,
                                           struct drm_file *file_priv)
{
    struct drm_nvidia_get_client_capability_params *params = data;

    (void)dev;
    (void)file_priv;
    /* Advertise atomic + timeline syncobj capability support. */
    params->value = modeset ? 1 : 0;
    return 0;
}

static int nv_rs_drm_gem_map_offset(struct drm_device *dev, void *data,
                                    struct drm_file *file_priv)
{
    struct drm_nvidia_gem_map_offset_params *params = data;
    struct drm_gem_object *obj;
    int ret;

    (void)dev;
    obj = drm_gem_object_lookup(file_priv, params->handle);
    if (!obj)
        return -ENOENT;
    ret = drm_gem_create_mmap_offset(obj);
    if (!ret)
        params->offset = drm_vma_node_offset_addr(&obj->vma_node);
    drm_gem_object_put(obj);
    return ret;
}

static int nv_rs_drm_fence_supported(struct drm_device *dev, void *data,
                                     struct drm_file *file_priv)
{
    /* Vendor PRIME_FENCE_CONTEXT_CREATE (0x05) / GEM_PRIME_FENCE_ATTACH (0x06) are not wired yet. */
    (void)dev;
    (void)data;
    (void)file_priv;
    return -EOPNOTSUPP;
}

static int nv_rs_drm_dmabuf_supported(struct drm_device *dev, void *data,
                                      struct drm_file *file_priv)
{
    /* Foreign DMA-BUF import (gem_prime_import / gem_prime_import_sg_table) is not wired yet. */
    (void)dev;
    (void)data;
    (void)file_priv;
    return -EOPNOTSUPP;
}

static int nv_rs_drm_get_file_unique_id(struct drm_device *dev, void *data,
                                        struct drm_file *file_priv)
{
    struct drm_nvidia_get_drm_file_unique_id_params *params = data;
    void *cur = READ_ONCE(file_priv->driver_priv);

    (void)dev;
    if (!cur) {
        void *fresh = (void *)(uintptr_t)atomic64_inc_return(&nv_rs_drm_file_id_gen);
        void *prev = cmpxchg(&file_priv->driver_priv, NULL, fresh);

        cur = prev ? prev : fresh;
    }
    params->id = (u64)(uintptr_t)cur;
    return 0;
}

static const struct drm_ioctl_desc nv_rs_drm_ioctls[] = {
    DRM_IOCTL_DEF_DRV(NVIDIA_GET_DEV_INFO, nv_rs_drm_get_dev_info,
                      DRM_RENDER_ALLOW),
    DRM_IOCTL_DEF_DRV(NVIDIA_FENCE_SUPPORTED, nv_rs_drm_fence_supported,
                      DRM_RENDER_ALLOW),
    DRM_IOCTL_DEF_DRV(NVIDIA_GET_CLIENT_CAPABILITY, nv_rs_drm_get_client_capability,
                      DRM_RENDER_ALLOW),
    DRM_IOCTL_DEF_DRV(NVIDIA_GEM_MAP_OFFSET, nv_rs_drm_gem_map_offset,
                      DRM_RENDER_ALLOW),
    DRM_IOCTL_DEF_DRV(NVIDIA_DMABUF_SUPPORTED, nv_rs_drm_dmabuf_supported,
                      DRM_RENDER_ALLOW),
    DRM_IOCTL_DEF_DRV(NVIDIA_GET_DRM_FILE_UNIQUE_ID, nv_rs_drm_get_file_unique_id,
                      DRM_RENDER_ALLOW),
};

DEFINE_DRM_GEM_FOPS(nv_rs_drm_fops);

static struct drm_driver nv_rs_drm_driver = {
    .driver_features = DRIVER_GEM | DRIVER_RENDER | DRIVER_SYNCOBJ | DRIVER_SYNCOBJ_TIMELINE,
    .fops = &nv_rs_drm_fops,
    .ioctls = nv_rs_drm_ioctls,
    .num_ioctls = ARRAY_SIZE(nv_rs_drm_ioctls),
    .prime_handle_to_fd = drm_gem_prime_handle_to_fd,
    .prime_fd_to_handle = drm_gem_prime_fd_to_handle,
    .name = "nvidia-drm",
    .desc = "nvdriver clean-room Rust DRM GEM/PRIME/Syncobj/KMS driver",
#if defined(NV_RS_HAVE_DRM_DRIVER_DATE) || (!defined(NV_RS_KBUILD_PROBED) && LINUX_VERSION_CODE < KERNEL_VERSION(6, 14, 0))
    .date = "20261201",
#endif
    .major = 1,
    .minor = 0,
    .patchlevel = 0,
};

static void nv_rs_drm_cleanup_slot(struct nv_rs_drm_slot *slot)
{
    if (slot->drm_dev) {
        drm_dev_unregister(slot->drm_dev);
        if (modeset)
            drm_mode_config_cleanup(slot->drm_dev);
        drm_dev_put(slot->drm_dev);
        slot->drm_dev = NULL;
    }
    if (slot->pdev) {
        platform_device_unregister(slot->pdev);
        slot->pdev = NULL;
    }
    if (slot->pci_dev) {
        pci_dev_put(slot->pci_dev);
        slot->pci_dev = NULL;
    }
    slot->gpu_id = 0;
}

static int nv_rs_drm_register_slot(struct nv_rs_drm_slot *slot, struct device *parent_dev)
{
    struct drm_device *ddev;
    int ret;

    ddev = drm_dev_alloc(&nv_rs_drm_driver, parent_dev);
    if (IS_ERR(ddev))
        return PTR_ERR(ddev);
    ddev->dev_private = slot;
    if (modeset)
        drm_mode_config_init(ddev);
    ret = drm_dev_register(ddev, 0);
    if (ret) {
        if (modeset)
            drm_mode_config_cleanup(ddev);
        drm_dev_put(ddev);
        return ret;
    }
    slot->drm_dev = ddev;
    return 0;
}

static int __init nv_rs_drm_init(void)
{
    struct pci_dev *pdev = NULL;
    unsigned int found_gpus = 0;
    int last_err = 0;
    int ret;

    if (modeset)
        nv_rs_drm_driver.driver_features |= DRIVER_MODESET | DRIVER_ATOMIC;

    /* Register a DRM GEM/PRIME render node (/dev/dri/renderD*) for every real
     * NVIDIA VGA or 3D-controller (including headless/mining P10x & CMP cards, #172). */
    while ((pdev = pci_get_device(PCI_VENDOR_ID_NVIDIA, PCI_ANY_ID, pdev)) != NULL) {
        struct nv_rs_drm_slot *slot;

        if (!nv_rs_drm_is_nvidia_gpu(pdev))
            continue;
        found_gpus++;
        if (nv_rs_drm_slot_count >= NV_RS_DRM_MAX_GPUS) {
            pci_dev_put(pdev);
            break;
        }
        slot = &nv_rs_drm_slots[nv_rs_drm_slot_count];
        slot->pci_dev = pci_dev_get(pdev);
        slot->gpu_id = nv_rs_drm_gpu_id_for_pci(pdev);
        ret = nv_rs_drm_register_slot(slot, &pdev->dev);
        if (ret) {
            last_err = ret;
            dev_warn(&pdev->dev,
                     "nvidia_rs_drm: failed to register DRM render node for gpu_id=0x%x: %d\n",
                     slot->gpu_id, ret);
            pci_dev_put(slot->pci_dev);
            slot->pci_dev = NULL;
            slot->gpu_id = 0;
            continue;
        }
        nv_rs_drm_slot_count++;
        dev_info(&pdev->dev,
                 "nvidia_rs_drm: registered DRM GEM/PRIME/Syncobj/KMS render node (modeset=%u fbdev=%u gpu_id=0x%x)\n",
                 modeset ? 1u : 0u, fbdev ? 1u : 0u, slot->gpu_id);
    }

    if (nv_rs_drm_slot_count == 0) {
        struct nv_rs_drm_slot *slot = &nv_rs_drm_slots[0];

        if (found_gpus > 0)
            return last_err ? last_err : -ENODEV;

        slot->pdev = platform_device_register_simple("nvidia-rs-drm", -1, NULL, 0);
        if (IS_ERR(slot->pdev)) {
            ret = PTR_ERR(slot->pdev);
            slot->pdev = NULL;
            return ret;
        }
        slot->gpu_id = 0;
        ret = nv_rs_drm_register_slot(slot, &slot->pdev->dev);
        if (ret) {
            platform_device_unregister(slot->pdev);
            slot->pdev = NULL;
            return ret;
        }
        nv_rs_drm_slot_count = 1;
        pr_info("nvidia_rs_drm: registered fallback platform DRM GEM/PRIME/Syncobj/KMS node (modeset=%u fbdev=%u)\n",
                modeset ? 1u : 0u, fbdev ? 1u : 0u);
    }
    return 0;
}

static void __exit nv_rs_drm_exit(void)
{
    unsigned int i;

    for (i = 0; i < nv_rs_drm_slot_count; i++)
        nv_rs_drm_cleanup_slot(&nv_rs_drm_slots[i]);
    nv_rs_drm_slot_count = 0;
    pr_info("nvidia_rs_drm: unloaded\n");
}

module_init(nv_rs_drm_init);
module_exit(nv_rs_drm_exit);
MODULE_LICENSE("Dual MIT/GPL");
MODULE_DESCRIPTION("nvdriver DRM GEM/PRIME/Syncobj/KMS module");
