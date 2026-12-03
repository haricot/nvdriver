// SPDX-License-Identifier: MIT
/*
 * Clean-room Rust-backed nvidia_rs_modeset.ko kernel module.
 * Exposes /dev/nvidia-rs-modeset (and /dev/nvidia-modeset when available) and
 * queries nvidia_rs.ko's exported modeset RM ops interface
 * (nv_rs_modeset_get_rm_ops) to complete 5-module parity with stock 580.178.04.
 */
#include <linux/fs.h>
#include <linux/ioctl.h>
#include <linux/miscdevice.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/slab.h>
#include <linux/uaccess.h>

extern u32 nv_rs_modeset_get_rm_ops(void *rm_ops);

/* Exact NvKmsIoctlParams UAPI from 580.126.09 nvkms-ioctl.h. */
struct nv_rs_kms_ioctl_params {
    u32 cmd;
    u32 size;
    u64 address;
};

#define NV_RS_KMS_IOCTL_MAGIC 'm'
#define NV_RS_KMS_IOCTL_CMD   0
#define NV_RS_KMS_IOCTL_IOWR \
    _IOWR(NV_RS_KMS_IOCTL_MAGIC, NV_RS_KMS_IOCTL_CMD, struct nv_rs_kms_ioctl_params)

/* NvKmsIoctlCommand values (nvkms-api.h, 580.126.09). */
#define NV_RS_KMS_CMD_ALLOC_DEVICE 0
#define NV_RS_KMS_CMD_FREE_DEVICE  1
#define NV_RS_KMS_CMD_QUERY_DISP   2
#define NV_RS_KMS_VERSION_LEN      32u
#define NV_RS_KMS_ALLOC_DEVICE_REPLY_OFFSET 624u
#define NV_RS_KMS_ALLOC_DEVICE_STATUS_SUCCESS 0u
#define NV_RS_KMS_MAX_DEVICES_PER_FILE 16u

struct nv_rs_kms_alloc_device_req_head {
    char version_string[NV_RS_KMS_VERSION_LEN];
    u32 rm_device_id;
    u32 mig_device;
};

struct nv_rs_kms_alloc_device_reply_head {
    u32 status;
    u32 device_handle;
    u32 subdevice_mask;
    u32 num_heads;
    u32 num_disps;
    u32 disp_handles[8];
};

struct nv_rs_kms_free_device_req {
    u32 device_handle;
};

struct nv_rs_kms_device_slot {
    bool in_use;
    u32 handle;
    u32 rm_device_id;
    u32 mig_device;
};

struct nv_rs_modeset_file {
    struct mutex lock;
    u32 next_handle;
    struct nv_rs_kms_device_slot devices[NV_RS_KMS_MAX_DEVICES_PER_FILE];
};

static int nv_rs_modeset_open(struct inode *inode, struct file *file)
{
    struct nv_rs_modeset_file *f;

    (void)inode;
    f = kzalloc(sizeof(*f), GFP_KERNEL);
    if (!f)
        return -ENOMEM;
    mutex_init(&f->lock);
    f->next_handle = 1;
    file->private_data = f;
    return 0;
}

static int nv_rs_modeset_release(struct inode *inode, struct file *file)
{
    struct nv_rs_modeset_file *f = file->private_data;

    (void)inode;
    file->private_data = NULL;
    kfree(f);
    return 0;
}

static long nv_rs_modeset_alloc_device(struct nv_rs_modeset_file *f,
                                       const struct nv_rs_kms_ioctl_params *p)
{
    struct nv_rs_kms_alloc_device_req_head req;
    struct nv_rs_kms_alloc_device_reply_head head;
    struct nv_rs_kms_device_slot *slot = NULL;
    size_t reply_len;
    u8 *zeros;
    u32 i;
    u32 handle = 0;

    if (!p->address || p->size < NV_RS_KMS_ALLOC_DEVICE_REPLY_OFFSET + sizeof(head))
        return -EINVAL;
    if (p->size > 65536u || p->address > U64_MAX - p->size)
        return -EINVAL;
    if (copy_from_user(&req, (const void __user *)(uintptr_t)p->address, sizeof(req)))
        return -EFAULT;

    mutex_lock(&f->lock);
    for (i = 0; i < NV_RS_KMS_MAX_DEVICES_PER_FILE; i++) {
        if (!f->devices[i].in_use) {
            slot = &f->devices[i];
            break;
        }
    }
    if (!slot) {
        mutex_unlock(&f->lock);
        return -ENOSPC;
    }

    handle = f->next_handle++;
    if (handle == 0)
        handle = f->next_handle++;
    slot->in_use = true;
    slot->handle = handle;
    slot->rm_device_id = req.rm_device_id;
    slot->mig_device = req.mig_device;
    mutex_unlock(&f->lock);

    memset(&head, 0, sizeof(head));
    head.status = NV_RS_KMS_ALLOC_DEVICE_STATUS_SUCCESS;
    head.device_handle = handle;
    head.subdevice_mask = 1;
    head.num_heads = 0;
    head.num_disps = 0;

    reply_len = p->size - NV_RS_KMS_ALLOC_DEVICE_REPLY_OFFSET;
    zeros = kzalloc(reply_len, GFP_KERNEL);
    if (!zeros) {
        mutex_lock(&f->lock);
        if (slot->in_use && slot->handle == handle)
            slot->in_use = false;
        mutex_unlock(&f->lock);
        return -ENOMEM;
    }
    memcpy(zeros, &head, sizeof(head));
    if (copy_to_user((u8 __user *)(uintptr_t)p->address + NV_RS_KMS_ALLOC_DEVICE_REPLY_OFFSET,
                     zeros, reply_len)) {
        kfree(zeros);
        mutex_lock(&f->lock);
        if (slot->in_use && slot->handle == handle)
            slot->in_use = false;
        mutex_unlock(&f->lock);
        return -EFAULT;
    }
    kfree(zeros);
    return 0;
}

static long nv_rs_modeset_free_device(struct nv_rs_modeset_file *f,
                                      const struct nv_rs_kms_ioctl_params *p)
{
    struct nv_rs_kms_free_device_req req;
    u32 i;
    bool found = false;

    if (!p->address || p->size < sizeof(req))
        return -EINVAL;
    if (copy_from_user(&req, (const void __user *)(uintptr_t)p->address, sizeof(req)))
        return -EFAULT;
    if (req.device_handle == 0)
        return -EINVAL;

    mutex_lock(&f->lock);
    for (i = 0; i < NV_RS_KMS_MAX_DEVICES_PER_FILE; i++) {
        if (f->devices[i].in_use && f->devices[i].handle == req.device_handle) {
            f->devices[i].in_use = false;
            f->devices[i].handle = 0;
            f->devices[i].rm_device_id = 0;
            f->devices[i].mig_device = 0;
            found = true;
            break;
        }
    }
    mutex_unlock(&f->lock);
    return found ? 0 : -EINVAL;
}

static long nv_rs_modeset_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
    struct nv_rs_modeset_file *f = file->private_data;
    struct nv_rs_kms_ioctl_params p;

    if (!f)
        return -EINVAL;
    if (cmd != NV_RS_KMS_IOCTL_IOWR)
        return -ENOTTY;
    if (copy_from_user(&p, (void __user *)arg, sizeof(p)))
        return -EFAULT;

    pr_debug("nvidia_rs_modeset: nvkms ioctl cmd=%u size=%u\n", p.cmd, p.size);
    switch (p.cmd) {
    case NV_RS_KMS_CMD_ALLOC_DEVICE:
        return nv_rs_modeset_alloc_device(f, &p);
    case NV_RS_KMS_CMD_FREE_DEVICE:
        return nv_rs_modeset_free_device(f, &p);
    default:
        return -EOPNOTSUPP;
    }
}

static const struct file_operations nv_rs_modeset_fops = {
    .owner = THIS_MODULE,
    .open = nv_rs_modeset_open,
    .release = nv_rs_modeset_release,
    .unlocked_ioctl = nv_rs_modeset_ioctl,
#ifdef CONFIG_COMPAT
    .compat_ioctl = compat_ptr_ioctl,
#endif
};

static struct miscdevice nv_rs_modeset_misc = {
    .minor = MISC_DYNAMIC_MINOR,
    .name = "nvidia-rs-modeset",
    .fops = &nv_rs_modeset_fops,
    .mode = 0666,
};

static struct miscdevice nv_rs_modeset_compat_misc = {
    .minor = MISC_DYNAMIC_MINOR,
    .name = "nvidia-modeset",
    .fops = &nv_rs_modeset_fops,
    .mode = 0666,
};

static bool nv_rs_modeset_compat_registered;

static int __init nv_rs_modeset_init(void)
{
    int ret;
    u8 ops_buf[256] = { 0 };
    u32 st = nv_rs_modeset_get_rm_ops(ops_buf);

    if (st != 0)
        pr_warn("nvidia_rs_modeset: nv_rs_modeset_get_rm_ops returned 0x%x\n", st);
    ret = misc_register(&nv_rs_modeset_misc);
    if (ret)
        return ret;
    if (misc_register(&nv_rs_modeset_compat_misc) == 0)
        nv_rs_modeset_compat_registered = true;
    pr_info("nvidia_rs_modeset: registered /dev/nvidia-rs-modeset%s\n",
            nv_rs_modeset_compat_registered ? " and /dev/nvidia-modeset" : "");
    return 0;
}

static void __exit nv_rs_modeset_exit(void)
{
    if (nv_rs_modeset_compat_registered) {
        misc_deregister(&nv_rs_modeset_compat_misc);
        nv_rs_modeset_compat_registered = false;
    }
    misc_deregister(&nv_rs_modeset_misc);
    pr_info("nvidia_rs_modeset: unloaded\n");
}

module_init(nv_rs_modeset_init);
module_exit(nv_rs_modeset_exit);

MODULE_LICENSE("Dual MIT/GPL");
MODULE_DESCRIPTION("nvdriver clean-room Rust modeset bridge module");
MODULE_VERSION("0.1");
