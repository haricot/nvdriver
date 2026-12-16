"""Compile the Linux open paths against a host-only registration fixture."""
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2] / "kernel-open"


def function(source, prefix):
    start = source.index(prefix)
    return source[start:source.index("\n}", start) + 2] + "\n"


class DisplayOwnership(unittest.TestCase):
    def test_registration_order(self):
        rm = (ROOT / "nvidia/rmapi_node.c").read_text()
        add = function(rm, "int nv_rs_rmapi_node_gpu_add_desc(")
        self.assertLess(add.index("node->owner = desc->owner"), add.index("node->live = true"))
        self.assertLess(add.index("node->read32 = desc->read32"), add.index("node->live = true"))
        self.assertLess(add.index("node->live = true"), add.index("misc_register("))
        self.assertLess(add.index("misc_register("), add.index("nv_rs_modeset_register_gpu("))
        self.assertIn("node->owner = NULL", add)
        drm = (ROOT / "nvidia-drm/nvidia_rs_drm.c").read_text()
        self.assertNotIn("pci_get_device(", function(drm, "static int __init nv_rs_drm_init("))
        register = function(drm, "static int nv_rs_drm_register_gpu(")
        self.assertNotIn("fallback_pdev", register)
        self.assertIn("ret = nv_rs_drm_remove_conflicting_fb", register)

    def test_failed_opens_do_not_map_or_publish(self):
        rm = (ROOT / "nvidia/rmapi_node.c").read_text()
        kms = (ROOT / "nvidia-modeset/nvidia_rs_modeset.c").read_text()
        code = (FIXTURE + function(rm, "static int nv_rs_rmapi_open_minor_locked(")
                + OPEN + function(kms, "static int kms_open_device(") + CHECKS)
        with tempfile.TemporaryDirectory() as work:
            exe = Path(work) / "open"
            subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Werror",
                            "-x", "c", "-", "-o", exe], input=code, text=True, check=True)
            subprocess.run([exe], check=True, timeout=5)


FIXTURE = r"""
#include <stdlib.h>
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
typedef unsigned int u32;
struct nv_rs_gpu_owner { int id; } owner;
struct pci_dev { u32 vendor; } pci = {0x10de};
struct nv_rs_rmapi_gpu_node {
    struct nv_rs_gpu_owner *owner;
    unsigned int generation, runtime_start_users;
    bool live;
    struct pci_dev *pdev;
    u32 device_id;
} node = {&owner, 1, 0, true, &pci, 0x1be0};
static int locked, starts, opened, attached, failure, caps_error, maps, published, sessions;
static bool runtime, replace;
#define mutex_lock(p) assert(locked++ == 0)
#define mutex_unlock(p) assert(--locked == 0)
#define atomic_inc(p) (++*(p))
#define atomic_dec_and_test(p) (--*(p) == 0)
#define wake_up_all(p) ((void)0)
#define nv_rs_runtime_engines() runtime
#define nv_rs_rmapi_state NULL
static int nv_rs_gpu_owner_runtime_start(struct nv_rs_gpu_owner *o) {
    assert(!locked && o == &owner && node.runtime_start_users == 1);
    starts++;
    if (replace) node.generation++;
    return failure;
}
static int nv_rs_rmapi_gpu_open(void *p, u32 minor) {
    assert(!p && minor == 1 && locked);
    opened++;
    return 0;
}
static void nv_rs_rmapi_read_attach_registers(struct nv_rs_rmapi_gpu_node *n, u32 minor) {
    assert(n == &node && locked && minor == 1);
    attached++;
}
"""

OPEN = r"""
#define NV_RS_KMS_MAX_HEADS 4
#define NV_UDISP_NVDISP_CORE_BASE 0x680000
#define kzalloc(size, flag) calloc(1, size)
#define kfree free
#define INIT_LIST_HEAD(list) ((void)0)
#define INIT_DELAYED_WORK(ptr, fn) ((void)0)
#define atomic_set(ptr, value) ((void)0)
#define nv_rs_modeset_register_irq_callback(...) 1
#define list_add_tail(...) (++published)
#define ioremap(...) (++maps, NULL)
struct caps {
    u32 gpu_id, display_present, max_heads, max_sors, max_windows;
    u32 generic_page_kind, page_kind_generation, sector_layout, bar0_phys, bar0_size;
};
struct nv_rs_kms_device {
    u32 gpu_id, num_heads;
    struct caps caps;
    int hotplug_irq_slot;
    bool rm_open;
    void *disp_bar0;
    struct { struct nv_rs_kms_device *dev; u32 head; int vblank_irq_slot; } heads[4];
};
static int nv_rs_modeset_query_gpu_caps(u32 id, struct caps *caps) {
    assert(id == 0x100);
    caps->display_present = caps->bar0_phys = 1;
    caps->bar0_size = 0x1000000;
    return caps_error;
}
static int nv_rs_modeset_open_gpu(u32 id, void *sp) {
    assert(id == 0x100 && !sp && !locked);
    locked = 1;
    int result = nv_rs_rmapi_open_minor_locked(&node, 1, true);
    assert(locked && !node.runtime_start_users);
    locked = 0;
    return result;
}
static void kms_init_rm_display_session(struct nv_rs_kms_device *d) {
    assert(d->rm_open);
    sessions++;
}
"""

CHECKS = r"""
static void refuse(int error) {
    struct nv_rs_kms_device *dev = (void *)&owner;
    assert(kms_open_device(0x100, &dev) == error && dev == NULL);
    assert(!locked && !published && !maps && !sessions && !opened && !attached);
}
int main(void) {
    struct nv_rs_kms_device *dev;
    refuse(-EOPNOTSUPP);
    runtime = true;
    refuse(-EOPNOTSUPP);
    assert(!starts);
    node.device_id = 0x1b80;
    caps_error = -ENODEV;
    refuse(-ENODEV);
    caps_error = 0;
    failure = -ETIMEDOUT;
    refuse(-ETIMEDOUT);
    failure = -EOPNOTSUPP;
    refuse(-EOPNOTSUPP);
    failure = 0;
    replace = true;
    refuse(-ENODEV);
    replace = false;
    assert(starts == 3);
    assert(!kms_open_device(0x100, &dev));
    assert(dev && dev->rm_open && starts == 4 && opened == 1 && attached == 1);
    assert(maps == 1 && published == 1 && sessions == 1);
    free(dev);
    assert(!kms_open_device(0, &dev));
    assert(dev && !dev->rm_open && starts == 4 && maps == 1 && published == 2);
    free(dev);
    return 0;
}
"""

if __name__ == "__main__":
    unittest.main()
