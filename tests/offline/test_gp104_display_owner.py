"""Compile the Linux open paths against a host-only registration fixture."""
from pathlib import Path
import re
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
        # A placeholder can now be replaced. No registration call may pass a
        # fallback PCI owner or remove a console before live KMS setup.
        calls = re.findall(r"nv_rs_drm_register_gpu\(([^()]+)\)", drm.replace(register, ""))
        self.assertTrue(calls)
        for call in calls:
            self.assertEqual(call.split(",")[-1].strip(), "NULL")
        self.assertEqual(register.count("fallback_pdev"), 2)
        self.assertIn("if (!fallback_pdev && nv_dev->is_placeholder", register)
        order = ["ret = nv_kms.open_device(", "ret = nv_kms.get_gpu_caps(",
                 "nv_dev->pdev = pci_dev_get(to_pci_dev(parent_dev))",
                 "ret = nv_rs_setup_kms_objects(",
                 "if (nv_dev->pdev && nv_dev->caps.display_present)",
                 "ret = nv_rs_drm_remove_conflicting_fb(nv_dev->pdev)",
                 "ret = drm_dev_register("]
        positions = [register.index(step) for step in order]
        self.assertEqual(positions, sorted(positions))

    def test_failed_opens_do_not_retain_mappings_or_publish(self):
        rm = (ROOT / "nvidia/rmapi_node.c").read_text()
        kms = (ROOT / "nvidia-modeset/nvidia_rs_modeset.c").read_text()
        code = (FIXTURE + function(rm, "static int nv_rs_rmapi_open_minor_locked(")
                + OPEN + function(kms, "static void kms_map_disp_bar0(")
                + function(kms, "static int kms_open_device(") + CHECKS)
        with tempfile.TemporaryDirectory() as work:
            exe = Path(work) / "open"
            subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Werror",
                            "-I", ROOT / "nvidia", "-x", "c", "-", "-o", exe],
                           input=code, text=True, check=True)
            subprocess.run([exe], check=True, timeout=5)


FIXTURE = r"""
#include <stdlib.h>
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <string.h>
typedef unsigned char u8;
typedef unsigned int u32;
typedef unsigned long long u64;
#include "gp104_rm_attach.h"
struct nv_rs_gpu_owner { int id; } owner;
struct pci_dev { u32 vendor; } pci = {0x10de};
struct nv_rs_rmapi_gpu_node {
    struct nv_rs_gpu_owner *owner;
    unsigned int generation, runtime_start_users;
    bool live;
    struct pci_dev *pdev;
    u32 device_id, gpu_id, boot0;
    int (*read32)(void *, u64, u32 *);
    void *cookie;
} node = {&owner, 1, 0, true, &pci, 0x1be0, 0x100, 0x134000a1, NULL, NULL};
static int locked, starts, opened, attached, failure, caps_error, maps, published, sessions;
static int nv_rs_kms_open_lock, nv_rs_kms_lock, creating;
static bool runtime, replace, trial_mode, control, gp104_rm_trial_used;
#define nv_rs_rmapi_lock locked
#define mutex_lock(p) assert((*(p))++ == 0)
#define mutex_unlock(p) assert(--(*(p)) == 0)
#define nv_rs_rmapi_lock_acquire() mutex_lock(&locked)
#define nv_rs_gp104_rm_runtime() trial_mode
#define nv_rs_gp104_rm_attach_check() control
#define gp104_rm_trial_stop_locked(...) abort()
#define WARN_ON(...) abort()
#define dev_info(...) abort()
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
#define atomic64_set(ptr, value) ((void)0)
#define mutex_init(...) ((void)0)
#define mutex_destroy(...) ((void)0)
#define spin_lock_init(...) ((void)0)
#define ida_init(...) ((void)0)
#define ida_destroy(...) ((void)0)
#define kms_virtual_timer_init(...) ((void)0)
#define pr_warn(...) ((void)0)
#define virtual_heads 2
#define list_for_each_entry(it, head, member) for ((it) = NULL; (it); (it) = NULL)
#define kms_dp_adopt_retained_cleanups_locked(...) abort()
#define kms_gpu_removing_locked(id) false
#define kms_retire_retained_sessions(...) ((void)0)
#define kms_has_closing_device(id) false
#define kms_has_retiring_session(id) false
#define kms_has_retiring_session_locked(id) false
#define kms_has_unquiesced_retained_session_locked(id) false
#define kms_release_stopped_retained_sessions(id) true
#define wait_event(...) abort()
#define kms_creating_begin_locked(id) assert(nv_rs_kms_lock && !creating++)
#define kms_creating_drop() assert(creating-- == 1)
#define kms_creating_end_locked() (assert(nv_rs_kms_lock && creating-- == 1), false)
#define kms_put_device_locked(...) abort()
#define nv_rs_modeset_dma_reclaim(id) assert(opened)
#define nv_rs_modeset_register_irq_callback(...) 1
#define list_add_tail(...) (assert(nv_rs_kms_lock && !creating), ++published)
static bool map_error;
static int map_calls;
static char area, fe;
static void *ioremap(u64 base, u64 size) {
    assert(!nv_rs_kms_lock && nv_rs_kms_open_lock && creating);
    map_calls++;
    if (size == 0x60000) {
        assert(base == 1 + NV_UDISP_NVDISP_CORE_BASE && !(maps & 1));
        if (map_error) return NULL;
        maps |= 1;
        return &area;
    }
    assert(size == 0x40000 && base == 1 + 0x600000 && !(maps & 2));
    maps |= 2;
    return &fe;
}
static void iounmap(void *p) {
    int bit = p == &area ? 1 : 2;
    assert((p == &area || p == &fe) && (maps & bit));
    maps &= ~bit;
}
struct nv_rs_kms_gpu_caps {
    u32 gpu_id, display_present, max_heads, max_sors, max_windows;
    u32 generic_page_kind, page_kind_generation, sector_layout, bar0_phys, bar0_size;
};
struct nv_rs_kms_device {
    u32 gpu_id, num_heads;
    struct nv_rs_kms_gpu_caps caps;
    int hotplug_irq_slot, refcount, h_client, *session_retention;
    bool rm_open, removing, is_placeholder, core_ch_ready, hw_channels_ready, win_ready[4];
    void *disp_bar0, *disp_fe;
    struct { struct nv_rs_kms_device *dev; u32 head; int vblank_irq_slot; } heads[4];
};
static int nv_rs_modeset_query_gpu_caps(u32 id, struct nv_rs_kms_gpu_caps *caps) {
    assert(id == 0x100 && !nv_rs_kms_lock);
    if (caps_error) return caps_error;
    caps->display_present = caps->bar0_phys = 1;
    caps->bar0_size = 0x1000000;
    return 0;
}
static int nv_rs_modeset_open_gpu(u32 id, void *sp) {
    assert(id == 0x100 && !sp && !locked && maps == 3 && !nv_rs_kms_lock);
    locked = 1;
    int result = nv_rs_rmapi_open_minor_locked(&node, 1, true, false);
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
    int previous = map_calls;
    assert(kms_open_device(0x100, &dev) == error && dev == NULL);
    assert(!nv_rs_kms_open_lock && !nv_rs_kms_lock && !creating && !gp104_rm_trial_used);
    assert(map_calls == previous + 2);
    assert(!locked && !published && !maps && !sessions && !opened && !attached);
}
int main(void) {
    struct nv_rs_kms_device *dev;
    refuse(-EOPNOTSUPP);
    control = true;
    refuse(-EOPNOTSUPP);
    control = false;
    runtime = true;
    refuse(-EOPNOTSUPP);
    trial_mode = true;
    refuse(-EOPNOTSUPP);
    trial_mode = false;
    assert(!starts);
    node.device_id = 0x1b80;
    map_error = true;
    refuse(-ENODEV);
    map_error = false;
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
    assert(maps == 3 && published == 1 && sessions == 1);
    iounmap(dev->disp_bar0);
    iounmap(dev->disp_fe);
    free(dev->session_retention);
    free(dev);
    /* A failed capability query now yields a software placeholder.
     * It must never acquire a display mapping, RM client or session. */
    int previous = map_calls;
    caps_error = -ENODEV;
    assert(!kms_open_device(0x100, &dev));
    assert(dev && dev->is_placeholder && !dev->rm_open && published == 2);
    free(dev->session_retention);
    free(dev);
    caps_error = 0;
    assert(!kms_open_device(0, &dev));
    assert(dev && !dev->rm_open && starts == 4 && !maps && published == 3);
    assert(map_calls == previous && opened == 1 && attached == 1 && sessions == 1);
    assert(!nv_rs_kms_open_lock && !nv_rs_kms_lock && !creating && !locked);
    free(dev->session_retention);
    free(dev);
    return 0;
}
"""

if __name__ == "__main__":
    unittest.main()
