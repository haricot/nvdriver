"""Host-only RM file lifecycle. Run the kernel C code with an instrumented owner."""
from pathlib import Path
import subprocess
import tempfile
import unittest

INCLUDE = Path(__file__).resolve().parents[2] / "kernel-open/nvidia"


def function(source, prefix):
    start = source.index(prefix)
    return source[start:source.index("\n}", start) + 2] + "\n"


class RuntimeOpen(unittest.TestCase):
    def test_owner_lifetime(self):
        rm = (INCLUDE / "rmapi_node.c").read_text()
        code = (FIXTURE + function(rm, "static noinline int gp104_rm_trial_stop_locked(")
                + function(rm, "static int nv_rs_rmapi_open_minor_locked(")
                + function(rm, "static int nv_rs_rmapi_gpu_open_index(")
                + function(rm, "static int nv_rs_rmapi_release(") + CHECKS)
        with tempfile.TemporaryDirectory() as work:
            exe = Path(work) / "open"
            subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Werror",
                            "-I", str(INCLUDE), "-x", "c", "-", "-o", str(exe)],
                           input=code, text=True, check=True)
            for case in ("normal", "start-error", "open-error", "stop-error", "removed",
                         "new-owner", "remove-start", "remove-stop", "ordinary"):
                with self.subTest(case=case):
                    subprocess.run([exe, case], check=True, timeout=5)


FIXTURE = r"""
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
typedef uint8_t u8;
typedef uint32_t u32;
typedef uint64_t u64;
#include "gp104_rm_attach.h"
#define NV_RS_RMAPI_MAX_GPUS 1
#define noinline
struct nv_rs_gpu_owner { int id; } owner, replacement;
struct pci_dev { u32 vendor; } pci = {0x10de};
struct nv_rs_rmapi_gpu_node {
    struct nv_rs_gpu_owner *owner;
    unsigned int generation, runtime_start_users;
    bool live;
    struct pci_dev *pdev;
    u32 device_id, gpu_id, boot0;
    int (*read32)(void *, u64, u32 *);
    void *cookie;
} nv_rs_rmapi_gpu_nodes[] = {{&owner, 7, 0, true, &pci, 0x1be0, 0x100, 0x134000a1, NULL, NULL}};
#define gpu0 nv_rs_rmapi_gpu_nodes[0]
struct file { void *private_data; } fd;
struct inode;
struct nv_rs_rmapi_file {
    int gpu;
    unsigned int generation;
    void *control, *userd_control;
    struct nv_rs_gpu_owner *gp104_trial_owner;
};
struct nv_rs_file_map_record { void *alloc_ptr; bool is_io; };
static int locks, starts, opened, attached, released, stops;
static bool trial, gp104_rm_trial_used;
static const char *scenario;
#define test(s) (strcmp(scenario, s) == 0)
#define nv_rs_rmapi_lock_acquire() assert(locks++ == 0)
#define mutex_lock(p) assert(locks++ > 0)
#define mutex_unlock(p) assert(--locks >= 0)
#define atomic_inc(p) (++*(p))
#define atomic_dec_and_test(p) (--*(p) == 0)
#define wake_up_all(p) assert(!gpu0.runtime_start_users)
static bool nv_rs_gp104_rm_runtime(void) { return trial; }
#define nv_rs_gp104_rm_attach_check() false
#define nv_rs_runtime_engines() true
#define nv_rs_rmapi_driver_version_supported() true
#define nv_rs_rmapi_state NULL
#define nv_rs_rmapi_read_attach_registers(n, m) (++attached)
#define nv_rs_gpu_slot_is_live_gen(m, g) ((m) == 0 && gpu0.live && (g) == gpu0.generation)
#define nv_rs_rmapi_gpu_release(s, m) (++released)
#define WARN_ON(...) abort()
#define dev_info(...) abort()
#define pr_info(...) ((void)0)
#define pr_err(...) ((void)0)
#define kfree free
#define kfree_rcu(c, f) free(c)
#define nonseekable_open(inode, file) ((void)(inode), (void)(file), 0)
#define nv_rs_rmapi_close(...) assert(locks == 1)
#define list_del_init(...) ((void)0)
#define nv_rs_file_map_take(...) false
#define kvfree(p) abort()
#define nv_rs_rmapi_alloc_put(p) abort()
#define nv_rs_rmapi_dyn_bar1_release_file(c) assert(!locks)
#define nv_rs_rmapi_plat_io_release_file(f) ((void)0)
#define nv_rs_rmapi_fast_nonstall_purge_owner(...) ((void)0)
#define LIST_HEAD(p)
#define spin_lock_irqsave(p, f) ((void)sizeof(f))
#define spin_unlock_irqrestore(p, f) ((void)0)
#define list_splice_init(...) ((void)0)
#define smp_store_release(...) ((void)0)
#define list_for_each_entry_safe(n,t,p,l) for (n = t = NULL; n != t; )
#define list_del(...) ((void)0)
#define fput(...) abort()
#define nv_rs_rmapi_trim_page_pools_on_client_close() assert(!locks)
static struct nv_rs_rmapi_file *nv_rs_rmapi_context(struct file *file, int gpu) {
    assert(!file->private_data && gpu == 0);
    return calloc(1, sizeof(struct nv_rs_rmapi_file));
}
static int nv_rs_gpu_owner_runtime_start(struct nv_rs_gpu_owner *);
static int nv_rs_gpu_owner_runtime_stop(struct nv_rs_gpu_owner *);
static int nv_rs_rmapi_gpu_open(void *p, u32 minor) {
    assert(!p && minor == 0 && locks == 1);
    opened++;
    return test("open-error") ? -ENOMEM : 0;
}
"""

CHECKS = r"""
static void busy(void) {
    struct file other = {0};
    assert(!locks);
    assert(nv_rs_rmapi_gpu_open_index(0, NULL, &other) == -EBUSY);
    assert(!other.private_data && !locks);
}
static int nv_rs_gpu_owner_runtime_start(struct nv_rs_gpu_owner *o) {
    assert(!locks && o == &owner && gpu0.runtime_start_users == 1);
    starts++;
    if (trial) busy();
    if (test("remove-start")) gpu0.generation++;
    return test("start-error") ? -EIO : 0;
}
static int nv_rs_gpu_owner_runtime_stop(struct nv_rs_gpu_owner *o) {
    assert(!locks && o == &owner && gpu0.runtime_start_users == 1);
    assert(released == !test("open-error"));
    stops++;
    busy();
    if (test("remove-stop")) gpu0.generation++;
    return test("stop-error") || test("open-error") ? -EIO : 0;
}
int main(int argc, char **argv) {
    assert(argc == 2);
    scenario = argv[1];
    trial = !test("ordinary");
    if (trial) {
        nv_rs_rmapi_lock_acquire();
        assert(nv_rs_rmapi_open_minor_locked(&gpu0, 0, true, false) == -EOPNOTSUPP);
        assert(nv_rs_rmapi_open_minor_locked(&gpu0, 0, false, true) == -EOPNOTSUPP);
        mutex_unlock(NULL);
    }
    int rc = nv_rs_rmapi_gpu_open_index(0, NULL, &fd);
    assert(rc == (test("start-error") ? -EIO : test("remove-start") ? -ENODEV :
                  test("open-error") ? -ENOMEM : 0));
    if (!rc) {
        if (trial) busy();
        if (test("removed")) gpu0.generation++;
        if (test("new-owner")) gpu0.owner = &replacement;
        rc = nv_rs_rmapi_release(NULL, &fd);
        assert(rc == (test("stop-error") ? -EIO :
                      test("new-owner") || test("remove-stop") ? -ENODEV : 0));
        assert(released == !test("removed"));
    } else assert(!fd.private_data && !released);
    if (trial) busy();
    assert(!locks && !gpu0.runtime_start_users && starts == 1);
    assert(opened == !(test("start-error") || test("remove-start")));
    assert(attached == !trial);
    assert(stops == (trial && opened && !test("removed") && !test("new-owner")));
    return 0;
}
"""
