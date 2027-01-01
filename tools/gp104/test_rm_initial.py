"""Exercise the GP104 probe and its firmware lifetime without PCI or hardware."""
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

SOURCE = Path(__file__).resolve().parents[2] / "kernel-open/nvidia/pci_driver.c"


class InitialProbe(unittest.TestCase):
    def test_prefix_rechecks_the_posted_ticket_and_parked_window(self):
        source = SOURCE.with_name("pci_adapter.c").read_text()
        code = CONTEXT_FIXTURE
        for name in ("gp104_execution_ticket_locked", "gp104_private_preempt_done",
                     "nv_rs_pci_gp104_private_context_check"):
            match = re.search(r"^(?:static )?(?:int|bool) " + name +
                              r"\([^;{]+\)\n\{.*?^\}\n", source, re.M | re.S)
            self.assertIsNotNone(match, name)
            code += match[0]
        with tempfile.TemporaryDirectory() as work:
            exe = Path(work) / "prefix"
            subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-x", "c",
                            "-", "-o", str(exe)], input=code + CONTEXT_CHECKS, text=True, check=True)
            subprocess.run([exe], check=True)

    def test_firmware_admission_and_unwind(self):
        source = SOURCE.read_text()
        params = re.findall(r"^static bool gp104_[a-z0-9_]+;$", source, re.M)
        for flag in ("gp104_rm_reserve_compute", "gp104_rm_test_extension", "gp104_rm_hold_gr",
                     "gp104_rm_pfifo", "gp104_rm_execute", "gp104_rm_shared_ce", "gp104_rm_userd_l2",
                     "gp104_rm_resident_end", "gp104_rm_ce_copy", "gp104_rm_sm61_compute",
                     "gp104_rm_sm61_dma", "gp104_rm_context_prefix", "gp104_rm_client_gr"):
            self.assertIn(f"static bool {flag};", params)
            self.assertIn(f"module_param({flag}, bool, 0400);", source)
        admit = re.search(r"if \(gp104_rm_client_gr\)\s+error = nv_rs_gp104_client_admit\([^;]+\);"
                          r"\s+else if \(gp104_rm_initial\)\s+error = nv_rs_gp104_initial_admit\([^;]+\);",
                          source)
        self.assertIsNotNone(admit)
        self.assertIn("nv_rs_pci_open_gp104_runtime(pdev, &lease, gp104_initial_mode())", source)
        mode = re.search(r"^static unsigned int gp104_initial_mode\(void\)\n\{.*?^\}\n", source, re.M | re.S)
        self.assertIsNotNone(mode)
        code = FIXTURE + "\n".join(params) + "\n" + mode[0] + SELECTED.replace("INITIAL_ADMIT", admit[0])
        for name in ("gp104_verify_client_gr_maps", "gp104_other_parameters", "gp104_other_paths",
                     "gp104_competing_paths", "gp104_guarded_gr_owner", "nv_rs_gp104_rm_client_gr",
                     "nv_rs_gp104_rm_resident_end", "nv_rs_gp104_rm_ce_copy", "nv_rs_gp104_rm_sm61_compute",
                     "nv_rs_gp104_rm_sm61_dma", "nv_rs_gp104_rm_context_prefix",
                     "gp104_probe_with_images", "nv_rs_probe"):
            match = re.search(r"^(?:static )?(?:int|bool) " + name +
                              r"\([^;{]+\)\n\{.*?^\}\n", source, re.M | re.S)
            self.assertIsNotNone(match, name)
            code += match[0]
        with tempfile.TemporaryDirectory() as work:
            exe = Path(work) / "probe"
            for flags in ([], ["-DNV_RS_PCI_TEST_EDU"]):
                with self.subTest(flags=flags):
                    subprocess.run(["cc", "-std=c11", "-Wall", "-Werror", *flags, "-x", "c",
                                    "-", "-o", str(exe)], input=code + CHECKS, text=True, check=True)
                    subprocess.run([exe], capture_output=True, check=True)


CONTEXT_FIXTURE = r"""
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
typedef uint32_t u32;
#define U32_MAX UINT32_MAX
struct nv_rs_pci {
    bool access, gp104_runtime, gp104_execute, gp104_runtime_published;
    bool gp104_context_prefix, gp104_dma_allowed, gp104_shared_active;
    bool gp104_dma_allocated, dma_module_pin, gp104_dma_master_used, gp104_dma_master_active;
    void *gp104_dma_context, *gp104_dma_domain, *gp104_dma_cpu[3];
    uint64_t gp104_ticket, gp104_put_ticket, gp104_put_confirmed, gp104_dma_addr[3];
    unsigned char *bar0;
    unsigned int length;
};
static u32 regs[0x800008 / 4];
static int samples, failed_boundary, preempt_reads;
static bool strict = true, late_preemption;
static bool mutex_trylock(bool *lock) {
    if (*lock) return false;
    *lock = true;
    return true;
}
static void mutex_unlock(bool *lock) { assert(*lock); *lock = false; }
static int gp104_compute_boundary_locked(struct nv_rs_pci *p) {
    assert(p->access);
    return ++samples == failed_boundary ? -EIO : 0;
}
static bool gp104_dma_strict(struct nv_rs_pci *p) { assert(p->access); return strict; }
static u32 readl(const unsigned char *addr) {
    assert(samples == 1);
    if (addr == (unsigned char *)regs + 0x2634 && ++preempt_reads == 2 && late_preemption)
        return 0x00100000;
    return *(const u32 *)addr;
}
"""

CONTEXT_CHECKS = r"""
static void expect(struct nv_rs_pci p, int rc) {
    samples = preempt_reads = 0;
    bool locked = p.access;
    assert(nv_rs_pci_gp104_private_context_check(&p) == rc && p.access == locked);
    if (!rc) assert(samples == 2 && preempt_reads == 2);
}
int main(void) {
    struct nv_rs_pci p = {
        .gp104_ticket = 7, .gp104_put_confirmed = 7, .gp104_runtime = true,
        .gp104_execute = true, .gp104_runtime_published = true, .gp104_context_prefix = true,
        .gp104_dma_allowed = true, .gp104_shared_active = true, .gp104_dma_context = &p,
        .gp104_dma_allocated = true, .dma_module_pin = true, .gp104_dma_master_used = true,
        .gp104_dma_master_active = true, .gp104_dma_domain = &p, .gp104_dma_cpu = {&p},
        .gp104_dma_addr = {0x20001000}, .length = sizeof(regs), .bar0 = (unsigned char *)regs
    };
    regs[0x2630 / 4] = 0x7f;
    regs[0x200 / 4] = 0x400071e1;
    regs[0x2254 / 4] = 0x10000200;
    regs[0x100c10 / 4] = 0x200010;
    assert(nv_rs_pci_gp104_private_context_check(NULL) == -EINVAL);
    expect(p, 0);
    regs[0x2634 / 4] = 0x01000000;
    expect(p, 0);
#define FAIL(field, value, rc) do { struct nv_rs_pci bad = p; bad.field = value; expect(bad, rc); } while (0)
    FAIL(access, true, -EBUSY);
    FAIL(gp104_context_prefix, false, -EACCES);
    FAIL(gp104_put_confirmed, 6, -EACCES);
    FAIL(gp104_put_ticket, 7, -EACCES);
    FAIL(gp104_runtime_published, false, -EACCES);
    FAIL(gp104_dma_master_active, false, -EACCES);
    FAIL(gp104_dma_master_used, false, -EACCES);
    FAIL(gp104_dma_allowed, false, -EACCES);
    FAIL(gp104_shared_active, false, -EACCES);
    FAIL(gp104_dma_context, NULL, -EACCES);
    FAIL(gp104_dma_allocated, false, -EACCES);
    FAIL(dma_module_pin, false, -EACCES);
    FAIL(length, sizeof(regs) - 1, -ESTALE);
    FAIL(gp104_dma_domain, NULL, -ESTALE);
    FAIL(gp104_dma_cpu[0], NULL, -ESTALE);
    FAIL(gp104_dma_addr[0], 0x20001001, -ESTALE);
    FAIL(gp104_dma_addr[0], 0x120001000ULL, -ESTALE);
    strict = false;
    expect(p, -ESTALE);
    strict = true;
    late_preemption = true;
    expect(p, -ESTALE);
    late_preemption = false;
    unsigned int offsets[] = {0x2634, 0x2630, 0x2284, 0x200, 0x2254, 0x800000, 0x800004, 0x100c10};
    for (unsigned int i = 0; i < sizeof(offsets) / sizeof(*offsets); i++) {
        regs[offsets[i] / 4] ^= 1;
        expect(p, -ESTALE);
        regs[offsets[i] / 4] ^= 1;
    }
    for (failed_boundary = 1; failed_boundary <= 2; failed_boundary++)
        expect(p, -EIO);
}
"""

FIXTURE = r"""

#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
typedef uint8_t u8;
typedef uint32_t u32;
#define IS_REACHABLE(x) 1
#define NV_RS_RETAINED_AVAILABLE 1
#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))
#define IS_ALIGNED(p, n) (!((p) % (n)))
#define SHA256_DIGEST_SIZE 32
#define NV_RS_PM_QUARANTINE_NONE 0
#define GP104_ACR_FW_COUNT 15
#define GP104_GR_GOLDEN_COUNT 3
#define GP104_GR_SHADOW_BYTES 10
#define GFP_KERNEL 0
#define PCI_D0 0
#define READ_ONCE(v) (v)
#define kvzalloc(a, b) NULL
struct pci_dev {
    int dev, current_state;
};
struct pci_device_id {
    int dummy;
};
struct firmware {
    const u8 *data;
    size_t size;
};
static const u8 images[] = {1, 2, 3};
static const u32 maps[0x40000];
static struct firmware f[] = {{images, 1}, {images+1, 1}, {images+2, 1},
                              {(const u8 *)maps, sizeof(maps)}};
static int requested, released, stage, pins, failure, called, with_images;
static int dispatched, dispatch_error;
static bool setup, runtime, engines, protection, rebar;
static const char *pci_target = "0000:01:00.0";
struct gp104_images {
    const struct firmware *hs, *ls, *scrubber, *acr[15], *gr_nonctx, *gr_golden[3];
    const struct firmware *client_gr_maps;
    void *shadow;
};
static struct {
    const char *path;
} gp104_gr_golden_specs[3], gp104_gr_nonctx_spec, gp104_acr_specs[15];
static const char *pci_name(struct pci_dev *p) {
    (void)p;
    return "0000:01:00.0";
}
static int nv_rs_pci_target_matches(const char *t, const char *b) {
    return !strcmp(t, b) || !strcmp(t, "*");
}
static int nv_rs_probe_admitted(struct pci_dev *p) {
    (void)p;
    return 0;
}
static bool nv_rs_gp104_rm_attach_check(void) { return setup; }
static bool nv_rs_gp104_rm_runtime(void) { return runtime; }
static bool nv_rs_runtime_engines(void) { return engines; }
static bool nv_rs_gp104_protection_diagnostic(void) { return protection; }
#define nv_rs_live_pci_irq() 0
#define nv_rs_gp104_cold_topology() 0
#define nv_rs_pascal_cold_post_unverified() 0
#define nv_rs_hardware_inventory() 0
#define nv_rs_bringup_level() 0
#define nv_rs_bringup_bar1() 0
#define nv_rs_gpu_pm_quarantine_state(x) 0
#define nv_rs_pci_gp104_handoff_allowed(x) (!rebar)
#define gp104_dispatch(x) (++dispatched, dispatch_error)
#ifndef NV_RS_PCI_TEST_EDU
/* Mock only the kernel hash primitive. Exercise the driver's actual hash
 * ordering, exact size, early rejection and synchronous firmware lifetime. */
static void sha256(const u8 *data, size_t n, u8 *digest) {
    const char *digests[] = {
        "79f7a7145489f7d5a709e605d9f8296b44274b943b0a3b7ad5bb961e049382e7",
        "5e59a164580330efd55b8b8f49fad9c8b33b83e927d918c4d8c35e4724398b29",
    };
    assert(!pins && !released && !called && requested == 4);
    assert(stage == 2 || stage == 3);
    int half = stage++ - 2;
    assert(n == 0x80000 && data == (const u8 *)maps + n * half);
    for (unsigned i = 0; i < SHA256_DIGEST_SIZE; ++i)
        assert(sscanf(digests[half] + 2*i, "%2hhx", digest+i) == 1);
    if (failure == 10 + half)
        digest[31] ^= 1;
}
static bool gp104_blocked;
#define nv_rs_pci_resizable_bar_enabled() rebar
static void *gp104_pending;
static int gp104_loan_lock, loan_checks;
#define mutex_lock(lock) do { assert(!*(lock)); *(lock) = 1; loan_checks++; } while (0)
#define mutex_unlock(lock) do { assert(*(lock)); *(lock) = 0; } while (0)
#endif
static int request_firmware_direct(const struct firmware **out, const char *name, int *dev) {
    (void)dev;
#ifndef NV_RS_PCI_TEST_EDU
    assert(!gp104_loan_lock);
#endif
    int n = requested++;
    assert(n < 4);
    assert(!strcmp(name, ((const char *[]){"nvidia-rs/580.178.04/gp104-nvdec-prod.bin",
                                           "nvidia-rs/580.178.04/gp104-lsfm.bin",
                                           "nvidia/gp104/nvdec/scrubber.bin",
                                           "nvidia-rs/580.178.04/gp104-client-gr-maps.bin"})[n]));
    if (failure == (n == 3 ? 8 : n + 1))
        return -ENOENT;
    assert(n != 2 || stage == 1);
    if (n == 3) {
        assert(stage == 2 && !pins);
        f[n].size = sizeof(maps) - (failure == 9) + (failure == 13);
        f[n].data = (const u8 *)maps + (failure == 12);
        if (failure == 14) f[n].data = NULL;
    }
    *out = &f[n];
    return 0;
}
static void release_firmware(const struct firmware *ptr) {
    if (ptr) {
        int bit = 1 << (ptr - f + 1);
        assert(!(released & bit));
        released |= bit;
    }
}
static int gp104_nvdec_image(const struct gp104_images *fw) {
    assert(fw->hs == &f[0] && fw->ls == &f[1]);
    stage = 1;
    return failure == 4 ? -EBADMSG : 0;
}
static int gp104_scrubber_image(const struct firmware *fw) {
    assert(fw == &f[2]);
    stage = 2;
    return failure == 5 ? -EBADMSG : 0;
}
#define gp104_verify_acr_fw(a) (-99)
#define gp104_verify_gr_nonctx(a) (-99)
#define gp104_verify_gr_golden(a) (-99)
#define gp104_release_acr_fw(a) ((void)0)
#define pm_runtime_get_noresume(a) (++pins)
#define pm_runtime_put_noidle(a) (--pins)
#define pm_runtime_active(a) (failure != 6)
#define pci_channel_offline(a) 0
"""

SELECTED = r"""
static int nv_rs_gp104_client_admit(struct pci_dev *p, void *lease, const u8 *ls, const u8 *scrubber,
                                    const u32 *pair) {
    assert(p && lease && ls == f[1].data && scrubber == f[2].data);
    assert(gp104_initial_mode() == 133 && !released && pins == 1 && stage == 4 && pair == maps);
    return failure == 7 ? -EIO : 0;
}
static int nv_rs_gp104_initial_admit(struct pci_dev *p, void *lease, const u8 *ls, const u8 *scrubber,
                                     unsigned int initial_mode) {
    assert(p && lease && ls == f[1].data && scrubber == f[2].data && !gp104_rm_client_gr);
    assert(gp104_rm_execute == gp104_rm_shared_ce);
    assert(gp104_rm_execute == gp104_rm_userd_l2);
    assert(initial_mode == (gp104_rm_context_prefix ? 125u : gp104_rm_sm61_dma ? 61u :
                            gp104_rm_execute ? 29u : gp104_rm_pfifo ? 13u :
                            gp104_rm_hold_gr ? 5u : gp104_rm_test_extension ? 3u :
                            gp104_rm_reserve_compute ? 1u : 0u));
    return failure == 7 ? -EIO : 0;
}
static int nv_rs_probe_selected(struct pci_dev *p, struct gp104_images *fw) {
    struct pci_dev *pdev = p;
    void *lease = p;
    int error = 0;
    called++;
    with_images = !!fw;
    if (fw) {
        assert(!released && pins == 1 && stage == (gp104_rm_client_gr ? 4 : 2) && fw->ls == &f[1] &&
               fw->scrubber == &f[2]);
    }
    if (gp104_rm_initial) {
        INITIAL_ADMIT
    }
    return error;
}
"""

CHECKS = r"""

int main(void) {
    struct pci_dev p = {0};
    assert(!gp104_rm_reserve_compute && !gp104_rm_test_extension && !gp104_rm_hold_gr &&
           !gp104_rm_pfifo && !gp104_rm_execute && !gp104_rm_shared_ce && !gp104_rm_userd_l2);
    assert(!gp104_competing_paths(&p));
    assert(!gp104_rm_resident_end && !nv_rs_gp104_rm_resident_end());
    assert(!gp104_rm_ce_copy && !nv_rs_gp104_rm_ce_copy());
    assert(!gp104_rm_sm61_compute && !nv_rs_gp104_rm_sm61_compute());
    assert(!gp104_rm_sm61_dma && !nv_rs_gp104_rm_sm61_dma());
    assert(!gp104_rm_context_prefix && !nv_rs_gp104_rm_context_prefix());
    assert(!gp104_rm_client_gr && !nv_rs_gp104_rm_client_gr());
    gp104_rm_client_gr = true;
    assert(gp104_competing_paths(&p) && !nv_rs_gp104_rm_client_gr());
    assert(nv_rs_probe(&p, NULL) == -EINVAL && !requested && !called && !dispatched);
    gp104_rm_client_gr = false;
    gp104_rm_context_prefix = true;
    assert(gp104_competing_paths(&p) && !nv_rs_gp104_rm_context_prefix());
    assert(nv_rs_probe(&p, NULL) == -EINVAL && !requested && !called && !dispatched);
    gp104_rm_context_prefix = false;
    gp104_rm_ce_copy = true;
    assert(gp104_competing_paths(&p) && !nv_rs_gp104_rm_ce_copy());
    assert(nv_rs_probe(&p, NULL) == -EINVAL && !requested && !called && !dispatched);
    gp104_rm_ce_copy = false;
    gp104_rm_sm61_compute = true;
    assert(gp104_competing_paths(&p) && !nv_rs_gp104_rm_sm61_compute());
    assert(nv_rs_probe(&p, NULL) == -EINVAL && !requested && !called && !dispatched);
    gp104_rm_sm61_compute = false;
    gp104_rm_sm61_dma = true;
    assert(gp104_competing_paths(&p) && !nv_rs_gp104_rm_sm61_dma());
    assert(nv_rs_probe(&p, NULL) == -EINVAL && !requested && !called && !dispatched);
    gp104_rm_sm61_dma = false;
    gp104_rm_resident_end = true;
    assert(gp104_competing_paths(&p) && !nv_rs_gp104_rm_resident_end());
    assert(nv_rs_probe(&p, NULL) == -EINVAL && !requested && !called && !dispatched);
    gp104_rm_resident_end = false;
    gp104_rm_hold_gr = true;
    assert(gp104_competing_paths(&p));
    gp104_rm_hold_gr = false;
    gp104_rm_pfifo = true;
    assert(gp104_competing_paths(&p));
    gp104_rm_pfifo = false;
    gp104_rm_execute = true;
    assert(gp104_competing_paths(&p));
    gp104_rm_execute = false;
    gp104_rm_shared_ce = true;
    assert(gp104_competing_paths(&p));
    gp104_rm_shared_ce = false;
    gp104_rm_userd_l2 = true;
    assert(gp104_competing_paths(&p));
    gp104_rm_userd_l2 = false;
#ifdef NV_RS_PCI_TEST_EDU
    (void)gp104_other_paths;
    (void)dispatch_error;
    for (unsigned mode = 1; mode < 8192; mode++) {
        gp104_rm_reserve_compute = !!(mode & 1);
        gp104_rm_test_extension = !!(mode & 2);
        gp104_rm_hold_gr = !!(mode & 4);
        gp104_rm_pfifo = !!(mode & 8);
        gp104_rm_execute = !!(mode & 16);
        gp104_rm_shared_ce = !!(mode & 32);
        gp104_rm_userd_l2 = !!(mode & 64);
        gp104_rm_resident_end = !!(mode & 128);
        gp104_rm_ce_copy = !!(mode & 256);
        gp104_rm_sm61_compute = !!(mode & 512);
        gp104_rm_sm61_dma = !!(mode & 1024);
        gp104_rm_context_prefix = !!(mode & 2048);
        gp104_rm_client_gr = !!(mode & 4096);
        gp104_rm_initial = runtime = engines = gp104_display_handoff = gp104_nvdec_scrub = false;
        assert(nv_rs_probe(&p, NULL) == -EINVAL);
        gp104_rm_initial = runtime = engines = gp104_display_handoff = gp104_nvdec_scrub = true;
        assert(!nv_rs_gp104_rm_resident_end());
        assert(!nv_rs_gp104_rm_ce_copy());
        assert(!nv_rs_gp104_rm_sm61_compute());
        assert(!nv_rs_gp104_rm_sm61_dma());
        assert(!nv_rs_gp104_rm_context_prefix());
        assert(!nv_rs_gp104_rm_client_gr());
        assert(nv_rs_probe(&p, NULL) == -EINVAL);
    }
    assert(!dispatched && !called && !requested && !pins);
#else
    int n = 0;
    const unsigned execute = 15 | 64 | 512 | 1024 | 2048 | 4096 | 8192;
    const unsigned resident = execute | 16384;
    const unsigned ce_copy = resident | 32768;
    const unsigned sm61_mode = resident | 65536;
    const unsigned dma_mode = resident | 131072;
    const unsigned context_mode = dma_mode | 262144;
    const unsigned client_mode = 15 | 64 | 512 | 524288;
    for (unsigned i = 0; i < 1048576; i++) {
        gp104_rm_initial = !(i & 256);
        gp104_rm_reserve_compute = !!(i & 64);
        gp104_rm_test_extension = !!(i & 128);
        gp104_rm_hold_gr = !!(i & 512);
        gp104_rm_pfifo = !!(i & 1024);
        gp104_rm_execute = !!(i & 2048);
        gp104_rm_shared_ce = !!(i & 4096);
        gp104_rm_userd_l2 = !!(i & 8192);
        gp104_rm_resident_end = !!(i & 16384);
        gp104_rm_ce_copy = !!(i & 32768);
        gp104_rm_sm61_compute = !!(i & 65536);
        gp104_rm_sm61_dma = !!(i & 131072);
        gp104_rm_context_prefix = !!(i & 262144);
        gp104_rm_client_gr = !!(i & 524288);
        if (!gp104_rm_initial && !gp104_rm_reserve_compute && !gp104_rm_test_extension &&
            !gp104_rm_hold_gr && !gp104_rm_pfifo && !gp104_rm_execute && !gp104_rm_shared_ce &&
            !gp104_rm_userd_l2 && !gp104_rm_resident_end && !gp104_rm_ce_copy &&
            !gp104_rm_sm61_compute && !gp104_rm_sm61_dma && !gp104_rm_context_prefix && !gp104_rm_client_gr)
            continue;  /* Ordinary transfer, attach and lab controls follow. */
        runtime = !!(i & 1);
        gp104_nvdec_scrub = !!(i & 2);
        engines = !!(i & 4);
        gp104_display_handoff = !!(i & 8);
        setup = !!(i & 16);
        gp104_nvdec_qualify = !!(i & 32);
        const unsigned base = i & ~262144u;
        bool valid_res = (base & resident) == resident && (base & ~(ce_copy | sm61_mode | dma_mode)) == 0;
        assert(nv_rs_gp104_rm_resident_end() == valid_res);
        assert(nv_rs_gp104_rm_ce_copy() == (base == ce_copy));
        assert(nv_rs_gp104_rm_sm61_compute() == (base == sm61_mode));
        assert(nv_rs_gp104_rm_sm61_dma() == (base == dma_mode));
        assert(nv_rs_gp104_rm_context_prefix() == (i == context_mode));
        assert(nv_rs_gp104_rm_client_gr() == (i == client_mode));
        loan_checks = dispatched = requested = called = released = stage = 0;
        int rc = nv_rs_probe(&p, NULL);
        if (i == client_mode) {
            assert(!rc && called == 1 && with_images && requested == 4 && released == 30);
            assert(!dispatched && loan_checks == 1);
        } else if (i == 15 || i == (15 | 64) || i == (15 | 64 | 128) ||
            i == (15 | 64 | 512) || i == (15 | 64 | 512 | 1024) ||
            i == execute || i == resident || i == ce_copy || i == sm61_mode ||
            i == dma_mode || i == context_mode) {
            bool exclusive = gp104_rm_test_extension || gp104_rm_hold_gr;
            assert(!rc && called == 1 && with_images && requested == 3 && released == 14);
            assert(dispatched == !exclusive && loan_checks == exclusive);
        } else {
            assert(rc == -EINVAL && !dispatched && !loan_checks && !called && !requested && !released);
        }
        assert(!pins && !gp104_loan_lock);
        n++;
    }
    gp104_rm_initial = runtime = engines = gp104_display_handoff = gp104_nvdec_scrub = true;
    gp104_rm_reserve_compute = true;
    setup = gp104_nvdec_qualify = false;
    bool *conflicts[] = {&gp104_vram_check, &gp104_residency_check, &gp104_golden_check,
                         &gp104_dma_observe, &gp104_schedule_window, &protection, &rebar};
    /* Test vector markers only. The PCI ticket carries mode 29, 61 or 125. */
    const unsigned deferred = 32;
    const unsigned copy_mode = 64;
    const unsigned sm61_bit = 128;
    const unsigned dma_bit = 256;
    const unsigned prefix_bit = 512;
    const unsigned client_bit = 1024;
    const unsigned valid_modes[] = {
        0, 1, 3, 5, 13, 29, 29 | deferred, 29 | deferred | copy_mode, 29 | deferred | sm61_bit,
        29 | deferred | dma_bit, 29 | deferred | dma_bit | prefix_bit, 5 | client_bit
    };
    for (unsigned j = 2; j < sizeof(valid_modes) / sizeof(*valid_modes); j++) {
        unsigned mode = valid_modes[j];
        gp104_rm_client_gr = !!(mode & client_bit);
        gp104_rm_context_prefix = !!(mode & prefix_bit);
        gp104_rm_sm61_dma = !!(mode & dma_bit);
        gp104_rm_sm61_compute = !!(mode & sm61_bit);
        gp104_rm_ce_copy = !!(mode & copy_mode);
        gp104_rm_resident_end = !!(mode & deferred);
        gp104_rm_test_extension = !!(mode & 2);
        gp104_rm_hold_gr = !!(mode & 4);
        gp104_rm_pfifo = !!(mode & 8);
        gp104_rm_userd_l2 = gp104_rm_shared_ce = gp104_rm_execute = !!(mode & 16);
        assert(gp104_initial_mode() == ((mode & client_bit) ? 133u : (mode & prefix_bit) ? 125u :
                                        (mode & dma_bit) ? 61u : (mode & 31u)));
        loan_checks = 0;
        for (unsigned i = 0; i < sizeof(conflicts) / sizeof(*conflicts); i++) {
            *conflicts[i] = true;
            assert(!nv_rs_gp104_rm_client_gr());
            assert(!nv_rs_gp104_rm_resident_end());
            assert(!nv_rs_gp104_rm_ce_copy());
            assert(!nv_rs_gp104_rm_sm61_dma());
            assert(nv_rs_probe(&p, NULL) == -EINVAL && !dispatched && !loan_checks && !called && !requested);
            *conflicts[i] = false;
        }
        pci_target = "*";
        assert(!nv_rs_gp104_rm_client_gr());
        assert(!nv_rs_gp104_rm_resident_end());
        assert(!nv_rs_gp104_rm_ce_copy());
        assert(!nv_rs_gp104_rm_sm61_dma());
        assert(nv_rs_probe(&p, NULL) == -EINVAL && !dispatched && !called && !requested);
        pci_target = pci_name(&p);
        gp104_pending = &p;
        assert(nv_rs_probe(&p, NULL) == -EBUSY && !dispatched && !called && !requested);
        gp104_pending = NULL;
        gp104_blocked = true;
        assert(nv_rs_probe(&p, NULL) == -EBUSY && !dispatched && !called && !requested);
        assert(loan_checks == 2 && !gp104_loan_lock);
        gp104_blocked = false;
    }
    gp104_rm_context_prefix = gp104_rm_sm61_dma = gp104_rm_sm61_compute = gp104_rm_ce_copy = gp104_rm_resident_end = gp104_rm_test_extension = gp104_rm_hold_gr = gp104_rm_pfifo =
        gp104_rm_execute = gp104_rm_shared_ce = gp104_rm_userd_l2 = false;
    gp104_rm_client_gr = false;
    dispatch_error = -EBUSY;
    assert(nv_rs_probe(&p, NULL) == -EBUSY && dispatched == 1 && !called && !requested);
    dispatch_error = 0;
    for (unsigned j = 0; j < sizeof(valid_modes) / sizeof(*valid_modes); j++) {
        unsigned mode = valid_modes[j];
        gp104_rm_client_gr = !!(mode & client_bit);
        gp104_rm_context_prefix = !!(mode & prefix_bit);
        gp104_rm_sm61_dma = !!(mode & dma_bit);
        gp104_rm_sm61_compute = !!(mode & sm61_bit);
        gp104_rm_ce_copy = !!(mode & copy_mode);
        gp104_rm_resident_end = !!(mode & deferred);
        gp104_rm_reserve_compute = !!(mode & 1);
        gp104_rm_test_extension = !!(mode & 2);
        gp104_rm_hold_gr = !!(mode & 4);
        gp104_rm_pfifo = !!(mode & 8);
        gp104_rm_userd_l2 = gp104_rm_shared_ce = gp104_rm_execute = !!(mode & 16);
        for (failure = 1; failure <= (gp104_rm_client_gr ? 14 : 7); failure++) {
            dispatched = requested = called = released = stage = 0;
            int rc = nv_rs_probe(&p, NULL);
            assert(rc < 0 && !pins && called == (failure == 7));
            assert(dispatched == !(gp104_rm_test_extension || gp104_rm_hold_gr) && !gp104_loan_lock);
            if (gp104_rm_client_gr && failure >= 6) {
                assert(requested == 4 && released == (failure == 8 ? 14 : 30));
                if (failure == 8) assert(rc == -ENOENT);
                if (failure == 10 || failure == 11)
                    assert(rc == -EKEYREJECTED && stage == failure - 7);
                if (failure == 9 || failure >= 12) assert(rc == -EBADMSG && stage == 2);
            } else {
                assert(released == ((int[]){0, 0, 2, 6, 6, 14, 14, 14})[failure]);
            }
            n++;
        }
    }
    gp104_rm_client_gr = false;
    failure = 0;
    requested = called = released = stage = 0;
    gp104_rm_context_prefix = gp104_rm_sm61_dma = gp104_rm_sm61_compute = gp104_rm_ce_copy = gp104_rm_resident_end = gp104_rm_userd_l2 = gp104_rm_shared_ce = gp104_rm_execute = gp104_rm_pfifo =
        gp104_rm_hold_gr = gp104_rm_test_extension = gp104_rm_reserve_compute = false;
    gp104_rm_initial = false;
    assert(nv_rs_probe(&p, NULL) == -EINVAL && !called && !requested);
    gp104_nvdec_scrub = false;
    assert(nv_rs_probe(&p, NULL) == 0 && called == 1 && !with_images && !requested);
    runtime = engines = gp104_display_handoff = false;
    setup = true;
    assert(nv_rs_probe(&p, NULL) == 0 && called == 2 && !with_images && !requested);
    gp104_nvdec_scrub = true;
    assert(nv_rs_probe(&p, NULL) == -EINVAL && called == 2 && !requested);
    setup = false;
    gp104_display_handoff = gp104_dma_observe = gp104_retained_console =
        gp104_schedule_window = true;
    gp104_nvdec_observe = gp104_nvdec_capacity = gp104_nvdec_qualify = true;
    assert(nv_rs_probe(&p, NULL) == 0 && called == 3 && with_images && requested == 3 &&
           released == 14 && !pins);
    printf("host-only admission: %d initial cases and 5 transfer/attach/lab controls PASS\n",
           n);
#endif
}
"""
