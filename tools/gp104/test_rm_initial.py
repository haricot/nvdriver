"""Exercise the GP104 probe and its firmware lifetime without PCI or hardware."""
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

SOURCE = Path(__file__).resolve().parents[2] / "kernel-open/nvidia/pci_driver.c"


class InitialProbe(unittest.TestCase):
    def test_firmware_admission_and_unwind(self):
        source = SOURCE.read_text()
        params = re.findall(r"^static bool gp104_[a-z_]+;$", source, re.M)
        code = FIXTURE + "\n".join(params) + "\n"
        for name in ("gp104_other_paths", "gp104_probe_with_images", "nv_rs_probe"):
            match = re.search(r"^static (?:int|bool) " + name +
                              r"\([^;{]+\)\n\{.*?^\}\n", source, re.M | re.S)
            self.assertIsNotNone(match, name)
            code += match[0]
        with tempfile.TemporaryDirectory() as work:
            exe = Path(work) / "probe"
            subprocess.run(["cc", "-std=c11", "-Wall", "-Werror", "-x", "c",
                            "-", "-o", str(exe)], input=code + CHECKS, text=True, check=True)
            subprocess.run([exe], capture_output=True, check=True)


FIXTURE = r"""

#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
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
    int id;
};
static const struct firmware f[] = {{1}, {2}, {3}};
static int requested, released, stage, pins, failure, called, with_images;
static bool setup, runtime, engines, protection;
static const char *pci_target = "0000:01:00.0";
struct gp104_images {
    const struct firmware *hs, *ls, *scrubber, *acr[15], *gr_nonctx, *gr_golden[3];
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
#define nv_rs_pci_gp104_handoff_allowed(x) 1
#define gp104_dispatch(x) 0
static int request_firmware_direct(const struct firmware **out, const char *name, int *dev) {
    (void)dev;
    int n = requested++;
    assert(n < 3);
    assert(!strcmp(name, ((const char *[]){"nvidia-rs/580.178.04/gp104-nvdec-prod.bin",
                                           "nvidia-rs/580.178.04/gp104-lsfm.bin",
                                           "nvidia/gp104/nvdec/scrubber.bin"})[n]));
    if (failure == n + 1)
        return -ENOENT;
    assert(n != 2 || stage == 1);
    *out = &f[n];
    return 0;
}
static void release_firmware(const struct firmware *ptr) {
    if (ptr) {
        assert(!(released & (1 << ptr->id)));
        released |= 1 << ptr->id;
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
static int nv_rs_probe_selected(struct pci_dev *p, struct gp104_images *fw) {
    (void)p;
    called++;
    with_images = !!fw;
    if (fw) {
        assert(!released && pins == 1 && stage == 2 && fw->ls == &f[1] &&
               fw->scrubber == &f[2]);
    }
    return failure == 7 ? -EIO : 0;
}
"""

CHECKS = r"""

int main(void) {
    struct pci_dev p = {0};
    int n = 0;
    for (unsigned i = 0; i < 64; i++) {
        gp104_rm_initial = true;
        runtime = !!(i & 1);
        gp104_nvdec_scrub = !!(i & 2);
        engines = !!(i & 4);
        gp104_display_handoff = !!(i & 8);
        setup = !!(i & 16);
        gp104_nvdec_qualify = !!(i & 32);
        requested = called = released = stage = 0;
        int rc = nv_rs_probe(&p, NULL);
        if (i == 15) {
            assert(!rc && called == 1 && with_images && requested == 3 && released == 14);
        } else {
            assert(rc < 0 && !called && !requested && !released);
        }
        assert(!pins);
        n++;
    }
    runtime = engines = gp104_display_handoff = gp104_nvdec_scrub = true;
    setup = gp104_nvdec_qualify = false;
    for (failure = 1; failure <= 7; failure++) {
        requested = called = released = stage = 0;
        int rc = nv_rs_probe(&p, NULL);
        assert(rc < 0 && !pins && called == (failure == 7));
        assert(released == ((int[]){0, 0, 2, 6, 6, 14, 14, 14})[failure]);
        n++;
    }
    failure = 0;
    requested = called = released = stage = 0;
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
}
"""
