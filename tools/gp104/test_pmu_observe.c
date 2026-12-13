// SPDX-License-Identifier: MIT
// The only I/O primitive provided to the production sampler is a mock read.
#include <assert.h>
#include <errno.h>
#include <stdint.h>

typedef uint32_t u32;
#define U32_MAX UINT32_MAX
struct nv_rs_pci {
    int step, fault;
    u32 value[14];
};

static const u32 order[] = {0x10a3c0, 0x10a3c4, 0x10a100, 0x10a10c, 0x10a04c,
    0x10a108, 0x10ac08, 0x21644, 0x87108, 0x100ce0,
    0x10a100, 0x10a10c, 0x10a04c, 0x10a3c0};

static int nv_rs_pci_read32(struct nv_rs_pci *lease, u32 offset, u32 *value)
{
    int step = lease->step++;

    assert(step < 14 && offset == order[step]);
    if (step == lease->fault)
        return -ENODEV;
    *value = lease->value[step];
    return 0;
}

#include "../../kernel-open/nvidia/gp104_pmu_observe.h"

static void check(int fault, int index, u32 word, int expected, int reads)
{
    struct nv_rs_pci lease = {0, fault, {0, 0x10, 0x32, 0x80, 3, 0x400e0100,
        0, 1, 0x20420100, 0x208, 0x20, 0x86, 2, 0}};
    struct nv_rs_pmu_sample sample = {0};

    lease.value[index] = word;
    assert(nv_rs_pmu_sample_once(&lease, &sample) == expected);
    assert(lease.step == reads);
    assert(sample.offset == order[reads - 1]);
    if (!expected) {
        assert(!sample.reset && sample.allowed == 0x10);
        assert(sample.cpuctl == 0x32 && sample.dmactl == 0x80 && sample.idle == 3);
        assert(sample.hwcfg == 0x400e0100 && !sample.debug && sample.nvdec == 1);
        assert(sample.sec2_hwcfg == 0x20420100 && sample.capacity == 0x208);
        assert(sample.cpuctl_end == 0x20 && sample.dmactl_end == 0x86 && sample.idle_end == 2);
    }
}

int main(void)
{
    check(-1, 0, 0, 0, 14);
    check(-1, 0, 1, -EBUSY, 1);
    check(-1, 1, 0, -EACCES, 2);
    check(-1, 13, 2, -ESTALE, 14);
    for (int i = 0; i < 14; i++) {
        check(i, 0, 0, -ENODEV, i + 1);
        check(-1, i, 0xffffffff, -EIO, i + 1);
        check(-1, i, 0xbad00001, -EIO, i + 1);
    }
    return 0;
}
