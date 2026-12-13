// SPDX-License-Identifier: MIT
// The only I/O primitive provided to the production sampler is a mock read.
#include <assert.h>
#include <errno.h>
#include <stdint.h>

typedef uint32_t u32;
#define U32_MAX UINT32_MAX
struct nv_rs_pci {
    int step, fault;
    u32 value[6];
};

static int nv_rs_pci_read32(struct nv_rs_pci *lease, u32 offset, u32 *value)
{
    static const u32 order[] = {0x10a3c0, 0x10a3c4, 0x10a100, 0x10a10c, 0x10a04c, 0x10a3c0};
    int step = lease->step++;

    assert(step < 6 && offset == order[step]);
    if (step == lease->fault)
        return -ENODEV;
    *value = lease->value[step];
    return 0;
}

#include "../../kernel-open/nvidia/gp104_pmu_observe.h"

static void check(int fault, int index, u32 word, int expected, int reads)
{
    struct nv_rs_pci lease = {0, fault, {0, 0x10, 0x32, 0x80, 3, 0}};
    struct nv_rs_pmu_sample sample = {0};

    lease.value[index] = word;
    assert(nv_rs_pmu_sample_once(&lease, &sample) == expected);
    assert(lease.step == reads);
    if (!expected) {
        assert(!sample.reset && sample.allowed == 0x10);
        assert(sample.cpuctl == 0x32 && sample.dmactl == 0x80 && sample.idle == 3);
    }
}

int main(void)
{
    check(-1, 0, 0, 0, 6);
    check(-1, 0, 1, -EBUSY, 1);
    check(-1, 1, 0, -EACCES, 2);
    check(-1, 5, 2, -ESTALE, 6);
    for (int i = 0; i < 6; i++) {
        check(i, 0, 0, -ENODEV, i + 1);
        check(-1, i, 0xffffffff, -EIO, i + 1);
        check(-1, i, 0xbad00001, -EIO, i + 1);
    }
    return 0;
}
