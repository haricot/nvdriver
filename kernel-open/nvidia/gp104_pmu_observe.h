// SPDX-License-Identifier: MIT
#ifndef NV_RS_GP104_PMU_OBSERVE_H
#define NV_RS_GP104_PMU_OBSERVE_H

struct nv_rs_pmu_sample {
    u32 reset, allowed, cpuctl, dmactl, idle;
};

static int nv_rs_pmu_word(struct nv_rs_pci *lease, u32 offset, u32 *word)
{
    int rc = nv_rs_pci_read32(lease, offset, word);

    if (rc)
        return rc;
    if (*word == U32_MAX || (*word >> 20) == 0xbad)
        return -EIO;
    return 0;
}

static int nv_rs_pmu_sample_once(struct nv_rs_pci *lease, struct nv_rs_pmu_sample *sample)
{
    u32 after;
    int rc;

    rc = nv_rs_pmu_word(lease, 0x10a3c0, &sample->reset);
    if (rc)
        return rc;
    if (sample->reset & 1)
        return -EBUSY;
    rc = nv_rs_pmu_word(lease, 0x10a3c4, &sample->allowed);
    if (rc)
        return rc;
    if (!(sample->allowed & 0x10))
        return -EACCES;
    rc = nv_rs_pmu_word(lease, 0x10a100, &sample->cpuctl);
    if (rc)
        return rc;
    rc = nv_rs_pmu_word(lease, 0x10a10c, &sample->dmactl);
    if (rc)
        return rc;
    rc = nv_rs_pmu_word(lease, 0x10a04c, &sample->idle);
    if (rc)
        return rc;
    rc = nv_rs_pmu_word(lease, 0x10a3c0, &after);
    if (rc)
        return rc;
    return after == sample->reset ? 0 : -ESTALE;
}

#endif
