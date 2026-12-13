// SPDX-License-Identifier: MIT
#ifndef NV_RS_GP104_PMU_OBSERVE_H
#define NV_RS_GP104_PMU_OBSERVE_H

struct nv_rs_pmu_sample {
    u32 reset, allowed, cpuctl, dmactl, idle;
    u32 hwcfg, debug, nvdec, sec2_hwcfg, capacity;
    u32 cpuctl_end, dmactl_end, idle_end, offset;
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

    /* One bounded diagnostic, with the offset of the first refusal.
     * The observations around the configuration reads are not a wait. */
#define SAMPLE(field, address) do {                           \
    sample->offset = (address);                              \
    rc = nv_rs_pmu_word(lease, (address), &sample->field);   \
    if (rc) return rc;                                       \
} while (0)
    SAMPLE(reset, 0x10a3c0);
    if (sample->reset & 1)
        return -EBUSY;
    SAMPLE(allowed, 0x10a3c4);
    if (!(sample->allowed & 0x10))
        return -EACCES;
    SAMPLE(cpuctl, 0x10a100);
    SAMPLE(dmactl, 0x10a10c);
    SAMPLE(idle, 0x10a04c);
    /* Four inputs consumed by the offline GP104 five-client image writer.
     * No WPR/VPR selector transaction, DMA, reset or firmware load here. */
    SAMPLE(hwcfg, 0x10a108);
    SAMPLE(debug, 0x10ac08);
    SAMPLE(nvdec, 0x21644);
    SAMPLE(sec2_hwcfg, 0x87108);
    SAMPLE(capacity, 0x100ce0);
    SAMPLE(cpuctl_end, 0x10a100);
    SAMPLE(dmactl_end, 0x10a10c);
    SAMPLE(idle_end, 0x10a04c);
#undef SAMPLE
    sample->offset = 0x10a3c0;
    rc = nv_rs_pmu_word(lease, sample->offset, &after);
    if (rc)
        return rc;
    return after == sample->reset ? 0 : -ESTALE;
}

#endif
