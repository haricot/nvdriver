/* SPDX-License-Identifier: MIT */
#ifndef NV_RS_GP104_RM_ATTACH_H
#define NV_RS_GP104_RM_ATTACH_H

/* The boot and capacity samples already used by gp104_pmu_observe on
 * this board. A successful read alone is insufficient to identify it. */
struct gp104_rm_sample {
    u32 boot0, boot42, capacity;
};

static inline int gp104_rm_sample_bar0(int (*read32)(void *, u64, u32 *),
                                       void *cookie, struct gp104_rm_sample *s)
{
    int rc;

    if (!cookie || !read32)
        return -ENODEV;
    rc = read32(cookie, 0, &s->boot0);
    if (rc || s->boot0 != 0x134000a1)
        return rc ? rc : -ENODEV;
    rc = read32(cookie, 0xa00, &s->boot42);
    if (rc || s->boot42 != 0x134a1000)
        return rc ? rc : -ENODEV;
    rc = read32(cookie, 0x100ce0, &s->capacity);
    if (rc || s->capacity != 0x208)
        return rc ? rc : -ENODEV;
    return 0;
}
#endif
