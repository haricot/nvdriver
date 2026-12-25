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

/* Stock divergence SD-33. The engine trial uses only the native 580 control
 * client in tools/gp104/rm_attach.py. Check the outer request before XFER
 * or any user copy, then check the exact copies used by the dispatcher.
 * The ordinary RM checks still enforce file ownership and object lifetime. */
static inline bool gp104_rm_runtime_wire(bool control, u32 escape, u32 size)
{
    if (!control)
        return false;
    switch (escape) {
    case 0xd2: return size == 72;       /* CHECK_VERSION_STR */
    case 0xc8: return size == 32 * 72;  /* CARD_INFO */
    case 0x29: return size == 16;       /* RM_FREE */
    case 0x2a: return size == 32;       /* RM_CONTROL */
    case 0x2b: return size == 48;       /* RM_ALLOC */
    default: return false;
    }
}

static inline u32 gp104_rm_word(const u8 *bytes, u32 offset)
{
    u32 value;

    memcpy(&value, bytes + offset, sizeof(value));
    return value;
}

static inline bool gp104_rm_client(u32 handle)
{
    return handle >> 20 == 0xc1d && handle != 0xc1d0f000;
}

/* The fixed handles are private to the client. Only the root varies.
 * _nv000800rm rewrites the zero root class to 0x41 after this check. */
static inline bool gp104_rm_runtime_top(u32 escape, const u8 *top)
{
    const u32 device = 0x5c100001, subdevice = 0x5c100002;
    const u32 client = gp104_rm_word(top, 0), parent = gp104_rm_word(top, 4);
    const u32 object = gp104_rm_word(top, 8), class = gp104_rm_word(top, 12);
    static const char version[64] = "580.178.04";
    u32 size;

    switch (escape) {
    case 0xd2:
        return !client && !parent && !memcmp(top + 8, version, sizeof(version));
    case 0xc8:
        return true; /* output only */
    case 0x29:
        return gp104_rm_client(client) &&
               ((!parent && object == client) ||
                (parent == client && object == device) ||
                (parent == device && object == subdevice));
    case 0x2b:
        /* No rights pointer, allocation flags or alternate wire format. */
        if (gp104_rm_word(top, 24) || gp104_rm_word(top, 28) || gp104_rm_word(top, 36))
            return false;
        size = gp104_rm_word(top, 32);
        if (!class)
            return !client && !parent && !object && !size &&
                   !gp104_rm_word(top, 16) && !gp104_rm_word(top, 20);
        if (!gp104_rm_client(client) || !(gp104_rm_word(top, 16) | gp104_rm_word(top, 20)))
            return false;
        return (class == 0x80 && parent == client && object == device && size == 56) ||
               (class == 0x2080 && parent == device && object == subdevice && size == 4);
    case 0x2a:
        /* RM_CONTROL uses the second word as the target and the third
         * as the control number. No flags, alternate pointers or nesting. */
        if (!gp104_rm_client(client) || class || !(gp104_rm_word(top, 16) | gp104_rm_word(top, 20)))
            return false;
        size = gp104_rm_word(top, 24);
        if (parent == client)
            return (object == 0x214 && size == 384) || (object == 0x201 && size == 128) ||
                   (object == 0x205 && size == 32);
        return parent == subdevice && ((object == 0x20800142 && size == 4) ||
               ((object == 0x20801701 || object == 0x20801801) && size == 16));
    default:
        return false;
    }
}

static inline bool gp104_rm_runtime_params(u32 escape, const u8 *top,
                                            const u8 *params, size_t length)
{
    if (escape == 0x2b && gp104_rm_word(top, 12) == 0x80) {
        /* Device index zero, sharing client, then fixed options including
         * VA mode at byte 48. Keep the options off the ioctl stack. */
        static const u32 options[12] = { [10] = 2 };

        return length == 56 && !gp104_rm_word(params, 0) &&
               gp104_rm_word(params, 4) == gp104_rm_word(top, 0) &&
               !memcmp(params + 8, options, sizeof(options));
    }
    if (escape == 0x2b && gp104_rm_word(top, 12) == 0x2080)
        return length == 4 && !gp104_rm_word(params, 0);
    if (escape == 0x2a)
        return length == gp104_rm_word(top, 24) &&
               (gp104_rm_word(top, 8) != 0x205 || gp104_rm_word(params, 0) == 0x100);
    return !length;
}
#endif
