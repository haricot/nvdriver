/* SPDX-License-Identifier: MIT */
#ifndef NV_RS_GP104_RETAINED_H
#define NV_RS_GP104_RETAINED_H
/* One private probe, on the inherited Linux framebuffer only. No modeset,
 * PRAMIN, GPU address translation, device node or DMA buffer. */
#include <linux/io.h>
#include <linux/vmalloc.h>
struct nv_rs_retained;
extern int nv_rs_gp104_signal(struct nv_rs_pci *lease);
extern int nv_rs_gp104_roundtrip(struct nv_rs_pci *lease, struct nv_rs_retained *owner,
                                 u32 *saved, u32 *live, u64 bytes);
int nv_rs_gp104_screen_io(struct nv_rs_retained *owner, u32 op, u32 *pixels, u64 bytes);

#if defined(NV_RS_HAVE_SYSFB_PRIMARY_DISPLAY) && IS_ENABLED(CONFIG_X86_64) && \
    IS_ENABLED(CONFIG_FRAMEBUFFER_CONSOLE) && IS_REACHABLE(CONFIG_FB_CFB_FILLRECT) && \
    IS_REACHABLE(CONFIG_FB_CFB_COPYAREA) && IS_REACHABLE(CONFIG_FB_CFB_IMAGEBLIT)
#include <linux/fb.h>
#include <linux/sysfb.h>
#define NV_RS_RETAINED_AVAILABLE
#define RS_WIDTH 1920
#define RS_HEIGHT 1080
#define RS_PITCH (4 * RS_WIDTH)
#define RS_FRAME (RS_PITCH * RS_HEIGHT)

struct nv_rs_retained {
    struct nv_rs_pci *lease;
    struct pci_dev *pdev;
    struct fb_info *fb;
    /* Private to the synchronous, PCI configuration locked probe. */
    struct gp104_provider *capture;
    u32 *saved, *live;
    u32 palette[16];
    atomic_t console_opens;
    bool registered;
    bool console_released;
};

/* fbcon only. Never provide framebuffer mmap, direct user writes or
 * panning. This device has no authority to alter the firmware mode. */
static int retained_open(struct fb_info *fb, int user)
{
    struct nv_rs_retained *p = fb->par;

    if (user)
        return -EPERM;
    atomic_inc(&p->console_opens);
    return 0;
}

static int retained_close(struct fb_info *fb, int user)
{
    struct nv_rs_retained *p = fb->par;

    if (!user) {
        /* Reopening fbcon cannot revive an earlier qualification window. */
        WRITE_ONCE(p->console_released, true);
        smp_mb__before_atomic();
        atomic_dec(&p->console_opens);
    }
    return 0;
}

static int retained_color(unsigned int i, unsigned int red, unsigned int green,
                          unsigned int blue, unsigned int alpha, struct fb_info *fb)
{
    u32 *colors = fb->pseudo_palette;

    if (i >= 16)
        return -EINVAL;
    colors[i] = ((red >> 8) << 16) | ((green >> 8) << 8) | (blue >> 8);
    return 0;
}

static void retained_destroy(struct fb_info *fb)
{
    if (fb->screen_base)
        iounmap(fb->screen_base);
    fb_dealloc_cmap(&fb->cmap);
    framebuffer_release(fb);
}

static const struct fb_ops retained_ops = {
    .owner = THIS_MODULE,
    .fb_open = retained_open,
    .fb_release = retained_close,
    .fb_setcolreg = retained_color,
    .fb_fillrect = cfb_fillrect,
    .fb_copyarea = cfb_copyarea,
    .fb_imageblit = cfb_imageblit,
    .fb_destroy = retained_destroy,
};

static void retained_scrub(struct nv_rs_retained *p)
{
    if (p->saved) {
        memzero_explicit(p->saved, RS_FRAME);
        vfree(p->saved);
        p->saved = NULL;
    }
    if (p->live) {
        memzero_explicit(p->live, RS_FRAME);
        vfree(p->live);
        p->live = NULL;
    }
}

static void retained_release(void *data)
{
    struct nv_rs_retained *p = data;

    /* Devres runs this before the private PCI lease is dropped. */
    retained_scrub(p);
    if (p->registered)
        unregister_framebuffer(p->fb);
    else
        retained_destroy(p->fb);
}

static bool retained_format(void)
{
    const struct screen_info *si = &sysfb_primary_display.screen;

    return si->red_size == 8 && si->green_size == 8 && si->blue_size == 8 &&
           si->red_pos == 16 && si->green_pos == 8 && !si->blue_pos;
}

static int retained_prepare(struct pci_dev *pdev, struct nv_rs_pci *lease,
                            struct nv_rs_retained **out)
{
    struct nv_rs_retained *p;
    struct fb_info *fb;
    int rc;

    if (!retained_format() ||
        pci_resource_start(pdev, nv_rs_pci_bar_index(pdev, 2)) != 0xc0000000 ||
        pci_resource_start(pdev, nv_rs_pci_bar_index(pdev, 1)) != 0xb0000000 ||
        pci_resource_len(pdev, nv_rs_pci_bar_index(pdev, 1)) != (256ULL << 20))
        return -ESTALE;
    rc = nv_rs_gp104_signal(lease);
    if (rc)
        return rc;
    fb = framebuffer_alloc(sizeof(*p), &pdev->dev);
    if (!fb)
        return -ENOMEM;
    p = fb->par;
    p->lease = lease;
    p->pdev = pdev;
    p->fb = fb;
    p->capture = NULL;
    atomic_set(&p->console_opens, 0);
    p->console_released = false;
    fb->fbops = &retained_ops;
    fb->flags = FBINFO_HWACCEL_DISABLED | FBINFO_HIDE_SMEM_START;
    fb->fix = (struct fb_fix_screeninfo){
        .id = "nvrs-gp104", .type = FB_TYPE_PACKED_PIXELS,
        .visual = FB_VISUAL_TRUECOLOR, .line_length = RS_PITCH,
        .smem_len = RS_FRAME, .accel = FB_ACCEL_NONE,
    };
    fb->var = (struct fb_var_screeninfo){
        .xres = RS_WIDTH, .xres_virtual = RS_WIDTH,
        .yres = RS_HEIGHT, .yres_virtual = RS_HEIGHT, .bits_per_pixel = 32,
        .red = {16, 8, 0}, .green = {8, 8, 0}, .blue = {0, 8, 0},
        .width = -1, .height = -1, .activate = FB_ACTIVATE_NOW,
    };
    fb->pseudo_palette = p->palette;
    fb->screen_size = RS_FRAME;
    rc = devm_add_action_or_reset(&pdev->dev, retained_release, p);
    if (rc)
        return rc;
    rc = fb_alloc_cmap(&fb->cmap, 16, 0);
    if (rc)
        return rc;
    p->saved = vzalloc(RS_FRAME);
    p->live = vzalloc(RS_FRAME);
    if (!p->saved || !p->live)
        return -ENOMEM;
    *out = p;
    return nv_rs_gp104_signal(lease);
}

static int retained_owned(struct nv_rs_retained *p, struct nv_rs_gp104_screen *s)
{
    u32 sample;

    if (!retained_format() || nv_rs_dma_pci_sample(p->pdev, &sample) ||
        (sample & (PCI_COMMAND_MASTER | (PCI_EXP_DEVSTA_TRPND << 16))) ||
        nv_rs_pci_gp104_bootfb_owned(p->lease, 0xc0000000, s) ||
        s->base != 0xc1000000 || s->resource_start != s->base ||
        s->resource_bytes != RS_FRAME || s->bar1 != 0xb0000000)
        return -ESTALE;
    return 0;
}

/* The sole writer before registration can only change a centered
 * 768 x 128 rectangle. No caller-supplied offsets or arbitrary mappings. */
int nv_rs_gp104_screen_io(struct nv_rs_retained *p, u32 op, u32 *pixels, u64 bytes)
{
    struct nv_rs_gp104_screen screen;
    u8 __iomem *fb;
    unsigned int y;
    int rc;

    if (!p || p->registered || !p->fb->screen_base ||
        bytes != RS_FRAME || !pixels || (pixels != p->live && pixels != p->saved))
        return -EINVAL;
    rc = retained_owned(p, &screen);
    if (rc)
        return rc;
    fb = p->fb->screen_base;
    switch (op) {
    case 0:
        memcpy_fromio(pixels, fb, RS_FRAME);
        return 0;
    case 1:
        for (y = 476; y < 604; ++y) {
            unsigned int start = y * RS_WIDTH + 576;
            memcpy_toio(fb + 4 * start, pixels + start, 768 * 4);
        }
        wmb();
        /* Drain posted writes through the same view before returning. */
        return readl(fb + 4 * (603 * RS_WIDTH + 1343)) ==
               pixels[603 * RS_WIDTH + 1343] ? 0 : -EIO;
    case 2:
        msleep(2500);
        return 0;
    case 3:
        /* Linux assigns node after its early refusals, then publishes
         * registered_fb[node] before calling fbcon_fb_registered(). A
         * late fbcon error still requires unregister on teardown. */
        p->fb->node = -1;
        rc = register_framebuffer(p->fb);
        p->registered = !rc || p->fb->node >= 0;
        if (!rc && !atomic_read(&p->console_opens))
            return -ENXIO;
        return rc;
    default:
        return -EINVAL;
    }
}

static int retained_run(struct nv_rs_retained *p)
{
    struct nv_rs_gp104_screen s;
    u32 primary;
    int rc = nv_rs_pci_gp104_claim_framebuffer(p->lease, &primary);

    if (rc || primary != 1 || retained_owned(p, &s))
        return -ESTALE;
    p->fb->fix.smem_start = s.base;
    p->fb->screen_base = ioremap_wc(s.base, RS_FRAME);
    if (!p->fb->screen_base)
        return -ENOMEM;
    rc = nv_rs_gp104_roundtrip(p->lease, p, p->saved, p->live, RS_FRAME);
    retained_scrub(p);
    return rc;
}
#else
static int retained_prepare(struct pci_dev *pdev, struct nv_rs_pci *lease,
                            struct nv_rs_retained **out)
{
    return -EOPNOTSUPP;
}
static int retained_run(struct nv_rs_retained *p) { return -EOPNOTSUPP; }
int nv_rs_gp104_screen_io(struct nv_rs_retained *p, u32 op, u32 *pixels, u64 bytes)
{
    return -EOPNOTSUPP;
}
#endif
#endif
