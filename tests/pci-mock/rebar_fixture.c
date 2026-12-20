/* Host fixture exercising the production PCIe ReBAR guard, fallback, and rollback path. */
#define NV_RS_PCI_HOST_FIXTURE
#define NV_RS_PCI_TEST_REBAR
#define NV_RS_HAVE_LINUX_APERTURE_H
#define CONFIG_APERTURE_HELPERS 1
#ifdef NV_RS_HAVE_SYSFB_PRIMARY_DISPLAY
#define VIDEO_CAPABILITY_64BIT_BASE 2
#define VIDEO_TYPE_VLFB 0x23
struct screen_info {
    unsigned int lfb_base, ext_lfb_base, capabilities;
    unsigned short lfb_width, lfb_height, lfb_depth, lfb_linelength;
    unsigned char orig_video_isVGA;
};
static struct { struct screen_info screen; } sysfb_primary_display;
#endif
#include "../../../kernel-open/nvidia/pci_adapter.c"
#include <stdio.h>

static struct pci_driver own = {"nvidia_rs"};
static unsigned int checks;
#define CHECK(v) do { assert(v); checks++; } while (0)

static struct pci_dev base_rebar_dev(void)
{
    struct pci_dev p = {0};
    p.driver = &own;
    p.vendor = 0x10de;
    p.class = 0x030000;
    p.references = 1;
    p.start = 0x100000;
    p.length = sizeof mmio;
    p.flags = IORESOURCE_MEM;
    /* Start with 256 MiB BAR1 (ReBAR size 8) and 32 MiB BAR3. */
    p.resource[1].len = 256ULL << 20;
    p.resource[1].flags = IORESOURCE_MEM;
    p.resource[3].len = 32ULL << 20;
    p.resource[3].flags = IORESOURCE_MEM;
    return p;
}

static void reset_rebar_mocks(struct pci_dev *p)
{
    current = p;
    rebar_possible_sizes = (1UL << 8) | (1UL << 12) | (1UL << 14); /* 256M, 4G, 16G */
    rebar_host_bridge.preserve_config = false;
    rebar_vga_default = NULL;
    rebar_video_primary = false;
    rebar_pci_cmd = PCI_COMMAND_MEMORY | 0x04;
    rebar_cmd_writes = 0;
    rebar_releases = 0;
    rebar_release_mask = 0;
    rebar_resize_calls = 0;
    rebar_assign_calls = 0;
    memset(rebar_resize_history, 0xff, sizeof rebar_resize_history);
    rebar_enospc_above_size = -1;
    rebar_resize_error_size = -1;
    rebar_assign_leaves_bar1_unset = false;
    rebar_assign_leaves_bar3_unset = false;
    rebar_assign_fail_once = false;
    dev_infos = 0;
    dev_warns = 0;
}

int main(void)
{
    struct pci_dev p;
    struct nv_rs_pci *lease = NULL;
    struct resource child_fb = {0};

    /* 1. Default VGA primary GPU: never disables PCI_COMMAND_MEMORY or releases BAR1/BAR3. */
    p = base_rebar_dev();
    reset_rebar_mocks(&p);
    rebar_vga_default = &p;
    rebar_video_primary = false;
    CHECK(!nv_rs_pci_open(&p, &lease));
    CHECK(rebar_cmd_writes == 0 && rebar_releases == 0 && rebar_resize_calls == 0);
    CHECK(rebar_pci_cmd == (PCI_COMMAND_MEMORY | 0x04));
    CHECK(p.resource[1].len == (256ULL << 20));
    CHECK(dev_infos == 1);
    nv_rs_pci_put(lease);

#if defined(NV_RS_HAVE_VIDEO_IS_PRIMARY_DEVICE) && IS_ENABLED(CONFIG_VIDEO)
    /* 2. Primary display reported via video_is_primary_device() when CONFIG_VIDEO=y. */
    p = base_rebar_dev();
    reset_rebar_mocks(&p);
    rebar_video_primary = true;
    CHECK(!nv_rs_pci_open(&p, &lease));
    CHECK(rebar_cmd_writes == 0 && rebar_releases == 0 && rebar_resize_calls == 0);
    CHECK(dev_infos == 1);
    nv_rs_pci_put(lease);
#endif

    /* 3. Claimed BAR1 child resource (e.g. simpledrm/efifb): skips resize completely. */
    p = base_rebar_dev();
    reset_rebar_mocks(&p);
    p.resource[1].child = &child_fb;
    CHECK(!nv_rs_pci_open(&p, &lease));
    CHECK(rebar_cmd_writes == 0 && rebar_releases == 0 && rebar_resize_calls == 0);
    CHECK(p.resource[1].len == (256ULL << 20));
    CHECK(dev_infos == 1);
    nv_rs_pci_put(lease);

    /* 4. Claimed BAR3 child resource: skips resize completely. */
    p = base_rebar_dev();
    reset_rebar_mocks(&p);
    p.resource[3].child = &child_fb;
    CHECK(!nv_rs_pci_open(&p, &lease));
    CHECK(rebar_cmd_writes == 0 && rebar_releases == 0 && rebar_resize_calls == 0);
    CHECK(dev_infos == 1);
    nv_rs_pci_put(lease);

    /* 5. preserve_config host bridge: skips resize silently. */
    p = base_rebar_dev();
    reset_rebar_mocks(&p);
    rebar_host_bridge.preserve_config = true;
    CHECK(!nv_rs_pci_open(&p, &lease));
    CHECK(rebar_cmd_writes == 0 && rebar_releases == 0 && rebar_resize_calls == 0);
    CHECK(dev_infos == 0);
    nv_rs_pci_put(lease);

    /* 6. Non-primary GPU with -ENOSPC on 16G falls back to 4G and restores PCI_COMMAND. */
    p = base_rebar_dev();
    reset_rebar_mocks(&p);
    rebar_enospc_above_size = 12; /* 16G (14) -> -ENOSPC; 4G (12) -> succeeds */
    CHECK(!nv_rs_pci_open(&p, &lease));
    CHECK(rebar_cmd_writes == 2);
    CHECK(rebar_pci_cmd == (PCI_COMMAND_MEMORY | 0x04));
    CHECK(rebar_release_mask == ((1u << 1) | (1u << 3)));
    CHECK(rebar_resize_calls == 2);
    CHECK(rebar_resize_history[0] == 14 && rebar_resize_history[1] == 12);
    CHECK(rebar_assign_calls == 1);
    CHECK(p.resource[1].len == (4096ULL << 20));
    CHECK(!(p.resource[1].flags & IORESOURCE_UNSET));
    CHECK(!(p.resource[3].flags & IORESOURCE_UNSET));
    CHECK(dev_warns == 0);
    nv_rs_pci_put(lease);

    /* 7. Assignment failure on BAR1 triggers rollback to old_size (256M) and restores PCI_COMMAND. */
    p = base_rebar_dev();
    reset_rebar_mocks(&p);
    rebar_assign_leaves_bar1_unset = true;
    rebar_assign_fail_once = true;
    CHECK(!nv_rs_pci_open(&p, &lease));
    CHECK(rebar_resize_calls == 2);
    CHECK(rebar_resize_history[0] == 14 && rebar_resize_history[1] == 8);
    CHECK(rebar_assign_calls == 2);
    CHECK(p.resource[1].len == (256ULL << 20));
    CHECK(!(p.resource[1].flags & IORESOURCE_UNSET));
    CHECK(rebar_pci_cmd == (PCI_COMMAND_MEMORY | 0x04));
    CHECK(dev_warns == 0);
    nv_rs_pci_put(lease);

    /* 8. Assignment failure on BAR3 also triggers rollback to old_size and restores PCI_COMMAND. */
    p = base_rebar_dev();
    reset_rebar_mocks(&p);
    rebar_assign_leaves_bar3_unset = true;
    rebar_assign_fail_once = true;
    CHECK(!nv_rs_pci_open(&p, &lease));
    CHECK(rebar_resize_calls == 2);
    CHECK(rebar_resize_history[0] == 14 && rebar_resize_history[1] == 8);
    CHECK(rebar_assign_calls == 2);
    CHECK(p.resource[1].len == (256ULL << 20));
    CHECK(!(p.resource[3].flags & IORESOURCE_UNSET));
    CHECK(rebar_pci_cmd == (PCI_COMMAND_MEMORY | 0x04));
    nv_rs_pci_put(lease);

    /* 9. Persistent BAR1 unassigned after failed restore logs warnings and still restores PCI_COMMAND. */
    p = base_rebar_dev();
    reset_rebar_mocks(&p);
    rebar_assign_leaves_bar1_unset = true;
    rebar_assign_fail_once = false;
    rebar_resize_error_size = 8;
    CHECK(!nv_rs_pci_open(&p, &lease));
    CHECK(rebar_resize_calls == 2);
    CHECK(rebar_resize_history[0] == 14 && rebar_resize_history[1] == 8);
    CHECK(rebar_assign_calls == 2);
    CHECK(dev_warns == 2);
    CHECK(rebar_pci_cmd == (PCI_COMMAND_MEMORY | 0x04));
    nv_rs_pci_put(lease);

    /* Max-Q probe runs before the first-open lease is published. */
    u32 primary;
    struct nv_rs_gp104_screen boot;
#ifdef NV_RS_HAVE_SYSFB_PRIMARY_DISPLAY
    struct resource fb = {.start = 0xc1000000, .len = 8294400, .flags = IORESOURCE_MEM};
    mock_fb[0] = (struct platform_device){.name = "simple-framebuffer", .mem = {&fb, NULL}};
    mock_fb[1] = mock_fb[0];
    mock_children = 1;
    struct screen_info *si = &sysfb_primary_display.screen;
    *si = (struct screen_info){
        .orig_video_isVGA = 0x23, .lfb_base = 0xc1000000, .ext_lfb_base = 2,
        .lfb_width = 1920, .lfb_height = 1080, .lfb_depth = 32, .lfb_linelength = 7680
    };
#endif
    p = base_rebar_dev();
    reset_rebar_mocks(&p);
    p.device = 0x1be0;
    p.subsystem_vendor = 0x1043;
    p.subsystem_device = 0x1bf0;
    p.resource[1].start = 0xb0000000;
    p.resource[3].start = 0xc0000000;
    CHECK(!nv_rs_pci_gp104_handoff_allowed(&p));
    CHECK(nv_rs_pci_open_gp104_exclusive(&p, &lease) == -EINVAL && !lease);
    enable_resizable_bar = false;
    rebar_vga_default = &p;
    /* A failed exclusive request must never fall back to pci_request_region.
     * Fail after claiming, too, to check reverse-order cleanup. */
    for (fail_at = 4; fail_at <= 6; fail_at++) {
        int rc = nv_rs_pci_open_gp104_exclusive(&p, &lease);
        CHECK(rc == (fail_at == 6 ? -EBUSY : fail_at == 4 ? -ENOMEM : -EIO));
        CHECK(!lease && !p.region && !p.enables && !p.mappings && p.references == 1);
    }
    fail_at = 0;
    for (int fault = 0; fault < 3; fault++) {
        u32 value;
        unsigned int reads = mmio_reads, writes = mmio_writes;

        CHECK(!nv_rs_pci_open_gp104_exclusive(&p, &lease));
        CHECK(p.region == 2 && lease->gp104_exclusive_bar0 == p.start);
        if (fault == 0) p.start++;
        if (fault == 1) p.length--;
        if (fault == 2) p.flags |= IORESOURCE_UNSET;
        CHECK(nv_rs_pci_read32(lease, 0, &value) == -ESTALE);
        if (fault == 0) p.start--;
        if (fault == 1) p.length++;
        if (fault == 2) p.flags &= ~IORESOURCE_UNSET;
        CHECK(nv_rs_pci_write32(lease, 0, 0) == -ESTALE);
        CHECK(nv_rs_pci_read32(lease, 0, &value) == -ESTALE);
        CHECK(nv_rs_pci_gp104_handoff(lease) == -ESTALE && !handoffs);
        CHECK(mmio_reads == reads && mmio_writes == writes);
        nv_rs_pci_put(lease);
        CHECK(!p.region && !p.enables && !p.mappings && p.references == 1);
    }
    CHECK(!nv_rs_pci_open(&p, &lease));
    CHECK(p.region == 1 && !lease->gp104_exclusive_bar0);
    p.is_virtfn = true;
    CHECK(nv_rs_pci_gp104_handoff(lease) == -EINVAL);
    p.is_virtfn = false;
    p.subsystem_device++;
    CHECK(nv_rs_pci_gp104_handoff(lease) == -EINVAL);
    p.subsystem_device--;
    p.resource[3].flags |= IORESOURCE_UNSET;
    CHECK(nv_rs_pci_gp104_handoff(lease) == -EINVAL && !handoffs);
    p.resource[3].flags &= ~IORESOURCE_UNSET;
    busy_bar = 1;
    CHECK(nv_rs_pci_gp104_claim_framebuffer(lease, &primary) == -EBUSY);
    CHECK(primary == 1 && requests == 1 && !acquired);
    busy_bar = 3;
    CHECK(nv_rs_pci_gp104_claim_framebuffer(lease, &primary) == -EBUSY);
    CHECK(requests == 3 && !acquired && !lease->gp104_fb_size[0]);
    busy_bar = 0;
    lease->bar1 = mmio;
    CHECK(nv_rs_pci_gp104_claim_framebuffer(lease, &primary) == -EBUSY && requests == 3);
    CHECK(nv_rs_pci_gp104_handoff(lease) == -EBUSY && !handoffs);
    lease->bar1 = NULL;
#ifdef NV_RS_HAVE_SYSFB_PRIMARY_DISPLAY
    busy_bar = 1;
    CHECK(nv_rs_pci_gp104_handoff(lease) == -EBUSY && !handoffs && !acquired);
    busy_bar = 0;
    backup_oom = true;
    CHECK(nv_rs_pci_gp104_handoff(lease) == -ENOMEM && !handoffs && !acquired);
    backup_oom = false;
#endif
    handoff_error = -EIO;
    CHECK(nv_rs_pci_gp104_handoff(lease) == -EIO && handoffs == 1);
    handoff_error = 0;
#ifdef NV_RS_HAVE_SYSFB_PRIMARY_DISPLAY
    CHECK(acquired == 2 && backups == 1 && mock_children == 1);
    CHECK(nv_rs_pci_gp104_handoff(lease) == -EBUSY && handoffs == 1);
    nv_rs_pci_put(lease);
    CHECK(!acquired && !backups && !nv_rs_pci_open(&p, &lease));
    busy_bar = 3;
    CHECK(nv_rs_pci_gp104_handoff(lease) == -EBUSY && handoffs == 2);
    CHECK(acquired == 2 && !mock_children && backups == 1);
    CHECK(nv_rs_pci_gp104_claim_framebuffer(lease, &primary) == -EBUSY);
    CHECK(nv_rs_pci_gp104_handoff(lease) == -EBUSY && handoffs == 2);
    CHECK(nv_rs_pci_gp104_bootfb_owned(lease, 0xc0000000, &boot) == -ESTALE);
    nv_rs_pci_put(lease);
    CHECK(!acquired && !backups && !nv_rs_pci_open_gp104_exclusive(&p, &lease));
    busy_bar = 0;
    mock_children = 1;
#endif
    unsigned int expected_requests = requests + 2;
    int expected_handoffs = handoffs + 1;
    CHECK(!nv_rs_pci_gp104_handoff(lease) && requests == expected_requests && acquired == 10);
    CHECK(nv_rs_pci_gp104_handoff(lease) == -EINVAL && handoffs == expected_handoffs);
    CHECK(nv_rs_pci_gp104_bootfb_owned(lease, 0xc0000000, &boot) == -ESTALE);
    CHECK(!nv_rs_pci_gp104_claim_framebuffer(lease, &primary) && primary == 1);
    CHECK(nv_rs_pci_gp104_bootfb_owned(lease, 0xc0000000, NULL) == -EINVAL);
#ifdef NV_RS_HAVE_SYSFB_PRIMARY_DISPLAY
    CHECK(!nv_rs_pci_gp104_bootfb_owned(lease, 0xc0000000, &boot));
    CHECK(!mock_children && boot.resource_start == boot.base && boot.resource_bytes == fb.len);
    CHECK(boot.base == 0xc1000000 && boot.type == 0x23 && boot.width == 1920 &&
          boot.height == 1080 && boot.depth == 32 && boot.pitch == 7680);
    si->capabilities = VIDEO_CAPABILITY_64BIT_BASE;
    CHECK(nv_rs_pci_gp104_bootfb_owned(lease, 0xc0000000, &boot) == -ESTALE);
    CHECK(boot.base == 0 && boot.pitch == 0);
    si->capabilities = 0;
    si->lfb_linelength = 0;
    CHECK(nv_rs_pci_gp104_bootfb_owned(lease, 0xc0000000, &boot) == -EOPNOTSUPP);
    si->lfb_linelength = 7680;
    si->lfb_width--;
    CHECK(nv_rs_pci_gp104_bootfb_owned(lease, 0xc0000000, &boot) == -ESTALE);
    si->lfb_width++;
    CHECK(!nv_rs_pci_gp104_bootfb_owned(lease, 0xc0000000, &boot));
#else
    CHECK(nv_rs_pci_gp104_bootfb_owned(lease, 0xc0000000, &boot) == -EOPNOTSUPP);
    CHECK(!boot.base && !boot.type);
#endif
    CHECK(nv_rs_pci_gp104_bootfb_owned(lease, 0xb0000000, &boot) == -ESTALE);
    p.resource[1].start++;
    CHECK(nv_rs_pci_gp104_bootfb_owned(lease, 0xc0000000, &boot) == -ESTALE);
    p.resource[1].start--;
    lease->bar2 = mmio;
    CHECK(nv_rs_pci_gp104_bootfb_owned(lease, 0xc0000000, &boot) == -ESTALE);
    lease->bar2 = NULL;
    CHECK(nv_rs_pci_gp104_claim_framebuffer(lease, &primary) == -EBUSY && requests == expected_requests);
    CHECK(nv_rs_pci_get(lease));
    nv_rs_pci_put(lease);
    CHECK(acquired == 10);
    nv_rs_pci_put(lease);
    CHECK(!acquired);
#ifdef NV_RS_HAVE_SYSFB_PRIMARY_DISPLAY
    mock_children = 1;
#endif
    CHECK(!nv_rs_pci_open(&p, &lease) && !nv_rs_pci_gp104_handoff(lease));
    p.resource[3].start++;
    CHECK(nv_rs_pci_gp104_claim_framebuffer(lease, &primary) == -ESTALE);
    p.resource[3].start--;
    CHECK(nv_rs_pci_gp104_bootfb_owned(lease, 0xc0000000, &boot) == -ESTALE);
    CHECK(nv_rs_pci_gp104_claim_framebuffer(lease, &primary) == -EBUSY);
    nv_rs_pci_put(lease);
    CHECK(!acquired);
#ifdef NV_RS_HAVE_SYSFB_PRIMARY_DISPLAY
    unsigned char *image = calloc(1, fb.len);
    CHECK(image != NULL);
    image[0] = 15;
    image[fb.len - 1] = 31;
    for (int fault = 0; fault <= 6; ++fault) {
        mock_children = 1;
        CHECK(!nv_rs_pci_open(&p, &lease) && !nv_rs_pci_gp104_handoff(lease));
        CHECK(!nv_rs_pci_gp104_claim_framebuffer(lease, &primary));
        CHECK(!nv_rs_pci_gp104_bootfb_owned(lease, 0xc0000000, &boot));
        CHECK(boot.bar1 == 0xb0000000 && backups == 1);
        CHECK(!nv_rs_pci_gp104_image(lease, 0xc0000000, 7, image, fb.len, NV_RS_IMAGE_SAVE));
        unsigned char *copy = lease->gp104_backup;
        CHECK(copy[0] == 15 && copy[fb.len - 1] == 31);
        if (fault == 1) image[fb.len - 1]++;
        if (fault == 2) si->lfb_width--;
        int rc = nv_rs_pci_gp104_image(lease, 0xc0000000, fault == 3 ? 8 : 7,
                                       image, fb.len - (fault == 4),
                                       fault == 5 ? NV_RS_IMAGE_FINISH : NV_RS_IMAGE_BEGIN);
        if (fault == 1) image[fb.len - 1]--;
        if (fault == 2) si->lfb_width++;
        if (!fault || fault == 6) {
            CHECK(rc == 0 && lease->gp104_state == IMAGE_RETURNING);
            if (fault == 6) image[0]++;
            rc = nv_rs_pci_gp104_image(lease, 0xc0000000, 7, image, fb.len, NV_RS_IMAGE_FINISH);
            if (fault == 6) image[0]--;
        }
        if (fault) {
            CHECK(rc == -ESTALE && lease->gp104_state == IMAGE_FAILED);
            CHECK(copy[0] == 15 && copy[fb.len - 1] == 31);
        } else {
            CHECK(!rc && lease->gp104_state == IMAGE_DONE);
            CHECK(!copy[0] && !copy[fb.len - 1]);
        }
        CHECK(nv_rs_pci_gp104_image(lease, 0xc0000000, 7, image, fb.len, NV_RS_IMAGE_BEGIN) == -ESTALE);
        CHECK(nv_rs_pci_gp104_image(lease, 0xc0000000, 7, image, fb.len, NV_RS_IMAGE_SAVE) == -ESTALE);
        CHECK(acquired == 10 && backups == 1);
        nv_rs_pci_put(lease);
        CHECK(!acquired && !backups);
    }
    free(image);
    /* Refuse before evicting the console or claiming either BAR. */
    int old_handoffs = handoffs;
    unsigned int old_requests = requests;
    for (int fault = 0; fault < 18; ++fault) {
        struct screen_info saved = *si;
        fb = (struct resource){.start = 0xc1000000, .len = 8294400, .flags = IORESOURCE_MEM};
        mock_fb[0] = mock_fb[1];
        mock_children = 1;
        switch (fault) {
        case 0: mock_children = 0; break;
        case 1: mock_children = 2; break;
        case 2: fb.start++; break;
        case 3: fb.len--; break;
        case 4: fb.flags |= IORESOURCE_UNSET; break;
        case 5: mock_fb[0].mem[0] = NULL; break;
        case 6: mock_fb[0].mem[1] = &fb; break;
        case 7: mock_fb[0].name = "other"; break;
        case 8: si->orig_video_isVGA = 0x70; break;
        case 9: si->lfb_width--; break;
        case 10: si->lfb_height--; break;
        case 11: si->lfb_depth = 24; break;
        case 12: si->lfb_linelength = 0; break;
        case 13: si->lfb_base = 0xb0000000; break;
        case 14: si->capabilities = VIDEO_CAPABILITY_64BIT_BASE; break;
        case 15: rebar_vga_default = NULL; break;
        case 16: p.resource[3].len--; break;
        case 17: si->lfb_base++; fb.start++; break;
        }
        CHECK(!nv_rs_pci_open(&p, &lease));
        CHECK(nv_rs_pci_gp104_handoff(lease) == -ESTALE);
        CHECK(handoffs == old_handoffs && requests == old_requests && !acquired);
        CHECK(nv_rs_pci_gp104_bootfb_owned(lease, 0xc0000000, &boot) == -ESTALE);
        CHECK(!boot.base && !boot.resource_bytes);
        nv_rs_pci_put(lease);
        *si = saved;
        rebar_vga_default = &p;
        p.resource[3].len = 32ULL << 20;
    }
#endif
    CHECK(allocations == 0 && warnings == 0);
    printf("{\"production_rebar_checks\":%u,\"physical_device_access\":false}\n", checks);
    return 0;
}
