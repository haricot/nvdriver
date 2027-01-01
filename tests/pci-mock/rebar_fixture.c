/* Host fixture exercising the production PCIe ReBAR guard, fallback, and rollback path. */
#define NV_RS_PCI_HOST_FIXTURE
#define NV_RS_PCI_TEST_REBAR
#define NV_RS_PCI_MOCK_FALCON
#define NV_RS_PCI_MOCK_MMIO_DWORDS (0x800008/4) /* through CCSR channel 0 */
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
static bool client_gr_enabled;
bool nv_rs_gp104_rm_client_gr(void) { return client_gr_enabled; }
static unsigned int checks;
#define CHECK(v) do { assert(v); checks++; } while (0)
#include "gp104_probe_fixture.h"
#include "../../../kernel-open/nvidia/gp104_rm_attach.h"

static bool lost_put_readback;
static bool trace_userd;
static unsigned int userd_reads;
static u32 *change_after_userd, changed_value;
static u32 nv_rs_fixture_mmio_read(const u32 *address)
{
    if (lost_put_readback && address == &mmio[0x8c / 4] && *address == 1)
        return 0;
    if (trace_userd && address >= mmio && address < mmio + 512 / 4) {
        static const unsigned int order[] = {0x8c, 0x88, 0x44, 0x40};

        CHECK(userd_reads < 4 && address == &mmio[order[userd_reads] / 4]);
        userd_reads++;
        if (userd_reads == 4 && change_after_userd)
            *change_after_userd = changed_value;
    }
    return *address;
}

struct rm_input {
    unsigned int pos, stop;
    int error;
};

static int sample_read(void *cookie, u64 offset, u32 *value)
{
    const u32 offsets[] = {0, 0xa00, 0x100ce0};
    const u32 data[] = {0x134000a1, 0x134a1000, 0x208};
    struct rm_input *in = cookie;
    unsigned int i = in->pos++;

    CHECK(i < 3 && offset == offsets[i]);
    *value = i == in->stop ? 0xffffffff : data[i];
    return i == in->stop ? in->error : 0;
}

static void check_gp104_rm_attach(void)
{
    struct gp104_rm_sample s;
    struct rm_input in = {.stop = 3};

    CHECK(gp104_rm_sample_bar0(NULL, &in, &s) == -ENODEV);
    CHECK(gp104_rm_sample_bar0(sample_read, NULL, &s) == -ENODEV);
    CHECK(!gp104_rm_sample_bar0(sample_read, &in, &s) && in.pos == 3);
    CHECK(s.boot0 == 0x134000a1 && s.boot42 == 0x134a1000 && s.capacity == 0x208);
    for (unsigned int i = 0; i < 3; i++) {
        in = (struct rm_input){.stop = i, .error = -EIO};
        CHECK(gp104_rm_sample_bar0(sample_read, &in, &s) == -EIO && in.pos == i + 1);
        in = (struct rm_input){.stop = i};
        CHECK(gp104_rm_sample_bar0(sample_read, &in, &s) == -ENODEV && in.pos == i + 1);
    }
}

static void set_bar_len(struct resource *r, resource_size_t len)
{
    r->end = r->start + len - 1;
}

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
    /* Start with 256 MiB BAR1 (ReBAR size 8, 64-bit as on real GPUs, so BAR3 is resource 3) and 32 MiB BAR3. */
    set_bar_len(&p.resource[1], 256ULL << 20);
    p.resource[1].flags = IORESOURCE_MEM | IORESOURCE_MEM_64;
    set_bar_len(&p.resource[3], 32ULL << 20);
    p.resource[3].flags = IORESOURCE_MEM;
    return p;
}

static struct pci_dev gb202_rebar_dev(void)
{
    /* RTX PRO 6000 Blackwell Server Edition (GB202, 10de:2bb5): BAR0 is 64-bit, so BAR1 is resource 2
     * (128 GiB) and BAR3 is resource 4. Resource 1 is the upper half of BAR0 and has no length. */
    struct pci_dev p = base_rebar_dev();
    p.flags = IORESOURCE_MEM | IORESOURCE_MEM_64;
    p.resource[2].start = 0x2000000000ULL;
    set_bar_len(&p.resource[2], 128ULL << 30);
    p.resource[2].flags = IORESOURCE_MEM | IORESOURCE_MEM_64;
    p.resource[4] = p.resource[3];
    p.resource[4].start = 0x2ef064000000ULL;
    set_bar_len(&p.resource[4], 32ULL << 20);
    p.resource[1] = (struct resource){0};
    p.resource[3] = (struct resource){0};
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
    rebar_assign_zeroes_bar1_flags = false;
    rebar_assign_zeroes_bar3_flags = false;
    rebar_cmd_read_fail = false;
    rebar_cmd_write_fail_at = 0;
    dev_infos = 0;
    dev_warns = 0;
    dev_errs = 0;
}

static void gp104_config_bars(struct pci_dev *p)
{
    p->config_bars[0] = pci_bus_address(p, 0);
    p->config_bars[1] = pci_bus_address(p, 1) | PCI_BASE_ADDRESS_MEM_TYPE_64;
    p->config_bars[2] = pci_bus_address(p, 1) >> 32;
    p->config_bars[3] = pci_bus_address(p, 3);
}

/* Interrupt exactly the first DEVSTA sample after pci_clear_master.
 * The preflight and all subsequent status reads see a parked device. */
enum drain_fault { STATUS_IO, STATUS_INVALID, NEW_TRANSACTION, REBASED, DRAIN_FAULTS };
static enum drain_fault after_clear;
static unsigned int clears_before;

static int gp104_interrupted_read(struct pci_dev *p, u16 *value)
{
    if (p->master_clears == clears_before)
        return 0;
    CHECK(p->master_clears == clears_before + 1 && p->cfg_held);
    rebar_devsta_read = NULL;
    switch (after_clear) {
    case STATUS_IO: return -EIO;
    case STATUS_INVALID: *value = U16_MAX; break;
    case NEW_TRANSACTION: *value = PCI_EXP_DEVSTA_TRPND; break;
    case REBASED: p->config_bars[1] ^= 0x1000; break;
    default: assert(false);
    }
    return 0;
}

static void check_interrupted_drain(struct nv_rs_pci *lease, u64 token, enum drain_fault fault)
{
    int rc;

    clears_before = lease->pdev->master_clears;
    after_clear = fault;
    rebar_devsta_read = gp104_interrupted_read;
    if (lease->gp104_runtime)
        rc = nv_rs_pci_gp104_runtime_drain(lease);
    else
        rc = nv_rs_pci_gp104_compute_end(lease, token);
    CHECK(!rebar_devsta_read);
    CHECK(rc == (fault == REBASED ? -ESTALE : fault == NEW_TRANSACTION ? -EBUSY : -EIO));
    CHECK(!lease->pdev->cfg_held && lease->refs.count == 2 && fixture_pci_module_refs == 1);
}

static void check_gp104_compute(struct pci_dev *p)
{
    const int original_handoffs = handoffs;
    struct nv_rs_pci *lease;
    u64 token, old, mapping;
    u32 value;

    p->pcie = true;
    p->resource[1].start += 1ULL << 32;
    set_bar_len(&p->resource[1], 256ULL << 20);
    gp104_config_bars(p);
    rebar_vga_default = p;
    CHECK(nv_rs_pci_open_gp104_compute(p, &lease) == -ENODEV && !lease);
    rebar_vga_default = NULL;
#ifdef NV_RS_HAVE_SYSFB_PRIMARY_DISPLAY
    const u32 boot_base = sysfb_primary_display.screen.lfb_base;
    CHECK(nv_rs_pci_open_gp104_compute(p, &lease) == -ENODEV && !lease);
    sysfb_primary_display.screen.lfb_base = p->resource[3].start - 4096;
    CHECK(nv_rs_pci_open_gp104_compute(p, &lease) == -ENODEV && !lease);
    sysfb_primary_display.screen.lfb_base = 0x90000000; /* unrelated display */
#endif
    check_gp104_probe(p);
    mock_pm_inactive = true;
    CHECK(nv_rs_pci_open_gp104_compute(p, &lease) == -ENODEV && !lease);
    mock_pm_inactive = false;
    p->cfg_held = true;
    CHECK(nv_rs_pci_open_gp104_compute(p, &lease) == -EBUSY && !lease && p->cfg_held);
    p->cfg_held = false;
    for (busy_bar = 1; busy_bar <= 3; busy_bar += 2) {
        CHECK(nv_rs_pci_open_gp104_compute(p, &lease) == -EBUSY && !lease);
        CHECK(!mock_pm_pins && !p->cfg_held && !p->region && !acquired && p->references == 1);
    }
    busy_bar = 0;
    fail_at = 6;
    CHECK(nv_rs_pci_open_gp104_compute(p, &lease) == -EBUSY && !lease);
    fail_at = 0;
    CHECK(!p->mappings && !p->enables && !p->cfg_held && !mock_pm_pins && !p->region);

    /* A regular lease or exclusive BAR0 in a private observation gives
     * no authority to open the registered compute transaction. */
    CHECK(!nv_rs_pci_open(p, &lease));
    CHECK(nv_rs_pci_gp104_compute_begin(lease, &token) == -ENODEV && !token);
    nv_rs_pci_put(lease);
    CHECK(!nv_rs_pci_open_gp104_exclusive(p, &lease));
    CHECK(nv_rs_pci_gp104_compute_begin(lease, &token) == -ENODEV && !token);
    nv_rs_pci_put(lease);

    CHECK(!nv_rs_pci_open_gp104_compute(p, &lease));
    CHECK(mock_pm_pins == 1 && p->region == 2 && acquired == 10 && !p->cfg_held);
    current = NULL;
    CHECK(nv_rs_pci_read32(lease, 0, &value) == -EACCES && !p->cfg_held);
    CHECK(nv_rs_pci_dma_acquire(lease, 32) == -EBUSY && !lease->dma_users);
    CHECK(nv_rs_pci_gp104_compute_begin(lease, &token) == -EACCES && !token && !p->cfg_held);
    current = p;
    CHECK(!nv_rs_pci_read32(lease, 0, &value) && !p->cfg_held);
    CHECK(nv_rs_pci_write32(lease, 0, 0) == -ESTALE);
    CHECK(nv_rs_pci_gp104_compute_begin(lease, &token) == -EBUSY && !token && !p->cfg_held);
    CHECK(!nv_rs_pci_dma_acquire(lease, 32));
    CHECK(nv_rs_pci_dma_acquire(lease, 32) == -EBUSY);
    p->cfg_held = true;
    CHECK(nv_rs_pci_gp104_compute_begin(lease, &token) == -EBUSY && !token);
    p->cfg_held = false;
    rebar_pci_cmd |= PCI_COMMAND_MASTER;
    CHECK(!nv_rs_pci_gp104_compute_begin(lease, &token) && token);
    CHECK(nv_rs_pci_gp104_private_put(lease) == -EACCES);
    CHECK(p->cfg_held && rebar_pci_cmd == PCI_COMMAND_MEMORY);
    CHECK(lease->refs.count == 2 && fixture_pci_module_refs == 1);
    CHECK(nv_rs_pci_gp104_compute_begin(lease, &old) == -EBUSY && !old);
    CHECK(nv_rs_pci_gp104_compute_current(lease, token + 1) == -ESTALE);
    CHECK(nv_rs_pci_gp104_compute_abandon(lease, 0) == -ESTALE);
    CHECK(nv_rs_pci_gp104_compute_end(lease, token + 1) == -ESTALE);
    mock_access_busy = true;
    CHECK(nv_rs_pci_gp104_compute_current(lease, token) == -EBUSY);
    CHECK(nv_rs_pci_gp104_compute_drain(lease, token) == -EBUSY);
    mock_access_busy = false;
    current = NULL;
    CHECK(nv_rs_pci_gp104_compute_current(lease, token) == -EACCES);
    CHECK(nv_rs_pci_gp104_compute_abandon(lease, token) == -EACCES);
    CHECK(nv_rs_pci_write32(lease, 0, 0) == -EACCES);
    current = p;
    CHECK(nv_rs_pci_bus_master(lease, true) == -EACCES && !p->master);
    CHECK(nv_rs_pci_bar0_info(lease, &mapping, &mapping, &mapping) == -ENODEV);
    CHECK(nv_rs_pci_bar1_map(lease, 0, 4096) == -ENODEV);
    CHECK(nv_rs_pci_bar2_map(lease, 4096) == -ENODEV && p->mappings == 1);
    CHECK(nv_rs_pci_widen_dma(lease, 48) == -ENODEV);
    CHECK(nv_rs_pci_write32_irq(lease, 0, 0) == -ENODEV);
    CHECK(nv_rs_pci_bar0_write64(lease, 0, 0) == -ENODEV);
    CHECK(!nv_rs_pci_gp104_compute_current(lease, token));
    CHECK(!nv_rs_pci_gp104_compute_drain(lease, token));
    CHECK(!nv_rs_pci_write32(lease, 0, 123));
    CHECK(!nv_rs_pci_read32(lease, 0, &value) && value == 123);
    CHECK(!nv_rs_pci_gp104_compute_drain(lease, token));
    CHECK(!nv_rs_pci_gp104_compute_end(lease, token));
    CHECK(!p->cfg_held && fixture_pci_module_refs == 0 && lease->refs.count == 1);
    CHECK(nv_rs_pci_gp104_compute_current(lease, token) == -ESTALE);
    CHECK(nv_rs_pci_gp104_compute_end(lease, token) == -ESTALE);
    CHECK(nv_rs_pci_gp104_compute_begin(lease, &old) == -EBUSY && !old);
    CHECK(mock_pm_pins == 1 && p->region == 2 && acquired == 10);
    nv_rs_pci_dma_release(lease);
    nv_rs_pci_put(lease);
    old = token;

    for (int fault = 0; fault < 12; fault++) {
        CHECK(!nv_rs_pci_open_gp104_compute(p, &lease));
        CHECK(!nv_rs_pci_dma_acquire(lease, 32));
        if (fault == 0) p->pending_timeout = true;
        if (fault == 1) fixture_pci_module_going = true;
        if (fault == 2) nv_rs_pci_gp104_compute_revoke(lease);
        if (fault == 3) p->device_status = PCI_EXP_DEVSTA_TRPND;
        if (fault >= 4 && fault < 8) p->config_bars[fault - 4] ^= 0x1000;
        if (fault == 8) p->config_bars[1] ^= PCI_BASE_ADDRESS_MEM_TYPE_64;
        if (fault == 9) p->current_state++;
        if (fault == 10) config_read_error = -EIO;
        if (fault == 11) {
            unsigned reads = mmio_reads;
            p->config_bars[0] ^= 0x1000;
            CHECK(nv_rs_pci_read32(lease, 0, &value) == -ESTALE && mmio_reads == reads);
            p->config_bars[0] ^= 0x1000;
        }
        CHECK(nv_rs_pci_gp104_compute_begin(lease, &token) < 0 && !token);
        CHECK(!p->cfg_held && !fixture_pci_module_refs && lease->refs.count == 1);
        if (fault >= 4 && fault < 8) p->config_bars[fault - 4] ^= 0x1000;
        if (fault == 8) p->config_bars[1] ^= PCI_BASE_ADDRESS_MEM_TYPE_64;
        p->current_state = PCI_D0;
        config_read_error = 0;
        p->pending_timeout = fixture_pci_module_going = false;
        p->device_status = 0;
        CHECK(nv_rs_pci_gp104_compute_begin(lease, &token) == -EBUSY);
        drop_preparation(lease);
    }
    for (int fault = 0; fault < 23 + DRAIN_FAULTS; fault++) {
        unsigned writes = mmio_writes;

        CHECK(!nv_rs_pci_open_gp104_compute(p, &lease));
        CHECK(!nv_rs_pci_dma_acquire(lease, 32));
        CHECK(!nv_rs_pci_gp104_compute_begin(lease, &token) && token != old);
        CHECK(nv_rs_pci_gp104_compute_end(lease, old) == -ESTALE);
        old = token;
        struct pci_dev saved = *p;
        switch (fault) {
        case 0: p->offline = true; break;
        case 1: p->disconnected = true; break;
        case 2: p->current_state++; break;
        case 3: mock_pm_inactive = true; break;
        case 4: p->driver = NULL; break;
        case 5: p->start++; break;
        case 6: p->resource[1].start++; break;
        case 7: p->resource[3].end--; break;
        case 8: p->device_status = PCI_EXP_DEVSTA_TRPND; break;
        case 9: rebar_pci_cmd |= PCI_COMMAND_MASTER; break;
        case 10: rebar_pci_cmd = 0; break;
        case 11: rebar_vga_default = p; break;
        case 12: nv_rs_pci_mark_removed(lease); break;
        case 13: nv_rs_pci_gp104_compute_revoke(lease); break;
        case 14: nv_rs_pci_advance_suspend_dma_gen(lease); break;
        case 15: p->subsystem_vendor++; break;
        case 16: rebar_cmd_read_fail = true; break;
        case 17: p->device_status_read_error = -EIO; break;
        case 18: CHECK(!nv_rs_pci_gp104_compute_abandon(lease, token)); break;
        case 19: p->pcie = false; break;
        case 20: nv_rs_pci_dma_release(lease); break;
        case 21: lease->dma_bits = 48; break;
        case 22: p->config_bars[1] ^= 0x1000; break;
        default: check_interrupted_drain(lease, token, fault - 23);
        }
        if (fault % 3 == 0)
            CHECK(nv_rs_pci_gp104_compute_end(lease, token) < 0);
        else if (fault % 3 == 1)
            CHECK(nv_rs_pci_gp104_compute_drain(lease, token) < 0);
        else
            CHECK(nv_rs_pci_write32(lease, 0, 456) < 0);
        CHECK(!p->cfg_held);
        if (fault == 8 || fault == 9)
            CHECK(p->master_clears == saved.master_clears + 1 &&
                  !(rebar_pci_cmd & PCI_COMMAND_MASTER));
        *p = saved;
        p->cfg_held = false;
        mock_pm_inactive = rebar_cmd_read_fail = false;
        rebar_pci_cmd = PCI_COMMAND_MEMORY;
        rebar_vga_default = NULL;
        CHECK(nv_rs_pci_gp104_compute_current(lease, token) == -ESTALE);
        CHECK(nv_rs_pci_gp104_compute_end(lease, token) == -ESTALE);
        CHECK(nv_rs_pci_write32(lease, 0, 456) < 0 && mmio_writes == writes);
        CHECK(!nv_rs_pci_gp104_compute_abandon(lease, token));
        if (fault != 20)
            nv_rs_pci_dma_release(lease);
        nv_rs_pci_put(lease);
        CHECK(p->region == 2 && acquired == 10 && mock_pm_pins == 1 &&
              fixture_pci_module_refs == 1 && lease->refs.count == 1);
        /* Destroy the test double, including its deliberately pinned
         * reference. No such release exists in the driver. */
        nv_rs_pci_put(lease);
        module_put(THIS_MODULE);
    }
    CHECK(!mock_pm_pins && !p->region && !acquired && !p->mappings && !p->enables);
    CHECK(original_handoffs == handoffs && p->references == 1);
#ifdef NV_RS_HAVE_SYSFB_PRIMARY_DISPLAY
    sysfb_primary_display.screen.lfb_base = boot_base;
#endif
    requests = 0;
    p->resource[1].start -= 1ULL << 32;
    set_bar_len(&p->resource[1], 256ULL << 20);
    p->pcie = false;
    reset_rebar_mocks(p);
}

#ifdef NV_RS_HAVE_SYSFB_PRIMARY_DISPLAY
static void gp104_record_ready(void *ctx)
{
    ++*(unsigned int *)ctx;
}

static void gp104_echo_samples(struct nv_rs_pci *lease)
{
    unsigned int writes = mmio_writes;
    for (unsigned int i = 0; i < 2; ++i) {
        u64 offset = i ? 0x1ffffc : 0x400;
        u32 value = 0, expected = 0x73c10001U + i;

        mmio[offset / 4] = 0;
        CHECK(!nv_rs_pci_bar1_read32(lease, offset, &value) && !value);
        CHECK(nv_rs_pci_bar1_userd_echo(lease, offset, ~expected) == -EACCES);
        mmio[offset / 4] = expected;
        CHECK(!nv_rs_pci_bar1_read32(lease, offset, &value) && value == expected);
        CHECK(nv_rs_pci_bar1_write32(lease, offset, ~expected) == -EACCES);
        CHECK(nv_rs_pci_bar1_userd_echo(lease, offset - 4, ~expected) == -EACCES);
        CHECK(nv_rs_pci_bar1_userd_echo(lease, offset, expected) == -EACCES);
        current = NULL;
        CHECK(nv_rs_pci_bar1_userd_echo(lease, offset, ~expected) == -EACCES);
        current = lease->pdev;
        CHECK(mmio_writes == writes + i && mmio[offset / 4] == expected);
        CHECK(!nv_rs_pci_bar1_userd_echo(lease, offset, ~expected));
        CHECK(mmio_writes == writes + i + 1 && mmio[offset / 4] == ~expected);
        CHECK(nv_rs_pci_bar1_userd_echo(lease, offset, ~expected) == -EACCES);
    }
}

enum put_case {
    PUT_SUCCESS, PUT_PREVIOUS, PUT_GET, PUT_DIRTY, PUT_LIST, PUT_MASK,
    PUT_IOMAP, PUT_LOST_READBACK, PUT_PMC, PUT_CASES
};

static void check_private_progress(struct nv_rs_pci *lease,
                                   int (*read_sample)(struct nv_rs_pci *, u32 *), u32 mask)
{
    const unsigned int writes = mmio_writes;
    const int mappings = lease->pdev->mappings;
    const bool withdrawn = read_sample == nv_rs_pci_gp104_private_withdrawn;
    const struct { unsigned int reg; u32 fault; unsigned int reads; } faults[] = {
        {0x2284, withdrawn ? 2 : 0, 0}, {0x2630, mask ^ 1U, 0}, {0x2630, 0x7c, 0},
        {0x200, withdrawn ? 0x400071e1 : 0x40007121, 0},
        {0x2254, 0x10000201, 0}, {0x800004, 2, 0}, {0x800004, U32_MAX, 0},
        {0x800004, 0xbad00001, 0}, {0x8c, 0, 1}, {0x8c, U32_MAX, 1},
        {0x88, 2, 2}, {0x88, U32_MAX, 2}, {0x44, U32_MAX, 3}, {0x40, U32_MAX, 4},
        {0x2634, 1 << 20, 0}, {0x2634, 0x01100000, 0}, {0x2634, 0x01000001, 0},
        {0x2634, U32_MAX, 0}, {0x800000, 1, 0}, {0x800004, 0x11000000, 0},
    };
    static const struct { u32 gp_get, get, put; } samples[] = {
        {0, 0, 0}, {0, 0x40202c, 0x402030}, {0, 0x402030, 0x402030},
        {1, 0x402030, 0x402030},
        {1, 0, 0}, {1, 4, 0}, {1, 0, 4}, {1, 4, 4}, {1, 0xbad00000, 0xbad00000},
    };
    const u32 unchanged[] = {0xbada55, 0x1234, 0x5678};
    u32 sample[3];

    memcpy(sample, unchanged, sizeof sample);
    CHECK(read_sample(NULL, sample) == -EINVAL);
    CHECK(read_sample(lease, NULL) == -EINVAL);
    mmio[0x2630 / 4] = mask;
    mmio[0x2254 / 4] = 0x10000200;
    mmio[0x800004 / 4] = withdrawn ? 0 : 3;
    current = NULL;
    CHECK(read_sample(lease, sample) == -EACCES);
    current = lease->pdev;
    mock_access_busy = true;
    CHECK(read_sample(lease, sample) == -EBUSY);
    mock_access_busy = false;
    lease->gp104_put_confirmed++;
    CHECK(read_sample(lease, sample) == -EACCES);
    lease->gp104_put_confirmed--;
    fail_at = 4;
    CHECK(read_sample(lease, sample) == -ENOMEM);
    fail_at = 0;
    CHECK(!memcmp(sample, unchanged, sizeof sample));
    trace_userd = true;
    for (unsigned int gp_get = 0; gp_get <= 1; gp_get++) {
        mmio[0x88 / 4] = gp_get;
        for (unsigned int i = 0; i < sizeof faults / sizeof faults[0]; i++) {
            u32 *reg = &mmio[faults[i].reg / 4], prev = *reg;

            if (!withdrawn && (faults[i].reg == 0x2634 || faults[i].reg == 0x800000))
                continue;
            *reg = faults[i].fault;
            userd_reads = 0;
            CHECK(read_sample(lease, sample) == -ESTALE);
            CHECK(userd_reads == faults[i].reads);
            CHECK(!memcmp(sample, unchanged, sizeof sample) && lease->pdev->mappings == mappings);
            *reg = prev;
            if (faults[i].reads)
                continue;
            /* Every BAR0 guard must also veto a change during the read. */
            change_after_userd = reg;
            changed_value = faults[i].fault;
            userd_reads = 0;
            CHECK(read_sample(lease, sample) == -ESTALE);
            CHECK(userd_reads == 4 && *reg == changed_value);
            CHECK(!memcmp(sample, unchanged, sizeof sample) && lease->pdev->mappings == mappings);
            change_after_userd = NULL;
            *reg = prev;
        }
    }
    for (unsigned int i = 0; i < sizeof samples / sizeof samples[0]; i++) {
        u32 gp_get = samples[i].gp_get;

        last_iomap_bar = -1;
        userd_reads = 0;
        if (withdrawn)
            mmio[0x2634 / 4] = i & 1 ? 0x01000000 : 0;
        mmio[0x88 / 4] = gp_get;
        mmio[0x44 / 4] = samples[i].get;
        mmio[0x40 / 4] = samples[i].put;
        CHECK(!read_sample(lease, sample));
        CHECK(sample[0] == gp_get && userd_reads == 4);
        CHECK(sample[1] == samples[i].get && sample[2] == samples[i].put);
        CHECK(mmio[0x8c / 4] == 1 && mmio[0x2630 / 4] == mask);
        CHECK(last_iomap_bar == nv_rs_pci_bar_index(lease->pdev, 1));
        CHECK(!lease->bar1 && !lease->bar1_length && lease->pdev->mappings == mappings);
        CHECK(lease->gp104_shared_active == !withdrawn && lease->pdev->cfg_held);
        CHECK(nv_rs_pci_gp104_private_put(lease) == -EACCES);
        if (!withdrawn) {
            CHECK(nv_rs_pci_gp104_runtime_drain(lease) == -EBUSY);
            CHECK(nv_rs_pci_gp104_runtime_end(lease) == -EBUSY);
        }
    }
    trace_userd = false;
    CHECK(mmio_writes == writes && !lease->gp104_put_ticket);
    mmio[0x44 / 4] = mmio[0x40 / 4] = 0;
    mmio[0x2630 / 4] = 0x7f;
    mmio[0x800004 / 4] = 0;
    mmio[0x2254 / 4] = 0;
}

static void check_private_put(struct nv_rs_pci *lease, unsigned int mode, int scenario)
{
    unsigned int writes = mmio_writes;
    u32 sample[3];
    int mappings = lease->pdev->mappings;
    bool stored = scenario == PUT_SUCCESS || scenario == PUT_LOST_READBACK;
    int rc;

    /* The mock has a single window for BAR0 and BAR1. Only slot 0 may
     * change. Force the terminal list state even in excluded profiles. */
    memset(mmio, 0, 512);
    mmio[0x200 / 4] = 0x67891234;
    mmio[0x2284 / 4] = 2;
    mmio[0x2630 / 4] = 0x7f;
    CHECK(nv_rs_pci_gp104_private_progress(lease, sample) == -EACCES);
    CHECK(nv_rs_pci_gp104_private_suspended(lease, sample) == -EACCES);
    CHECK(nv_rs_pci_gp104_private_withdrawn(lease, sample) == -EACCES);
    if (mode != 29) {
        CHECK(nv_rs_pci_gp104_private_engines(lease, true) == -EACCES);
        CHECK(!lease->gp104_put_ticket);
        CHECK(nv_rs_pci_gp104_private_put(lease) == -EACCES);
        CHECK(mmio_writes == writes && lease->pdev->mappings == mappings);
        return;
    }
    CHECK(lease->gp104_put_ticket && lease->gp104_put_ticket == lease->gp104_ticket);
    mock_access_busy = true;
    CHECK(nv_rs_pci_gp104_private_put(lease) == -EBUSY);
    mock_access_busy = false;
    current = NULL;
    CHECK(nv_rs_pci_gp104_private_put(lease) == -EACCES);
    current = lease->pdev;
    lease->gp104_put_ticket++;
    CHECK(nv_rs_pci_gp104_private_put(lease) == -EACCES);
    lease->gp104_put_ticket--;
    CHECK(!lease->bar1 && !lease->bar1_length && mmio_writes == writes);
    CHECK(nv_rs_pci_gp104_private_put(lease) == -EACCES);
    CHECK(nv_rs_pci_gp104_private_engines(lease, true) == -ESTALE);
    mmio[0x2284 / 4] = 0;
    CHECK(nv_rs_pci_gp104_private_engines(lease, true) == -ESTALE);
    mmio[0x200 / 4] = 0x40007121;
    current = NULL;
    CHECK(nv_rs_pci_gp104_private_engines(lease, true) == -EACCES);
    current = lease->pdev;
    CHECK(!nv_rs_pci_gp104_private_engines(lease, true));
    CHECK(nv_rs_pci_gp104_private_engines(lease, true) == -EACCES);
    CHECK(nv_rs_pci_gp104_private_engines(lease, false) == -EACCES);
    CHECK(nv_rs_pci_gp104_runtime_end(lease) == -EBUSY);
    mmio[0x2284 / 4] = 2;
    mmio[0x200 / 4] = 0x400071e1;
    switch (scenario) {
    case PUT_PMC: mmio[0x200 / 4] = 0x40007161; break;
    case PUT_PREVIOUS: mmio[0x8c / 4] = 1; break;
    case PUT_GET: mmio[0x88 / 4] = 1; break;
    case PUT_DIRTY: mmio[0x1fc / 4] = 1; break;
    case PUT_LIST: mmio[0x2284 / 4] = 0; break;
    case PUT_MASK: mmio[0x2630 / 4] = 0x7e; break;
    case PUT_IOMAP: fail_at = 4; break;
    case PUT_LOST_READBACK: lost_put_readback = true; break;
    default: CHECK(scenario == PUT_SUCCESS);
    }
    last_iomap_bar = -1;
    rc = nv_rs_pci_gp104_private_put(lease);
    lost_put_readback = false;
    fail_at = 0;
    CHECK(rc == (scenario == PUT_SUCCESS ? 0 : scenario == PUT_IOMAP ? -ENOMEM :
                 scenario == PUT_LOST_READBACK ? -EIO : -ESTALE));
    CHECK(last_iomap_bar == nv_rs_pci_bar_index(lease->pdev, 1));
    CHECK(!lease->gp104_put_ticket && !lease->bar1 && !lease->bar1_length);
    CHECK(lease->pdev->mappings == mappings && lease->pdev->cfg_held);
    CHECK(mmio_writes == writes + stored &&
          mmio[0x200 / 4] == (scenario == PUT_PMC ? 0x40007161 : 0x400071e1));
    CHECK(mmio[0x8c / 4] == (stored || scenario == PUT_PREVIOUS));
    CHECK(nv_rs_pci_gp104_private_put(lease) == -EACCES);
    CHECK(nv_rs_pci_bar1_write32(lease, 0x8c, 1) == -EACCES);
    CHECK(nv_rs_pci_bar1_map(lease, 0x200000, 0x200000) == -EACCES);
    CHECK(mmio_writes == writes + stored && lease->pdev->mappings == mappings);
    CHECK(!(rebar_pci_cmd & PCI_COMMAND_MASTER));
    CHECK(nv_rs_pci_gp104_runtime_drain(lease) == -EBUSY);
    CHECK(nv_rs_pci_gp104_runtime_end(lease) == -EBUSY);
    if (scenario == PUT_SUCCESS) {
        CHECK(nv_rs_pci_gp104_private_withdrawn(lease, sample) == -EACCES);
        check_private_progress(lease, nv_rs_pci_gp104_private_progress, 0x7e);
        check_private_progress(lease, nv_rs_pci_gp104_private_suspended, 0x7f);
        CHECK(nv_rs_pci_gp104_private_engines(lease, false) == -ESTALE);
        mmio[0x2284 / 4] = 0;
        CHECK(nv_rs_pci_gp104_private_engines(lease, false) == -ESTALE);
        mmio[0x200 / 4] = 0x40007121;
        CHECK(!nv_rs_pci_gp104_private_engines(lease, false));
        CHECK(nv_rs_pci_gp104_private_withdrawn(lease, sample) == -EACCES);
        CHECK(!nv_rs_pci_gp104_runtime_drain(lease));
        CHECK(lease->gp104_drained_ticket == lease->gp104_ticket);
        lease->gp104_drained_ticket++;
        CHECK(nv_rs_pci_gp104_private_withdrawn(lease, sample) == -EACCES);
        lease->gp104_drained_ticket--;
        check_private_progress(lease, nv_rs_pci_gp104_private_withdrawn, 0x7f);
        CHECK(nv_rs_pci_gp104_private_engines(lease, true) == -EACCES);
        CHECK(nv_rs_pci_gp104_private_engines(lease, false) == -EACCES);
    } else {
        CHECK(nv_rs_pci_gp104_private_engines(lease, false) == -EACCES);
    }
    CHECK(nv_rs_pci_gp104_private_progress(lease, sample) == -EACCES);
    CHECK(nv_rs_pci_gp104_private_suspended(lease, sample) == -EACCES);
}
#endif

static void check_gp104_runtime(struct pci_dev *p)
{
    struct nv_rs_pci *lease, retained = {.pdev = p, .removed = true};
    struct nv_rs_gp104_screen screen = {.base = 1};
    const unsigned int clears = p->master_clears;
    const int initial = handoffs;
    u32 value;

    p->pcie = true;
    gp104_config_bars(p);
    CHECK(nv_rs_pci_gp104_private_put(NULL) == -EINVAL);
    CHECK(nv_rs_pci_open_gp104_runtime(p, &lease, 16) == -EINVAL && !lease);
    CHECK(nv_rs_pci_open_gp104_runtime(p, &lease, 31) == -EINVAL && !lease);
    for (unsigned int mode = 64; mode < 256; ++mode) {
        if (mode != 125)
            CHECK(nv_rs_pci_open_gp104_runtime(p, &lease, mode) == -EINVAL && !lease);
    }
    CHECK(nv_rs_pci_open_gp104_runtime(p, &lease, 0) == -ENODEV && !lease);
    rebar_vga_default = p;
    retained_pci = &retained;
    CHECK(nv_rs_pci_open_gp104_runtime(p, &lease, 0) == -EBUSY && !lease);
    retained_pci = NULL;
    rebar_pci_cmd = PCI_COMMAND_MASTER;
    CHECK(nv_rs_pci_open_gp104_runtime(p, &lease, 0) == -ESTALE && !lease);
    rebar_pci_cmd |= PCI_COMMAND_MEMORY;
    CHECK(!nv_rs_pci_open_gp104_runtime(p, &lease, 0));
    CHECK(!p->enables && p->region == 2 && !mock_pm_pins && !acquired);
    CHECK(!nv_rs_pci_read32(lease, 0, &value) && !p->cfg_held);
    CHECK(nv_rs_pci_write32(lease, 0, 0) == -EACCES);
    CHECK(nv_rs_pci_bus_master(lease, false) == -EACCES);
    CHECK(nv_rs_pci_quiesce_dma(lease) == -EACCES);
    CHECK(nv_rs_pci_dma_acquire(lease, 32) == -EBUSY);
    CHECK(nv_rs_pci_gp104_runtime_begin(lease, &screen) == -ENODEV && !screen.base);
    CHECK(nv_rs_pci_gp104_handoff(lease) == -EINVAL);
#ifdef NV_RS_HAVE_SYSFB_PRIMARY_DISPLAY
    CHECK(!nv_rs_pci_gp104_runtime_ready(lease));
    p->config_bars[3] ^= 0x1000;
    CHECK(nv_rs_pci_gp104_runtime_handoff(lease) == -ESTALE);
    gp104_config_bars(p);
    mock_children = 2;
    CHECK(nv_rs_pci_gp104_runtime_ready(lease) == -ESTALE);
    mock_children = 1;
#else
    CHECK(nv_rs_pci_gp104_runtime_ready(lease) == -EOPNOTSUPP);
    CHECK(nv_rs_pci_gp104_runtime_handoff(lease) == -EOPNOTSUPP);
#endif
    /* No independent grant. Unwind the actual unpublished probe. */
    nv_rs_gp104_release_private(lease);
    CHECK(handoffs == initial && !acquired && !p->region && !p->enables);
    CHECK(p->master_clears == clears && (rebar_pci_cmd & PCI_COMMAND_MASTER));
    client_gr_enabled = true;
    CHECK(!nv_rs_pci_open_gp104_runtime(p, &lease, 133));
    client_gr_enabled = false;
    CHECK(lease->gp104_client_gr && !lease->gp104_execute && !lease->gp104_dma_allowed);
    CHECK(!lease->gp104_context_prefix && !lease->gp104_client_context);
    CHECK(nv_rs_pci_gp104_client_current(lease, false) < 0);
    nv_rs_gp104_release_private(lease);
    CHECK(!p->region && !p->enables && !acquired && !mock_pm_pins);
    for (unsigned int mode = 61; mode <= 125; mode += 64) {
        CHECK(!nv_rs_pci_open_gp104_runtime(p, &lease, mode));
        CHECK(!lease->gp104_client_gr);
        CHECK(lease->gp104_context_prefix == (mode == 125));
        CHECK(lease->gp104_execute && lease->gp104_dma_allowed);
        CHECK(!lease->gp104_dma_master_active && !lease->gp104_dma_master_used);
        CHECK(nv_rs_pci_gp104_private_context_check(lease) == -EOPNOTSUPP);
        nv_rs_gp104_release_private(lease);
        CHECK(!p->region && !p->enables && !acquired && !mock_pm_pins);
    }
#ifdef NV_RS_HAVE_SYSFB_PRIMARY_DISPLAY
    CHECK(!nv_rs_pci_open_gp104_exclusive(p, &lease));
    CHECK(nv_rs_pci_gp104_runtime_handoff(lease) == -EINVAL && handoffs == initial);
    nv_rs_pci_put(lease);
    const unsigned int parked_modes[] = {0, 1, 3, 5, 13, 133};
    const int parked_count = sizeof(parked_modes) / sizeof(*parked_modes);
    /* Each trial gets a new probe, ticket and worker. First exercise
     * the parked profiles, then mode 29, then the teardown faults. */
    const int profiles = parked_count + PUT_CASES;
    for (int trial = 0; trial < profiles + 12 + DRAIN_FAULTS; ++trial) {
        const int fault = trial < profiles ? 0 : trial - profiles + 1;
        const unsigned int mode = trial < parked_count ? parked_modes[trial] : 29;
        u64 token, mapping;
        unsigned int published = 0;
        const unsigned int before = p->master_clears;

        mock_children = 1;
        rebar_pci_cmd |= PCI_COMMAND_MASTER;
        client_gr_enabled = mode == 133;
        CHECK(!nv_rs_pci_open_gp104_runtime(p, &lease, mode));
        client_gr_enabled = false;
        CHECK(!nv_rs_pci_gp104_runtime_ready(lease));
        CHECK(!nv_rs_pci_gp104_runtime_handoff(lease));
        CHECK(!mock_children && p->enables == 1 && acquired == 10 && mock_pm_pins == 1);
        CHECK(p->master_clears == before && (rebar_pci_cmd & PCI_COMMAND_MASTER));
        CHECK(nv_rs_pci_gp104_runtime_handoff(lease) == -EINVAL);
        CHECK(nv_rs_pci_gp104_compute_begin(lease, &token) == -ENODEV && !token);
        CHECK(nv_rs_pci_gp104_runtime_begin(lease, &screen) == -EBUSY && !screen.base);
        CHECK(!nv_rs_pci_dma_acquire(lease, 32));
        CHECK(nv_rs_pci_dma_acquire(lease, 32) == -EBUSY);
        CHECK(!lease->gp104_task && !nv_rs_pci_read32(lease, 0, &value));
        if (fault == 1) {
            sysfb_primary_display.screen.lfb_width--;
            CHECK(nv_rs_pci_gp104_runtime_begin(lease, &screen) == -ESTALE);
            sysfb_primary_display.screen.lfb_width++;
            CHECK(!screen.base && !p->cfg_held && p->master_clears == before);
            CHECK(nv_rs_pci_gp104_runtime_begin(lease, &screen) == -EBUSY);
        } else {
            CHECK(!nv_rs_pci_gp104_runtime_begin(lease, &screen));
            CHECK(nv_rs_pci_gp104_private_put(lease) == -EACCES);
            CHECK(p->cfg_held && p->master_clears == before + 1);
            CHECK(screen.base == 0xc1000000 && screen.resource_bytes == 8294400);
            CHECK(!nv_rs_pci_gp104_runtime_current(lease) && fixture_pci_module_refs == 1);
            CHECK(nv_rs_pci_publish_runtime_ready(lease, gp104_record_ready, &published) < 0);
            CHECK(nv_rs_pci_call_unless_suspend_revoked(lease, gp104_record_ready, &published)
                  == -ENODEV);
            CHECK(!published);
            if (!fault) {
                CHECK(nv_rs_pci_gp104_compute_end(lease, lease->gp104_ticket) == -ESTALE);
                CHECK(nv_rs_pci_gp104_bootfb_owned(lease, 0xc0000000, &screen) == -ESTALE);
                CHECK(nv_rs_pci_bar0_info(lease, &mapping, &mapping, &mapping) == -ENODEV);
                CHECK(nv_rs_pci_bus_master(lease, true) == -EACCES);
                CHECK(nv_rs_pci_bar2_map(lease, 4096) == -ENODEV);
                CHECK(nv_rs_pci_bar1_map(lease, 0, 0x200000) == -EACCES);
                CHECK(nv_rs_pci_bar1_map(lease, 0x200000, 4096) == -EACCES);
                CHECK(!nv_rs_pci_bar1_map(lease, 0x200000, 0x200000));
                gp104_echo_samples(lease);
                CHECK(nv_rs_pci_publish_runtime_ready(lease, gp104_record_ready, &published) < 0);
                CHECK(!nv_rs_pci_bar1_read32(lease, 0, &value));
                CHECK(nv_rs_pci_bar1_write32(lease, 0, 0) == -EACCES);
                CHECK(nv_rs_pci_bar1_read32(lease, 0x200000, &value) == -ERANGE);
                current = NULL;
                CHECK(nv_rs_pci_bar1_read32(lease, 0, &value) == -EACCES);
                nv_rs_pci_bar1_unmap(lease);
                CHECK(nv_rs_pci_gp104_runtime_end(lease) == -EACCES);
                current = p;
                CHECK(p->mappings == 2 && nv_rs_pci_gp104_runtime_end(lease) == -EBUSY);
                CHECK(nv_rs_pci_gp104_runtime_drain(lease) == -EBUSY && p->cfg_held);
                nv_rs_pci_bar1_unmap(lease);
                CHECK(p->mappings == 1 && nv_rs_pci_bar1_map(lease, 0x200000, 0x200000) == -EACCES);
                current = NULL;
                CHECK(nv_rs_pci_publish_runtime_ready(lease, gp104_record_ready, &published) == -EACCES);
                current = p;
                CHECK(!published);
                CHECK(nv_rs_pci_gp104_private_put(lease) == -EACCES);
                CHECK(!nv_rs_pci_publish_runtime_ready(lease, gp104_record_ready, &published));
                CHECK(nv_rs_pci_publish_runtime_ready(lease, gp104_record_ready, &published) < 0);
                CHECK(published == 1);
                CHECK((nv_rs_pci_gp104_client_current(lease, false) == 0) == (mode == 133));
                CHECK(nv_rs_pci_gp104_client_current(lease, true) < 0);
                check_private_put(lease, mode, trial - parked_count);
                if (lease->gp104_shared_active) {
                    CHECK(mode == 29 && trial > parked_count);
                    nv_rs_pci_gp104_compute_revoke(lease);
                    CHECK(nv_rs_pci_gp104_runtime_end(lease) == -ESTALE);
                    /* Test-only destruction of quarantined pins. */
                    nv_rs_pci_put(lease);
                    module_put(THIS_MODULE);
                } else {
                    CHECK(!nv_rs_pci_gp104_runtime_current(lease));
                    CHECK(!nv_rs_pci_gp104_runtime_drain(lease));
                    CHECK(!nv_rs_pci_gp104_runtime_current(lease));
                    CHECK(!nv_rs_pci_gp104_runtime_drain(lease));
                    CHECK(!nv_rs_pci_gp104_runtime_end(lease));
                    CHECK(!p->cfg_held && !fixture_pci_module_refs && acquired == 10);
                }
            } else {
                CHECK(!nv_rs_pci_bar1_map(lease, 0x200000, 0x200000));
                gp104_echo_samples(lease);
                nv_rs_pci_bar1_unmap(lease);
                if (fault == 2) p->config_bars[1] ^= 0x1000;
                if (fault == 3) nv_rs_pci_gp104_compute_revoke(lease);
                if (fault == 4) nv_rs_pci_advance_suspend_dma_gen(lease);
                if (fault == 5) rebar_pci_cmd |= PCI_COMMAND_MASTER;
                if (fault == 6) sysfb_primary_display.screen.lfb_base++;
                if (fault == 7) rebar_vga_default = NULL;
                if (fault == 8) mock_children = 1;
                if (fault < 9) {
                    CHECK(nv_rs_pci_publish_runtime_ready(lease, gp104_record_ready, &published) < 0);
                    CHECK(!published);
                } else {
                    CHECK(!nv_rs_pci_publish_runtime_ready(lease, gp104_record_ready, &published));
                    CHECK(published == 1 && !nv_rs_pci_gp104_runtime_current(lease));
                    if (fault == 9) nv_rs_pci_dma_release(lease);
                    if (fault == 10) lease->gp104_userd_echoes--;
                    if (fault == 11) lease->gp104_userd_mapped_once = false;
                    if (fault == 12) lease->bar1_length = 4096;
                    if (fault >= 13) check_interrupted_drain(lease, 0, fault - 13);
                    CHECK(nv_rs_pci_gp104_private_put(lease) < 0);
                    CHECK(nv_rs_pci_gp104_runtime_drain(lease) == -ESTALE);
                }
                CHECK(nv_rs_pci_gp104_runtime_current(lease) < 0);
                CHECK(!p->cfg_held && lease->refs.count == 2 && fixture_pci_module_refs);
                if (fault == 6) sysfb_primary_display.screen.lfb_base--;
                rebar_vga_default = p;
                gp104_config_bars(p);
                CHECK(nv_rs_pci_gp104_runtime_end(lease) == -ESTALE);
                /* Test-only destruction of the quarantined pins. */
                nv_rs_pci_put(lease);
                module_put(THIS_MODULE);
            }
        }
        CHECK(nv_rs_pci_gp104_runtime_current(lease) == -ESTALE);
        CHECK(nv_rs_pci_gp104_private_put(lease) == -EACCES);
        if (fault == 9)
            nv_rs_pci_put(lease);
        else
            drop_preparation(lease);
        CHECK(!acquired && !p->region && !mock_pm_pins && !p->enables && !backups);
    }
    mock_children = 1;
#endif
    p->pcie = false;
    requests = handoffs = 0;
    reset_rebar_mocks(p);
}

int main(void)
{
    struct pci_dev p;
    struct nv_rs_pci *lease = NULL;
    struct resource child_fb = {0};

    /* A 64-bit BAR0 shifts the PF resource indices. BAR1 failure must not
     * prevent BAR3 reassignment, and an untouched BAR3 must stay untouched. */
    p = gb202_rebar_dev();
    reset_rebar_mocks(&p);
    const int bar1 = nv_rs_pci_bar_index(&p, 1);
    const int bar3 = nv_rs_pci_bar_index(&p, 2);
    const int failures[] = {-1, bar1, bar3};
    for (size_t i = 0; i < sizeof failures / sizeof failures[0]; i++) {
        pf_fail_bar = failures[i];
        dev_debugs = pf_assign_count = 0;
        nv_rs_pci_reassign_moved_bars(&p, bar1, bar3, true);
        CHECK(pf_assign_count == 2 && pf_assign_history[0] == 2 && pf_assign_history[1] == 4);
        CHECK(dev_debugs == (pf_fail_bar >= 0));
    }
    pf_fail_bar = bar3;
    dev_debugs = pf_assign_count = 0;
    nv_rs_pci_reassign_moved_bars(&p, bar1, bar3, false);
    CHECK(pf_assign_count == 1 && pf_assign_history[0] == 2 && !dev_debugs);

    /* 1. Default VGA primary GPU: never disables PCI_COMMAND_MEMORY or releases BAR1/BAR3. */
    p = base_rebar_dev();
    reset_rebar_mocks(&p);
    rebar_vga_default = &p;
    rebar_video_primary = false;
    CHECK(!nv_rs_pci_open(&p, &lease));
    CHECK(rebar_cmd_writes == 0 && rebar_releases == 0 && rebar_resize_calls == 0);
    CHECK(rebar_pci_cmd == (PCI_COMMAND_MEMORY | 0x04));
    CHECK(pci_resource_len(&p, 1) == (256ULL << 20));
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
    CHECK(pci_resource_len(&p, 1) == (256ULL << 20));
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

    /* The current BAR is already the largest supported size, or ReBAR is hidden. */
    {
        const unsigned long masks[] = {
            (1UL << 6) | (1UL << 7) | (1UL << 8),
            1UL << 8,
            0,
        };
        for (unsigned int i = 0; i < sizeof masks / sizeof masks[0]; i++) {
            p = base_rebar_dev();
            reset_rebar_mocks(&p);
            rebar_possible_sizes = masks[i];
            CHECK(!nv_rs_pci_open(&p, &lease));
            CHECK(rebar_cmd_writes == 0 && rebar_releases == 0);
            CHECK(rebar_resize_calls == 0 && rebar_assign_calls == 0);
            CHECK(rebar_pci_cmd == (PCI_COMMAND_MEMORY | 0x04));
            CHECK(pci_resource_len(&p, 1) == (256ULL << 20));
            CHECK(dev_infos == 0 && dev_warns == 0);
            nv_rs_pci_put(lease);
        }
    }

    /* A 64 MiB BAR grows to 256 MiB when the size mask permits it. */
    p = base_rebar_dev();
    reset_rebar_mocks(&p);
    set_bar_len(&p.resource[1], 64ULL << 20);
    rebar_possible_sizes = (1UL << 6) | (1UL << 7) | (1UL << 8);
    CHECK(!nv_rs_pci_open(&p, &lease));
    CHECK(rebar_resize_calls == 1 && rebar_resize_history[0] == 8);
    CHECK(rebar_release_mask == ((1u << 1) | (1u << 3)));
    CHECK(rebar_assign_calls == 1 && pci_resource_len(&p, 1) == (256ULL << 20));
    CHECK(!(p.resource[1].flags & IORESOURCE_UNSET) && !(p.resource[3].flags & IORESOURCE_UNSET));
    CHECK(rebar_cmd_writes == 2 && rebar_pci_cmd == (PCI_COMMAND_MEMORY | 0x04));
    CHECK(dev_warns == 0);
    nv_rs_pci_put(lease);

    /* With no room for larger sizes, retain the original BARs and command. */
    p = base_rebar_dev();
    reset_rebar_mocks(&p);
    rebar_enospc_above_size = 8;
    CHECK(!nv_rs_pci_open(&p, &lease));
    CHECK(rebar_resize_calls == 2 && rebar_resize_history[0] == 14 && rebar_resize_history[1] == 12);
    CHECK(rebar_release_mask == ((1u << 1) | (1u << 3)) && rebar_assign_calls == 1);
    CHECK(pci_resource_len(&p, 1) == (256ULL << 20));
    CHECK(pci_resource_len(&p, 3) == (32ULL << 20));
    CHECK(!(p.resource[1].flags & IORESOURCE_UNSET) && !(p.resource[3].flags & IORESOURCE_UNSET));
    CHECK(rebar_cmd_writes == 2 && rebar_pci_cmd == (PCI_COMMAND_MEMORY | 0x04));
    CHECK(dev_warns == 0);
    nv_rs_pci_put(lease);

    CHECK(pci_rebar_bytes_to_size(512ULL << 10) == 0);
    CHECK(pci_rebar_bytes_to_size(65ULL << 20) == 7);
    CHECK(pci_rebar_bytes_to_size(1ULL << 51) == 31);

    /* The resize mock rejects enabled memory decoding and unsupported sizes. */
    p = base_rebar_dev();
    reset_rebar_mocks(&p);
    p.resource[1].flags |= IORESOURCE_UNSET;
    CHECK(pci_resize_resource(&p, 1, 12) == -EBUSY);
    rebar_pci_cmd &= ~PCI_COMMAND_MEMORY;
    CHECK(pci_resize_resource(&p, 1, 7) == -EINVAL);
    CHECK(pci_resource_len(&p, 1) == (256ULL << 20));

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
    CHECK(pci_resource_len(&p, 1) == (4096ULL << 20));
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
    CHECK(pci_resource_len(&p, 1) == (256ULL << 20));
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
    CHECK(pci_resource_len(&p, 1) == (256ULL << 20));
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
    struct resource fb = {.start = 0xc1000000, .end = 0xc1000000 + 8294400 - 1, .flags = IORESOURCE_MEM};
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
    set_bar_len(&p.resource[1], 256ULL << 20);
    p.resource[3].start = 0xc0000000;
    set_bar_len(&p.resource[3], 32ULL << 20);
    CHECK(!nv_rs_pci_gp104_handoff_allowed(&p));
    CHECK(nv_rs_pci_open_gp104_exclusive(&p, &lease) == -EINVAL && !lease);
    enable_resizable_bar = false;
    check_gp104_compute(&p);
    check_gp104_runtime(&p);
    check_gp104_rm_attach();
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
    CHECK(!mock_children && boot.resource_start == boot.base && boot.resource_bytes == resource_size(&fb));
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
    unsigned char *image = calloc(1, resource_size(&fb));
    CHECK(image != NULL);
    image[0] = 15;
    image[resource_size(&fb) - 1] = 31;
    for (int fault = 0; fault <= 6; ++fault) {
        mock_children = 1;
        CHECK(!nv_rs_pci_open(&p, &lease) && !nv_rs_pci_gp104_handoff(lease));
        CHECK(!nv_rs_pci_gp104_claim_framebuffer(lease, &primary));
        CHECK(!nv_rs_pci_gp104_bootfb_owned(lease, 0xc0000000, &boot));
        CHECK(boot.bar1 == 0xb0000000 && backups == 1);
        CHECK(!nv_rs_pci_gp104_image(lease, 0xc0000000, 7, image, resource_size(&fb), NV_RS_IMAGE_SAVE));
        unsigned char *copy = lease->gp104_backup;
        CHECK(copy[0] == 15 && copy[resource_size(&fb) - 1] == 31);
        if (fault == 1) image[resource_size(&fb) - 1]++;
        if (fault == 2) si->lfb_width--;
        int rc = nv_rs_pci_gp104_image(lease, 0xc0000000, fault == 3 ? 8 : 7,
                                       image, resource_size(&fb) - (fault == 4),
                                       fault == 5 ? NV_RS_IMAGE_FINISH : NV_RS_IMAGE_BEGIN);
        if (fault == 1) image[resource_size(&fb) - 1]--;
        if (fault == 2) si->lfb_width++;
        if (!fault || fault == 6) {
            CHECK(rc == 0 && lease->gp104_state == IMAGE_RETURNING);
            if (fault == 6) image[0]++;
            rc = nv_rs_pci_gp104_image(lease, 0xc0000000, 7, image, resource_size(&fb), NV_RS_IMAGE_FINISH);
            if (fault == 6) image[0]--;
        }
        if (fault) {
            CHECK(rc == -ESTALE && lease->gp104_state == IMAGE_FAILED);
            CHECK(copy[0] == 15 && copy[resource_size(&fb) - 1] == 31);
        } else {
            CHECK(!rc && lease->gp104_state == IMAGE_DONE);
            CHECK(!copy[0] && !copy[resource_size(&fb) - 1]);
        }
        CHECK(nv_rs_pci_gp104_image(lease, 0xc0000000, 7, image, resource_size(&fb), NV_RS_IMAGE_BEGIN) == -ESTALE);
        CHECK(nv_rs_pci_gp104_image(lease, 0xc0000000, 7, image, resource_size(&fb), NV_RS_IMAGE_SAVE) == -ESTALE);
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
        fb = (struct resource){.start = 0xc1000000, .end = 0xc1000000 + 8294400 - 1, .flags = IORESOURCE_MEM};
        mock_fb[0] = mock_fb[1];
        mock_children = 1;
        switch (fault) {
        case 0: mock_children = 0; break;
        case 1: mock_children = 2; break;
        case 2: fb.start++; break;
        case 3: fb.end--; break;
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
        case 16: p.resource[3].end--; break;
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
        set_bar_len(&p.resource[3], 32ULL << 20);
    }
#endif

    enable_resizable_bar = true;
    /* 9. BAR index helper. The usual layout has a 32-bit BAR0, so BAR1 is resource 1 and BAR3 is resource 3. */
    p = base_rebar_dev();
    CHECK(nv_rs_pci_bar_index(&p, 0) == 0);
    CHECK(nv_rs_pci_bar_index(&p, 1) == 1);
    CHECK(nv_rs_pci_bar_index(&p, 2) == 3);

    /* 10. RTX PRO 6000 Blackwell Server Edition (GB202, 10de:2bb5): BAR0 is 64-bit, so BAR1 is resource 2
     * (128 GiB) and BAR3 is resource 4. Resource 1 is the upper half of BAR0 and has no length. */
    p = base_rebar_dev();
    reset_rebar_mocks(&p);
    p.flags = IORESOURCE_MEM | IORESOURCE_MEM_64;
    p.resource[2].start = 0x2000000000ULL;
    set_bar_len(&p.resource[2], 128ULL << 30);
    p.resource[2].flags = IORESOURCE_MEM | IORESOURCE_MEM_64;
    p.resource[4] = p.resource[3];
    p.resource[4].start = 0x2ef064000000ULL;
    set_bar_len(&p.resource[4], 32ULL << 20);
    p.resource[1] = (struct resource){0};
    p.resource[3] = (struct resource){0};
    CHECK(nv_rs_pci_bar_index(&p, 1) == 2);
    CHECK(nv_rs_pci_bar_index(&p, 2) == 4);
    CHECK(!nv_rs_pci_open(&p, &lease));
    {
        u64 bar1_bytes = 0;
        CHECK(!nv_rs_pci_bar1_bytes(lease, &bar1_bytes));
        CHECK(bar1_bytes == (128ULL << 30));
    }
    /* The BAR1 and BAR3 mappings use resources 2 and 4, not the empty resources 1 and 3. */
    CHECK(!nv_rs_pci_bar1_map(lease, 0, 2ULL << 20) && last_iomap_bar == 2);
    nv_rs_pci_bar1_unmap(lease);
    CHECK(!nv_rs_pci_bar2_map(lease, 32ULL << 20) && last_iomap_bar == 4);
    nv_rs_pci_bar2_unmap(lease);
    CHECK(rebar_resize_calls == 0);
    nv_rs_pci_put(lease);

    /* 11. GB202 layout with a larger ReBAR size (256 GiB): the grow path releases and resizes
     * resources 2 and 4, never the empty resources 1 and 3. */
    p = gb202_rebar_dev();
    reset_rebar_mocks(&p);
    rebar_possible_sizes = (1UL << 8) | (1UL << 17) | (1UL << 18); /* 256M, 128G, 256G */
    CHECK(!nv_rs_pci_open(&p, &lease));
    CHECK(rebar_release_mask == ((1u << 2) | (1u << 4)));
    CHECK(rebar_resize_calls == 1 && rebar_resize_history[0] == 18);
    CHECK(rebar_assign_calls == 1);
    CHECK(pci_resource_len(&p, 2) == (256ULL << 30));
    CHECK(!(p.resource[2].flags & IORESOURCE_UNSET) && !(p.resource[4].flags & IORESOURCE_UNSET));
    CHECK(rebar_pci_cmd == (PCI_COMMAND_MEMORY | 0x04));
    CHECK(dev_warns == 0);
    nv_rs_pci_put(lease);

    /* 12. Linux 6.18+ zeroes the flags of a BAR it fails to assign. The rollback must see that as a
     * lost BAR1 (it has no IORESOURCE_UNSET bit), put back its flags (with IORESOURCE_MEM_64, so BAR3
     * stays at resource 4) and restore the old 128 GiB size. */
    p = gb202_rebar_dev();
    reset_rebar_mocks(&p);
    rebar_possible_sizes = (1UL << 8) | (1UL << 17) | (1UL << 18);
    rebar_assign_zeroes_bar1_flags = true;
    rebar_assign_fail_once = true;
    CHECK(!nv_rs_pci_open(&p, &lease));
    CHECK(rebar_resize_calls == 2);
    CHECK(rebar_resize_history[0] == 18 && rebar_resize_history[1] == 17);
    CHECK(rebar_assign_calls == 2);
    CHECK((p.resource[2].flags & (IORESOURCE_MEM | IORESOURCE_MEM_64)) == (IORESOURCE_MEM | IORESOURCE_MEM_64));
    CHECK(!(p.resource[2].flags & IORESOURCE_UNSET));
    CHECK(pci_resource_len(&p, 2) == (128ULL << 30));
    CHECK(nv_rs_pci_bar_index(&p, 1) == 2 && nv_rs_pci_bar_index(&p, 2) == 4);
    CHECK(!(p.resource[4].flags & IORESOURCE_UNSET));
    CHECK(rebar_pci_cmd == (PCI_COMMAND_MEMORY | 0x04));
    CHECK(dev_warns == 0);
    nv_rs_pci_put(lease);

    /* 13. The same for BAR3: flags zeroed by a failed assignment still count as unassigned, so the
     * rollback restores the old BAR1 size and BAR3 gets its flags back. */
    p = gb202_rebar_dev();
    reset_rebar_mocks(&p);
    rebar_possible_sizes = (1UL << 8) | (1UL << 17) | (1UL << 18);
    rebar_assign_zeroes_bar3_flags = true;
    rebar_assign_fail_once = true;
    CHECK(!nv_rs_pci_open(&p, &lease));
    CHECK(rebar_resize_calls == 2);
    CHECK(rebar_resize_history[0] == 18 && rebar_resize_history[1] == 17);
    CHECK(rebar_assign_calls == 2);
    CHECK((p.resource[4].flags & IORESOURCE_MEM) && !(p.resource[4].flags & IORESOURCE_UNSET));
    CHECK(pci_resource_len(&p, 4) == (32ULL << 20));
    CHECK(rebar_pci_cmd == (PCI_COMMAND_MEMORY | 0x04));
    CHECK(dev_warns == 0);
    nv_rs_pci_put(lease);

    /* 14. BAR1 zeroed and no resize to undo (the resize failed with -EIO): BAR1 keeps its 128 GiB size and
     * its flags for a later assignment, and the warning says it is still unassigned. */
    p = gb202_rebar_dev();
    reset_rebar_mocks(&p);
    rebar_possible_sizes = (1UL << 8) | (1UL << 17) | (1UL << 18);
    rebar_resize_error_size = 18;
    rebar_assign_zeroes_bar1_flags = true;
    rebar_assign_fail_once = true;
    CHECK(!nv_rs_pci_open(&p, &lease));
    CHECK(rebar_resize_calls == 1 && rebar_assign_calls == 1);
    CHECK((p.resource[2].flags & (IORESOURCE_MEM | IORESOURCE_MEM_64 | IORESOURCE_UNSET)) ==
          (IORESOURCE_MEM | IORESOURCE_MEM_64 | IORESOURCE_UNSET));
    CHECK(pci_resource_len(&p, 2) == (128ULL << 30));
    CHECK(nv_rs_pci_bar_index(&p, 2) == 4);
    CHECK(rebar_pci_cmd == (PCI_COMMAND_MEMORY | 0x04));
    CHECK(dev_warns == 1);
    nv_rs_pci_put(lease);

    /* 15. The grow resize works, the assignment resets BAR1, and the resize back to 128 GiB fails before it
     * writes the ReBAR register: the card still decodes 256 GiB, so BAR1 must be put back at 256 GiB, not at
     * the old size, before the second assignment. */
    p = gb202_rebar_dev();
    reset_rebar_mocks(&p);
    rebar_possible_sizes = (1UL << 8) | (1UL << 17) | (1UL << 18);
    rebar_resize_error_size = 17;
    rebar_assign_zeroes_bar1_flags = true;
    rebar_assign_fail_once = true;
    CHECK(!nv_rs_pci_open(&p, &lease));
    CHECK(rebar_resize_calls == 2 && rebar_resize_history[0] == 18 && rebar_resize_history[1] == 17);
    CHECK(rebar_assign_calls == 2);
    CHECK((p.resource[2].flags & (IORESOURCE_MEM | IORESOURCE_MEM_64)) == (IORESOURCE_MEM | IORESOURCE_MEM_64));
    CHECK(!(p.resource[2].flags & IORESOURCE_UNSET));
    CHECK(pci_resource_len(&p, 2) == (256ULL << 30));
    CHECK(nv_rs_pci_bar_index(&p, 2) == 4);
    CHECK(dev_warns == 1);
    nv_rs_pci_put(lease);

    /* 16. As 15, but every assignment resets BAR1: the second reset must also restore 256 GiB. */
    p = gb202_rebar_dev();
    reset_rebar_mocks(&p);
    rebar_possible_sizes = (1UL << 8) | (1UL << 17) | (1UL << 18);
    rebar_resize_error_size = 17;
    rebar_assign_zeroes_bar1_flags = true;
    CHECK(!nv_rs_pci_open(&p, &lease));
    CHECK(rebar_resize_calls == 2 && rebar_assign_calls == 2);
    CHECK((p.resource[2].flags & (IORESOURCE_MEM | IORESOURCE_MEM_64 | IORESOURCE_UNSET)) ==
          (IORESOURCE_MEM | IORESOURCE_MEM_64 | IORESOURCE_UNSET));
    CHECK(pci_resource_len(&p, 2) == (256ULL << 30));
    CHECK(dev_warns == 2);
    nv_rs_pci_put(lease);

    /* 17. The resize back to 128 GiB works but the second assignment resets BAR1 again: it comes back at
     * 128 GiB, the size the card now decodes. */
    p = gb202_rebar_dev();
    reset_rebar_mocks(&p);
    rebar_possible_sizes = (1UL << 8) | (1UL << 17) | (1UL << 18);
    rebar_assign_zeroes_bar1_flags = true;
    CHECK(!nv_rs_pci_open(&p, &lease));
    CHECK(rebar_resize_calls == 2 && rebar_resize_history[1] == 17 && rebar_assign_calls == 2);
    CHECK(p.resource[2].flags & IORESOURCE_UNSET);
    CHECK(pci_resource_len(&p, 2) == (128ULL << 30));
    CHECK(dev_warns == 1);
    nv_rs_pci_put(lease);

    /* 18. PCI_COMMAND cannot be read: nothing is released or resized, and BAR1 keeps its 128 GiB placement. */
    p = gb202_rebar_dev();
    reset_rebar_mocks(&p);
    rebar_possible_sizes = (1UL << 8) | (1UL << 17) | (1UL << 18);
    rebar_cmd_read_fail = true;
    CHECK(!nv_rs_pci_open(&p, &lease));
    CHECK(rebar_resize_calls == 0 && rebar_releases == 0 && rebar_cmd_writes == 0);
    CHECK(!(p.resource[2].flags & IORESOURCE_UNSET) && pci_resource_len(&p, 2) == (128ULL << 30));
    CHECK(dev_warns == 1 && dev_errs == 0);
    nv_rs_pci_put(lease);

    /* 19. Memory decoding cannot be turned off: nothing is released or resized. */
    p = gb202_rebar_dev();
    reset_rebar_mocks(&p);
    rebar_possible_sizes = (1UL << 8) | (1UL << 17) | (1UL << 18);
    rebar_cmd_write_fail_at = 1;
    CHECK(!nv_rs_pci_open(&p, &lease));
    CHECK(rebar_resize_calls == 0 && rebar_releases == 0 && rebar_cmd_writes == 1);
    CHECK(rebar_pci_cmd & PCI_COMMAND_MEMORY);
    CHECK(!(p.resource[2].flags & IORESOURCE_UNSET) && pci_resource_len(&p, 2) == (128ULL << 30));
    CHECK(dev_warns == 1 && dev_errs == 0);
    nv_rs_pci_put(lease);

    /* 20. The grow works but PCI_COMMAND cannot be written back: probe fails instead of running with memory
     * decoding off. */
    p = gb202_rebar_dev();
    reset_rebar_mocks(&p);
    rebar_possible_sizes = (1UL << 8) | (1UL << 17) | (1UL << 18);
    rebar_cmd_write_fail_at = 2;
    lease = NULL;
    CHECK(nv_rs_pci_open(&p, &lease) == -EIO);
    CHECK(lease == NULL && rebar_resize_calls == 1 && rebar_cmd_writes == 2);
    CHECK(dev_errs == 1);

    CHECK(allocations == 0 && warnings == 0);
    printf("{\"production_rebar_checks\":%u,\"physical_device_access\":false}\n", checks);
    return 0;
}
