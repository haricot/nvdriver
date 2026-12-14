// SPDX-License-Identifier: MIT
/* Real probe control flow, fake configuration and FIFO reads only. */
#include <assert.h>
#include <errno.h>
#include <stdint.h>
#include <stddef.h>

typedef uint32_t u32;
typedef uint16_t u16;
#define U16_MAX UINT16_MAX
enum { PCI_D0, PCI_COMMAND = 4, PCI_COMMAND_MEMORY = 2, PCI_COMMAND_MASTER = 4,
       PCI_EXP_DEVSTA = 10, PCI_EXP_DEVSTA_TRPND = 32 };
struct pci_dev {
    int current_state, pcie, fault, reads;
    u16 words[6];
};
struct nv_rs_pci {
    int drains, samples, drain_rc, fifo_rc;
    unsigned n;
    u32 keys[6], values[6];
};

static int pci_is_pcie(struct pci_dev *p) { return p->pcie; }
static int pci_read_config_word(struct pci_dev *p, int key, u16 *v)
{
    int i = p->reads++;
    assert(i < 6 && key == (i % 2 ? PCI_EXP_DEVSTA : PCI_COMMAND));
    *v = p->words[i];
    return p->fault == i;
}
#define pcie_capability_read_word pci_read_config_word
static int nv_rs_pci_quiesce_dma(struct nv_rs_pci *lease)
{
    assert(lease->n == 2 && !lease->samples && !lease->drains);
    lease->drains++;
    return lease->drain_rc;
}
static int nv_rs_gp104_fifo_observe(struct nv_rs_pci *lease, void *scratch)
{
    assert(scratch && lease->drains == 1 && !lease->drain_rc && !lease->samples);
    assert(lease->n == 4 && lease->keys[3] == 0x4c470403 && lease->values[3] == 2);
    lease->samples++;
    return lease->fifo_rc;
}
static void nv_rs_bringup_note(struct nv_rs_pci *lease, u32 key, u32 value)
{
    unsigned n = lease->n++;
    assert(n < 6);
    lease->keys[n] = key;
    lease->values[n] = value;
}
#include "../../kernel-open/nvidia/gp104_dma_observe.h"

static struct pci_dev fixture(void)
{
    return (struct pci_dev){PCI_D0, 1, -1, 0, {6, 32, 2, 0, 2, 0}};
}
static void check(struct pci_dev p, int drain, int fifo, int rc,
                  int reads, int drains, int samples)
{
    struct nv_rs_pci lease = {.drain_rc = drain, .fifo_rc = fifo};
    u32 scratch[80] = {0};

    assert(nv_rs_dma_observe_once(&p, &lease, scratch) == rc);
    assert(p.reads == reads && lease.drains == drains && lease.samples == samples);
    if (!rc) {
        assert(lease.n == 6 && lease.values[1] == 0x00200006);
        assert(lease.keys[4] == 0x4c470481 && lease.values[4] == 0);
        assert(lease.keys[5] == 0x4c470404 && lease.values[5] == 2);
    }
}
int main(void)
{
    struct pci_dev p = fixture();
    check(p, 0, 0, 0, 6, 1, 1);
    check(p, -ETIMEDOUT, 0, -ETIMEDOUT, 2, 1, 0);
    check(p, -EIO, 0, -EIO, 2, 1, 0);
    check(p, 0, -ESTALE, -ESTALE, 6, 1, 1);
    p.current_state = 1;
    check(p, 0, 0, -EIO, 0, 0, 0);
    p = fixture();
    p.pcie = 0;
    check(p, 0, 0, -EIO, 0, 0, 0);
    for (int i = 0; i < 6; ++i) {
        p = fixture();
        p.fault = i;
        check(p, 0, 0, -EIO, i + 1, i >= 2, i >= 4);
        p.fault = -1;
        p.words[i] = U16_MAX;
        check(p, 0, 0, -EIO, i + 1, i >= 2, i >= 4);
        if (!(i % 2)) {
            p.words[i] = 0;
            check(p, 0, 0, -EIO, i + 1, i >= 2, i >= 4);
        }
        if (i >= 2) {
            p.words[i] = i % 2 ? PCI_EXP_DEVSTA_TRPND : 6;
            check(p, 0, 0, -EBUSY, i < 4 ? 4 : 6, 1, i >= 4);
        }
    }
    return 0;
}
