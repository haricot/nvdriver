# SPDX-License-Identifier: MIT
"""Compile GP104 DMA admission, cache and cleanup against offline PCI/page mocks."""
from pathlib import Path
import re
import runpy
import subprocess
import tempfile
import unittest

BASE = runpy.run_path(str(Path(__file__).with_name("test_rm_runtime_open.py")))
INCLUDE = BASE["INCLUDE"]
function = BASE["function"]


def rm_front(rm, name):
    """Run the actual RM rejection and fallback blocks up to the mapping backend."""
    body = function(rm, "u32 " + name + "(u32 gpu_id, u64 token, u64 " +
                    ("page_index, u64 *dma_out)\n{" if name.endswith("_dma") else
                     "start_page, u64 count, u64 *dmas_out)\n{"))
    args, _ = body.split("\n{", 1)
    start = body.index("    mutex_lock(&nv_rs_rmapi_alloc_lock);")
    end = body.index("    dm = nv_rs_dma_reg_find(", start)
    # The prologue reserves local scratch space for the much larger SG mapping
    # backend. Exercise the guards with valid output storage and one page.
    return args + "\n{\n" + ("    u64 i;\n" if name.endswith("_batch") else "") + """
    struct device *dev = nv_rs_rmapi_gpu_device_get(gpu_id);
    struct nv_rs_rmapi_alloc *alloc;
""" + body[start:end] + """
    mutex_unlock(&nv_rs_rmapi_alloc_lock);
    put_device(dev);
    return REACHED_BACKEND;
}
"""


def source():
    rm = (INCLUDE / "rmapi_node.c").read_text()
    uvm = (INCLUDE / "uvm_node.c").read_text()
    macros = re.findall(r"^#define NV_RS_STATUS_(?:INVALID_ARGUMENT|OBJECT_NOT_FOUND) .+$", rm, re.M)
    assert len(macros) == 2
    return "\n".join([
        "\n".join(macros), MOCK,
        function(rm, "bool nv_rs_gp104_dma_device(u32 gpu_id, struct device *dev)\n{"),
        function(uvm, "struct nv_rs_uvm_cpu_dma_record {") + ";",
        CACHE,
        function(uvm, "void *nv_rs_uvm_dev_get(u32 gpu_id)\n{"),
        function(uvm, "void nv_rs_uvm_dev_put(void *dev_ptr)\n{"),
        function(uvm, "u64 nv_rs_uvm_cpu_to_dma(u32 gpu_id, void *cpu_ptr)\n{"),
        function(uvm, "int nv_rs_uvm_cached_dma_prefix(u32 gpu_id, void *const *cpu_pages, u64 first_dma, u32 count)\n{"),
        function(uvm, "static void nv_rs_uvm_unmap_cpu_dma(void *cpu_ptr)\n{"),
        RM,
        function(rm, "u32 nv_rs_rmapi_os_page_dma_peek_batch(u32 gpu_id, u64 token, u64 start_page, u64 count, u64 *dmas_out)\n{"),
        rm_front(rm, "nv_rs_rmapi_os_page_dma"),
        rm_front(rm, "nv_rs_rmapi_os_page_dma_batch"),
        CHECKS,
    ])


class ClientDma(unittest.TestCase):
    def test_gp104_dma(self):
        with tempfile.TemporaryDirectory() as work:
            exe = Path(work) / "client-dma"
            subprocess.run(
                ["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-x", "c", "-", "-o", str(exe)],
                input=source(), text=True, check=True, timeout=20,
            )
            for case in ("owner", "cache", "unavailable", "stale", "zero", "mapping-error",
                         "insert-error", "collision", "collision-device", "collision-page",
                         "ordinary", "rm-fallback"):
                with self.subTest(case=case):
                    subprocess.run([exe, case], check=True, timeout=5)


MOCK = r"""
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
typedef uint32_t u32;
typedef uint64_t u64, dma_addr_t;
enum { GPU=0x100, NV_RS_RMAPI_MAX_GPUS=2, PAGE_SIZE=4096, DMA_BIDIRECTIONAL=1 };
struct device { int refs; };
struct page { int refs; };
static struct device devs[2], *selected = &devs[0];
static struct page pages[3];
static int owner, other;
static struct { int *owner; u32 minor, generation; } gp104_session = {&owner, 1, 7};
struct nv_rs_rmapi_gpu_node {
    bool live;
    u32 gpu_id, generation;
    int *owner;
    struct device *dev;
};
static struct nv_rs_rmapi_gpu_node nv_rs_rmapi_gpu_nodes[] = {
    {false, 0, 0, NULL, NULL}, {true, GPU, 7, &owner, &devs[0]}
};
#define node1 nv_rs_rmapi_gpu_nodes[1]
static bool nv_rs_uvm_cpu_dma_lock, nv_rs_rmapi_alloc_lock, nv_rs_rmapi_gpu_dev_lock;
static void mutex_lock(bool *l) { assert(!*l); *l=true; }
static void mutex_unlock(bool *l) { assert(*l); *l=false; }
#define spin_lock_irqsave(l,f) do { (f)=3; mutex_lock(l); } while (0)
#define spin_unlock_irqrestore(l,f) do { assert((f)==3); mutex_unlock(l); } while (0)
static bool exclusive=true, stale;
static unsigned queries, negotiations, physical, maps, unmaps, inserts;
static dma_addr_t next=0x880000, last;
static bool gp104_session_enabled(void) { return exclusive; }
static struct device *nv_rs_rmapi_gpu_device_get(u32 id) {
    (void)id;
    queries++;
    if (selected) selected->refs++;
    return selected;
}
static void put_device(struct device *d) { assert(d && d->refs-- > 0); }
static void get_page(struct page *p) { assert(p); p->refs++; }
static void put_page(struct page *p) { assert(p && p->refs-- > 0); }
static struct page *virt_to_page(void *p) { assert(p); return p; }
static u64 page_to_pfn(struct page *p) { physical++; return 0x120 + (p-pages); }
#define PFN_PHYS(n) ((n)*PAGE_SIZE)
#define page_to_phys(p) PFN_PHYS(page_to_pfn(p))
static u32 nv_rs_rmapi_gpu_dma_bits(u32 id) { assert(id==GPU); return 40; }
static void nv_rs_rmapi_gpu_negotiate_dma(u32 id,u32 bits) {
    assert(!exclusive && id==GPU && bits==40); negotiations++;
}
static dma_addr_t dma_map_page(struct device *d,struct page *p,int off,u64 size,int dir) {
    assert(!nv_rs_uvm_cpu_dma_lock && d->refs>0 && p->refs>0);
    assert(!off && size==PAGE_SIZE && dir==DMA_BIDIRECTIONAL);
    maps++;
    if (stale) node1.generation++;
    return next;
}
static bool dma_mapping_error(struct device *d,dma_addr_t a) {
    assert(d->refs>0); return a==UINT64_MAX;
}
static void dma_unmap_page(struct device *d,dma_addr_t a,u64 size,int dir) {
    assert(!nv_rs_uvm_cpu_dma_lock && d->refs>0 && a!=UINT64_MAX);
    assert(size==PAGE_SIZE && dir==DMA_BIDIRECTIONAL);
    unmaps++; last=a;
}
"""

CACHE = r"""
typedef struct nv_rs_uvm_cpu_dma_record Record;
static Record records[3];
static enum { NORMAL, FAIL, RACE, OLD_DEV, OLD_PAGE } insertion;
static Record *find(void *p,u32 id) {
    assert(nv_rs_uvm_cpu_dma_lock);
    for (unsigned i=0;i<3;i++)
        if (records[i].cpu_ptr==p && records[i].gpu_id==id) return &records[i];
    return NULL;
}
static bool nv_rs_uvm_dma_find(void *p,u32 id,u64 *out) {
    Record *r=find(p,id);
    if (!r) return false;
    *out=r->dma; return true;
}
static bool nv_rs_uvm_dma_matches(void *p,struct page *page,u32 id,struct device *d,u64 a) {
    Record *r=find(p,id);
    return r && d && page && a && r->page==page && r->dev==d && r->dma==a;
}
static int nv_rs_uvm_dma_insert(void *p,struct page *page,u32 id,struct device *d,u64 a,u64 *out) {
    assert(!find(p,id)); inserts++;
    if (insertion==FAIL) return -ENOMEM;
    Record *r=&records[page-pages];
    assert(!r->cpu_ptr);
    *r=(Record){p,page,id,d,a};
    if (insertion==NORMAL) return 0;
    /* Another thread won the insertion and owns its own references. */
    if (insertion==OLD_DEV) r->dev=&devs[1];
    if (insertion==OLD_PAGE) r->page=&pages[2];
    r->dev->refs++; get_page(r->page);
    *out=r->dma=a+0x200000;
    return 1;
}
static bool nv_rs_uvm_dma_pop_cpu(void *p,Record *out) {
    Record *r=find(p,GPU);
    if (!r) return false;
    *out=*r; *r=(Record){0}; return true;
}
static int nv_rs_uvm_dma_cached_prefix(void *const *v,u32 id,u64 first,u32 count) {
    assert(v && count && count<=32 && nv_rs_uvm_cpu_dma_lock);
    if (!first) return -1;
    for (u32 i=0;i<count;i++) {
        u64 a,expected=first+(u64)i*PAGE_SIZE;
        if (expected<first || !v[i]) return -1;
        if (!nv_rs_uvm_dma_find(v[i],id,&a)) return (int)i;
        if (a!=expected) return -1;
    }
    return (int)count;
}
"""

RM = r"""
enum { REACHED_BACKEND=0xface };
struct nv_rs_rmapi_dma_map { int unused; };
struct nv_rs_rmapi_alloc {
    u64 count;
    bool external_dma;
    u32 external_gpu_id;
    struct page *pages[2];
    u64 external_dma_addrs[2];
};
static struct nv_rs_rmapi_alloc allocation={2,false,GPU,{pages,pages+1},{0x990000,0x991000}};
static u64 nv_rs_rmapi_extra_charge_need;
static bool nv_rs_rmapi_extra_charge_user_pinned;
static struct nv_rs_rmapi_alloc *nv_rs_rmapi_alloc_find(u64 token) {
    assert(nv_rs_rmapi_alloc_lock);
    return token==42 ? &allocation : NULL;
}
static bool nv_rs_rmapi_gpu_device_live(u32 id,struct device *d) {
    return id==GPU && d==selected;
}
static struct nv_rs_rmapi_dma_map *nv_rs_dma_reg_find(struct nv_rs_rmapi_alloc *a,u32 id,struct device *d) {
    assert(a==&allocation && id==GPU && d==selected); return NULL;
}
static bool nv_rs_rmapi_dma_read_mapped(struct nv_rs_rmapi_dma_map *map,u64 first,u64 n,
                                        u64 *out,bool peek,u32 *rc) {
    (void)map; (void)first; (void)n; (void)out; (void)peek; (void)rc;
    assert(0); return false;
}
"""

CHECKS = r"""
static void clear(void) {
    assert(!nv_rs_rmapi_gpu_dev_lock && !nv_rs_uvm_cpu_dma_lock && !nv_rs_rmapi_alloc_lock);
    assert(!devs[0].refs && !devs[1].refs);
    for (unsigned i=0;i<3;i++) assert(!pages[i].refs && !records[i].cpu_ptr);
}
static void guard(u32 rc,u64 value) {
    u64 out=0;
    assert(nv_rs_rmapi_os_page_dma(GPU,42,1,&out)==rc && out==value);
    clear(); out=0;
    assert(nv_rs_rmapi_os_page_dma_batch(GPU,42,1,1,&out)==rc && out==value);
    clear(); out=0;
    u32 peek=rc==REACHED_BACKEND ? NV_RS_STATUS_OBJECT_NOT_FOUND : rc;
    assert(nv_rs_rmapi_os_page_dma_peek_batch(GPU,42,1,1,&out)==peek && out==value);
    clear();
}
int main(int argc,char **argv) {
    assert(argc==2);
    void *v[]={pages,pages+1,pages+2};
    const char *test=argv[1];
    if (!strcmp(test,"owner")) {
        assert(nv_rs_gp104_dma_device(GPU,selected));
        assert(!nv_rs_gp104_dma_device(GPU,NULL));
        assert(!nv_rs_gp104_dma_device(GPU+1,selected));
        assert(!nv_rs_gp104_dma_device(GPU,devs+1));
        node1.gpu_id++; assert(!nv_rs_gp104_dma_device(GPU,selected)); node1.gpu_id--;
        node1.live=false; assert(!nv_rs_gp104_dma_device(GPU,selected)); node1.live=true;
        node1.generation++; assert(!nv_rs_gp104_dma_device(GPU,selected)); node1.generation--;
        node1.owner=&other; assert(!nv_rs_gp104_dma_device(GPU,selected)); node1.owner=&owner;
        gp104_session.owner=NULL; assert(!nv_rs_gp104_dma_device(GPU,selected)); gp104_session.owner=&owner;
        gp104_session.minor=NV_RS_RMAPI_MAX_GPUS;
        assert(!nv_rs_gp104_dma_device(GPU,selected));
    } else if (!strcmp(test,"cache")) {
        const u64 first=next;
        assert(!nv_rs_uvm_cpu_to_dma(GPU,NULL));
        assert(nv_rs_uvm_cached_dma_prefix(GPU,v,first,33)==-1 && !queries);
        assert(nv_rs_uvm_cached_dma_prefix(GPU,v,first,2)==0);
        assert(nv_rs_uvm_cpu_to_dma(GPU,v[0])==first);
        assert(nv_rs_uvm_cpu_to_dma(GPU,v[0])==first && maps==1);
        assert(nv_rs_uvm_cached_dma_prefix(GPU,v,first,2)==1);
        next+=PAGE_SIZE;
        assert(nv_rs_uvm_cpu_to_dma(GPU,v[1])==next);
        assert(nv_rs_uvm_cached_dma_prefix(GPU,v,first,2)==2);
        assert(nv_rs_uvm_cached_dma_prefix(GPU,v,next,2)==-1);
        records[1].dev=devs+1;
        assert(nv_rs_uvm_cached_dma_prefix(GPU,v,first,2)==-1);
        assert(!nv_rs_uvm_cpu_to_dma(GPU,v[1]));
        records[1].dev=devs; records[1].page=pages+2;
        assert(nv_rs_uvm_cached_dma_prefix(GPU,v,first,2)==-1);
        assert(!nv_rs_uvm_cpu_to_dma(GPU,v[1]));
        records[1].page=pages+1;
        node1.generation++;
        assert(!nv_rs_uvm_cpu_to_dma(GPU,v[0]));
        assert(nv_rs_uvm_cached_dma_prefix(GPU,v,first,1)==-1);
        assert(maps==2 && !unmaps && inserts==2 && devs[0].refs==2);
        nv_rs_uvm_unmap_cpu_dma(v[0]); nv_rs_uvm_unmap_cpu_dma(v[0]);
        nv_rs_uvm_unmap_cpu_dma(v[1]);
        assert(unmaps==2 && last==next);
    } else if (!strcmp(test,"rm-fallback")) {
        guard(REACHED_BACKEND,0);
        selected=NULL;
        guard(NV_RS_STATUS_INVALID_ARGUMENT,0);
        selected=devs+1;
        guard(NV_RS_STATUS_INVALID_ARGUMENT,0);
        selected=devs; node1.generation++;
        guard(NV_RS_STATUS_INVALID_ARGUMENT,0);
        node1.generation--; allocation.external_dma=true;
        guard(NV_RS_STATUS_INVALID_ARGUMENT,0);
        assert(!physical);
        exclusive=false;
        guard(0,0x991000);
        allocation.external_dma=false; selected=NULL;
        guard(0,0x121000);
        assert(physical==3);
    } else if (!strcmp(test,"unavailable")) {
        selected=NULL;
        assert(!nv_rs_uvm_cpu_to_dma(GPU,v[0]));
        assert(nv_rs_uvm_cached_dma_prefix(GPU,v,next,1)==-1);
        selected=devs+1;
        assert(!nv_rs_uvm_cpu_to_dma(GPU,v[0]));
        assert(!physical && !maps);
    } else if (!strcmp(test,"ordinary")) {
        exclusive=false; selected=NULL;
        assert(nv_rs_uvm_cpu_to_dma(GPU,v[0])==0x120000 && physical==1);
        selected=devs;
        assert(nv_rs_uvm_cpu_to_dma(GPU,v[0])==next && negotiations==1);
        selected=NULL;
        assert(nv_rs_uvm_cpu_to_dma(GPU,v[0])==next);
        assert(nv_rs_uvm_cached_dma_prefix(GPU,v,next,1)==1);
        assert(queries==2 && maps==1);
        nv_rs_uvm_unmap_cpu_dma(v[0]); assert(unmaps==1);
    } else {
        if (!strcmp(test,"stale")) stale=true;
        else if (!strcmp(test,"zero")) next=0;
        else if (!strcmp(test,"mapping-error")) next=UINT64_MAX;
        else if (!strcmp(test,"insert-error")) insertion=FAIL;
        else if (!strcmp(test,"collision")) insertion=RACE;
        else if (!strcmp(test,"collision-device")) insertion=OLD_DEV;
        else if (!strcmp(test,"collision-page")) insertion=OLD_PAGE;
        else assert(0);
        assert(nv_rs_uvm_cpu_to_dma(GPU,v[0])==(insertion==RACE ? next+0x200000 : 0));
        assert(maps==1 && unmaps==(next!=UINT64_MAX));
        assert(inserts==(!stale && next && next!=UINT64_MAX));
        if (unmaps) assert(last==next);
        if (insertion>=RACE) {
            assert(records[0].cpu_ptr==v[0]);
            nv_rs_uvm_unmap_cpu_dma(v[0]);
            assert(unmaps==2 && last==next+0x200000);
        }
    }
    if (exclusive) assert(!physical && !negotiations);
    clear();
    return 0;
}
"""


if __name__ == "__main__":
    unittest.main()
