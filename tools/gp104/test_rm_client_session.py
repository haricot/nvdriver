# SPDX-License-Identifier: MIT
"""Compile the offline Max-Q admission and production C lifecycle with a fake owner."""
from pathlib import Path
import json
import os
import runpy
import struct
import subprocess
import tempfile
import unittest

HOME = Path(__file__).resolve().parent
BASE = runpy.run_path(str(HOME / "test_rm_runtime_open.py"))
N = BASE["INCLUDE"]
function = BASE["function"]

MOCK = r"""
#include <stdio.h>
#include "ioctl_policy.h"

struct mm_struct { int refs; } first_mm, second_mm;
struct pid { int refs; } first_pid, second_pid;
struct task_struct {
    struct mm_struct *mm;
    struct pid *tgid;
} leader = {&first_mm, &first_pid};
#define current (&leader)
#define get_pid(p) ((p)->refs++, (p))
#define put_pid(p) assert(--(p)->refs == 0)
#define task_tgid(t) ((t)->tgid)
#define mmgrab(p) assert(++(p)->refs == 1)
#define mmdrop(p) assert(--(p)->refs == 0)
#define WARN_ON_ONCE(x) (x)
#define READ_ONCE(v) (v)
#define WRITE_ONCE(v,x) ((v)=(x))
#define U32_MAX UINT32_MAX
static bool admin = true, profile = true, requested;
bool nv_rs_gp104_session_requested(void) { return requested; }
#define capable(c) admin
static inline void *memchr_inv(const void *p, int c, size_t n) {
    const u8 *b = p;
    for (size_t i=0; i<n; ++i)
        if (b[i] != c) return (void *)(b+i);
    return NULL;
}
#define NV_RS_PCI_DRIVER_H
static bool nv_rs_gp104_rm_client_gr(void) { return profile; }
#include "gp104_rm_session.h"
static int gp104_session_get_locked(bool control);
#define nv_rs_rmapi_node_lock() nv_rs_rmapi_lock_acquire()
#define nv_rs_rmapi_node_unlock() mutex_unlock(NULL)
#define ARCH_KMALLOC_MINALIGN 64
#define nv_rs_uvm_file_align() 8u
#define nv_rs_uvm_file_size() 16u
#define kzalloc(n,g) calloc(1,n)
#define kvzalloc(n,g) calloc(1,n)
#undef kvfree
#define kvfree(p) free(p)
static bool deny_uvm;
static int nv_rs_uvm_file_init(void *state) {
    assert(state && locks==1);
    return deny_uvm?-ENOMEM:0;
}
static void nv_rs_uvm_file_release(void *state) {
    assert(state && locks==2);
}
#define compat_chardev_major 1
#define imajor(i) 0
#define NV_RS_NV_MAJOR 195
#define smp_load_acquire(p) true
"""

CHECK = r"""
static int nv_rs_gpu_owner_runtime_start(struct nv_rs_gpu_owner *o) {
    assert(!locks && o == &owner && gpu0.runtime_start_users == 1);
    assert(gp104_session.starting && !nv_rs_gp104_session_current());
    starts++;
    return test("start-error") ? -EIO : 0;
}
static int nv_rs_gpu_owner_runtime_stop(struct nv_rs_gpu_owner *o) {
    assert(!locks && o == &owner && gpu0.runtime_start_users == 1);
    struct file other = {0};
    assert(nv_rs_rmapi_open(NULL,&other) == (gp104_session.files ? -EACCES : -EBUSY));
    stops++;
    return test("stop-error") ? -EIO : 0;
}
static struct file uvm;
static int uvm_open_fake(void) {
    return nv_rs_uvm_open(NULL,&uvm);
}
static int uvm_close_fake(void) {
    return nv_rs_uvm_release(NULL,&uvm);
}
static void traces(void) {
    u32 h[4];
    u8 top[16384];
    struct nv_rs_request req;
    while (fread(h,sizeof h,1,stdin)==1) {
        assert(h[2]<=sizeof top && fread(top,1,h[2],stdin)==h[2]);
        if (h[0]==2) {
            assert(gp104_session_uvm(h[1]) == !h[3]);
        } else {
            assert(!nv_rs_plan(h[1],1,NULL,&req));
            assert(req.size==h[2]);
            assert(gp104_session_wire(h[0],req.command,req.size));
            assert(!gp104_session_wire(h[0],req.command,req.size+1));
            assert(gp104_session_top(h[0],req.command,top)==!h[3]);
            if (req.command==0x2a || req.command==0x2b) {
                top[req.command==0x2a?12:24]=1;
                assert(!gp104_session_top(h[0],req.command,top));
            }
        }
    }
}
int main(int argc, char **argv) {
    struct file ctl={0}, other={0}, aux={0};
    assert(argc==2);
    scenario=argv[1];
    assert(!gp104_session_enabled());
    trial=true;
    assert(!gp104_session_enabled());
    requested=true;
    trial=false;
    assert(!gp104_session_enabled());
    trial=true;
    profile=false;
    assert(!gp104_session_enabled());
    profile=true;
    assert(gp104_session_enabled());
    for (u32 i=0; i<2; ++i) {
        u32 top[8]={0,0,i ? 0x2080200a : 0x20801702,0,0,0,i ? 8 : 4,0};
        assert(gp104_session_top(true,0x2a,(u8 *)top));
        assert(!gp104_session_top(false,0x2a,(u8 *)top));
        top[3]=4;
        assert(!gp104_session_top(true,0x2a,(u8 *)top));
        top[3]=0;
        top[6]--;
        assert(!gp104_session_top(true,0x2a,(u8 *)top));
        top[6]+=2;
        assert(!gp104_session_top(true,0x2a,(u8 *)top));
    }
    assert(!gp104_session_wire(true,0xc9,4));
    assert(!gp104_session_wire(false,0xd6,8));
    assert(!gp104_session_wire(false,0xd5,8));
    assert(!gp104_session_uvm(0x4e520001));
    /* Wire format only. UVM must still validate both mappings. */
    assert(gp104_session_uvm(0x44));
    assert(gp104_session_uvm(0x48));
    assert(gp104_session_uvm(0x17) && gp104_session_uvm(0x18));
    assert(!gp104_session_uvm(0x10018));
    {
        struct nv_rs_request req;
        u32 top[14]={0,0,0x71,0x71,0x40001010};
        assert(!nv_rs_plan(0xc0384627,1,NULL,&req));
        assert(req.command==0x27 && req.size==sizeof top);
        assert(gp104_session_wire(false,0x27,sizeof top));
        assert(!gp104_session_wire(true,0x27,sizeof top));
        assert(!gp104_session_wire(false,0x27,48));
        assert(!gp104_session_wire(false,0x27,55));
        assert(!gp104_session_wire(false,0x27,57));
        assert(gp104_session_top(false,0x27,(u8 *)top));
        assert(!gp104_session_top(true,0x27,(u8 *)top));
        assert(!gp104_session_top(false,0x2b,(u8 *)top));
        for (u32 bit=0;bit<32;bit++) {
            top[3]=0x71u^(1u<<bit);
            assert(!gp104_session_top(false,0x27,(u8 *)top));
        }
        assert(gp104_session_uvm(0x27));
        assert(!gp104_session_uvm(0xc0384627));
    }
    assert(!gp104_session_uvm(0x45));
    assert(gp104_session_uvm(0x41));
    assert(!gp104_session_uvm(0x10041));
    assert(!gp104_session_uvm(0x47));
    assert(!gp104_session_uvm(0x10048));
    assert(!gp104_session_uvm(0x10044));
    {
        u32 alloc[12] = {1, 2, 3, 0x83de, 4};
        assert(gp104_session_top(true,0x2b,(u8 *)alloc));
        assert(!gp104_session_top(false,0x2b,(u8 *)alloc));
        for (u32 i=0; i<5; i++) {
            if (i==2 || i==3) continue;
            u32 saved=alloc[i];
            alloc[i]=0;
            assert(!gp104_session_top(true,0x2b,(u8 *)alloc));
            alloc[i]=saved;
        }
        for (u32 i=6; i<10; i++) {
            alloc[i]=1;
            assert(!gp104_session_top(true,0x2b,(u8 *)alloc));
            alloc[i]=0;
        }
        alloc[3]=0x83df;
        assert(!gp104_session_top(true,0x2b,(u8 *)alloc));
        u32 ctrl[8]={1,3,0x83de0309,0,4,0,4,0};
        assert(!gp104_session_top(true,0x2a,(u8 *)ctrl));
    }
    if (test("traces")) {traces(); return 0;}
    assert(!nv_rs_gp104_session_current());
    assert(uvm_open_fake()==-EACCES);
    assert(nv_rs_rmapi_gpu_open_index(0,NULL,&fd)==-EACCES);
    admin=false;
    assert(nv_rs_rmapi_open(NULL,&ctl)==-EACCES);
    admin=true;
    gpu0.live=false;
    assert(nv_rs_rmapi_open(NULL,&ctl)==-ENODEV);
    gpu0.live=true;
    assert(!nv_rs_rmapi_open(NULL,&ctl));
    assert(nv_rs_gp104_session_current());
    assert(!nv_rs_rmapi_release(NULL,&ctl) && !gp104_rm_trial_used);
    ctl.private_data=NULL;
    assert(!nv_rs_rmapi_open(NULL,&ctl));
    deny_uvm=true;
    assert(uvm_open_fake()==-ENOMEM && gp104_session.files==1);
    deny_uvm=false;
    assert(!uvm_open_fake());
    assert(gp104_session.files==2);
    current->tgid=&second_pid;
    assert(!nv_rs_gp104_session_current());
    assert(nv_rs_rmapi_open(NULL,&other)==-EACCES);
    assert(nv_rs_rmapi_gpu_open_index(0,NULL,&fd)==-EACCES);
    current->tgid=&first_pid;
    current->mm=&second_mm;
    assert(!nv_rs_gp104_session_current() && uvm_open_fake()==-EACCES);
    current->mm=&first_mm;
    assert(gp104_session.files==2 && !starts);
    int rc=nv_rs_rmapi_gpu_open_index(0,NULL,&fd);
    assert(starts==1);
    if (rc) {
        assert(rc==(test("start-error")?-EIO:-ENOMEM));
        assert(uvm_open_fake()==-EACCES);
        assert(!uvm_close_fake() && !nv_rs_rmapi_release(NULL,&ctl));
        assert(stops==test("open-error"));
    } else {
        assert(!nv_rs_rmapi_gpu_open_index(0,NULL,&aux));
        assert(gp104_session.files==4 && starts==1 && opened==2 && !stops);
        if (test("removed")) gpu0.generation++;
        if (test("replaced")) gpu0.owner=&replacement;
        bool lost=test("removed")||test("replaced");
        assert(nv_rs_gp104_session_current()!=lost);
        assert(!nv_rs_rmapi_release(NULL,&fd) && !stops);
        int expected=lost?-ENODEV:test("stop-error")?-EIO:0;
        if (test("uvm-last")) {
            assert(!nv_rs_rmapi_release(NULL,&aux));
            assert(!nv_rs_rmapi_release(NULL,&ctl) && !stops);
            assert(uvm_close_fake()==expected);
        } else if (test("gpu-last")) {
            assert(!nv_rs_rmapi_release(NULL,&ctl));
            assert(!uvm_close_fake() && !stops);
            assert(nv_rs_rmapi_release(NULL,&aux)==expected);
        } else {
            assert(!uvm_close_fake());
            assert(!nv_rs_rmapi_release(NULL,&aux) && !stops);
            assert(nv_rs_rmapi_release(NULL,&ctl)==expected);
        }
        assert(stops==!lost && starts==1);
    }
    assert(!gp104_session.files && !first_pid.refs && !first_mm.refs && !locks);
    assert(nv_rs_rmapi_open(NULL,&other)==-EBUSY);
    return 0;
}
"""


class Session(unittest.TestCase):
    def test_application(self):
        src = (N / 'rmapi_node.c').read_text()
        fixture = BASE["FIXTURE"].replace(
            'assert(!file->private_data && gpu == 0);\n    return calloc(1, sizeof(struct nv_rs_rmapi_file));',
            'assert(!file->private_data); struct nv_rs_rmapi_file *p=calloc(1,sizeof *p); p->gpu=gpu;return p;')
        c = fixture + MOCK
        c += function(src, 'static int nv_rs_rmapi_open(struct inode')
        c += function(src, 'static noinline int gp104_rm_trial_stop_locked(')
        c += src[src.index('/* Single-process application admission.'):src.index('#endif',src.index('/* Single-process application admission.'))]
        c += function(src, 'static int nv_rs_rmapi_open_minor_locked(')
        c += function(src, 'static int gp104_session_gpu_locked(')
        c += function(src, 'static int nv_rs_rmapi_gpu_open_index(')
        c += function(src, 'static int nv_rs_rmapi_release(')
        uvm = (N / 'uvm_node.c').read_text()
        c += function(uvm,'struct nv_rs_uvm_handle {')+';'
        c += function(uvm,'static int nv_rs_uvm_open(')
        c += function(uvm,'static int nv_rs_uvm_release(')
        with tempfile.TemporaryDirectory() as work:
            exe = Path(work)/'session'
            cc = ['cc','-std=c11','-Wall','-Wextra','-Werror','-I',str(N),'-x','c','-']
            subprocess.run([*cc,'-o',exe],
                           input=c+CHECK,text=True,check=True,timeout=20)
            for case in ('control-last','gpu-last','uvm-last','start-error','stop-error',
                         'open-error','removed','replaced'):
                with self.subTest(case=case):
                    subprocess.run([exe,case],check=True,timeout=5)
            for flags in (['-DNV_RS_PCI_TEST_EDU'],):
                subprocess.run([*cc,*flags,'-fsyntax-only'],check=True,text=True,timeout=10,
                               input='#include <stdbool.h>\n#include "gp104_rm_session.h"\n#ifdef NV_RS_GP104_SESSION\n#error bad gate\n#endif\n')
            workload = json.loads((HOME.parent / 'rmapi_memory_workload.json').read_text())
            descriptors = [x for x in workload['operations'] if x['kind'] == 'osdesc']
            self.assertEqual(len(descriptors), 5)
            buf = bytearray()
            for op in descriptors:
                self.assertEqual(op['node'], 'dev')
                raw = bytes.fromhex(op['request'])
                self.assertEqual(len(raw), 56)
                self.assertEqual(struct.unpack_from('<I', raw, 12)[0], 0x71)
                self.assertEqual(struct.unpack_from('<Q', raw, 32)[0], (2 << 20) - 1)
                buf.extend(struct.pack('<IIII', 0, 0xc0384627, len(raw), 0))
                buf.extend(raw)
            subprocess.run([exe, 'traces'], input=buf, check=True, timeout=5)
            if where := os.environ.get('GP104_CLIENT_TRACES'):
                for tag in ('178','196'):
                    p=Path(where)/f'walk64-context{tag}trace.txt'
                    buf=bytearray()
                    n=0
                    for line in p.read_text().splitlines():
                        if not line.startswith('{'):
                            continue
                        x=json.loads(line)
                        node={'/dev/nvidiactl':1,'/dev/nvidia0':0,'/dev/nvidia-rs-uvm':2}[x['dev']]
                        raw=bytes.fromhex(x['in'])
                        # Check wire admission, not the result of the old driver
                        # or of the subsequent RM command.
                        request = int(x['request'], 16)
                        if node == 2 and request == 0x44:
                            self.assertEqual(len(raw), 0x2420)
                        if node == 2 and request == 0x48:
                            self.assertEqual(len(raw), 0x18)
                        if node == 2 and request in (0x17, 0x18):
                            self.assertEqual(len(raw), 0x10)
                        if node == 2 and request == 0x41:
                            self.assertEqual(len(raw), 40)
                            base, length = struct.unpack_from('<QQ', raw)
                            self.assertEqual((base % 4096, length), (0, 4096))
                        # Allocation alone must not grant exception control,
                        # context preemption changes or an active list rewrite.
                        refused = (node == 1 and request == 0xc020462a and
                                   struct.unpack_from('<I', raw, 8)[0] in
                                   (0x83de0309, 0x20801210, 0xa06c0103))
                        buf.extend(struct.pack('<IIII',node,request,len(raw),refused))
                        buf.extend(raw)
                        n+=1
                    self.assertGreater(n,277)
                    subprocess.run([exe,'traces'],input=buf,check=True,timeout=5)
                    print(f'LIBCUDA_{tag} REQUESTS={n} FORMAT_CHECK=PASS GPU=NONE')


if __name__ == '__main__':
    unittest.main()
