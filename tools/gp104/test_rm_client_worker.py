# SPDX-License-Identifier: MIT
"""Compile the production GP104 rendezvous with pthreads and mock PCI tickets."""

from pathlib import Path
import subprocess
import tempfile
import unittest

SOURCE = Path(__file__).resolve().parents[2] / "kernel-open/nvidia/gpu_owner.c"


class ClientWorker(unittest.TestCase):
    def test_worker_lifetime(self):
        src = SOURCE.read_text()
        worker = src[
            src.index("bool nv_rs_is_runtime_kthread(") :
            src.index("u32 nv_rs_pci_gpu_id(")
        ]
        route = src[
            src.index("struct gp104_client_request {") :
            src.index("int nv_rs_runtime_park(struct")
        ]
        self.assertIn("READ_ONCE(owner->runtime_client) ||", route)
        self.assertLess(
            route.index("gp104_client_service(owner, true)"),
            route.index("nv_rs_rm_api_lock();"),
        )
        with tempfile.TemporaryDirectory() as work:
            exe = Path(work) / "gp104-worker"
            flags = ["-std=c11", "-Wall", "-Wextra", "-Werror", "-pthread", "-x", "c"]
            subprocess.run(
                ["cc", *flags, "-", "-o", str(exe)],
                input=MOCK + worker + route + CASES,
                text=True,
                check=True,
                timeout=20,
            )
            subprocess.run([exe], check=True, timeout=10)
            # EDU lacks pci_driver.o and the physical GP104 entry points.
            subprocess.run(
                ["cc", "-DNV_RS_PCI_TEST_EDU", "-Werror", "-fsyntax-only",
                 "-x", "c", "-"],
                input=MOCK + worker + route + CASES,
                text=True,
                check=True,
                timeout=20,
            )


MOCK = r"""
#include <assert.h>
#include <stdbool.h>
#include <errno.h>
#include <pthread.h>
#include <stddef.h>

struct nv_rs_pci { bool valid; };
struct completion { bool done; };
struct gp104_client_request;
struct nv_rs_gpu_owner {
    struct nv_rs_pci *pci;
    int *runtime_task;
    bool runtime_parked, runtime_started, runtime_stopping, aer_recovering;
    bool runtime_stop_req, runtime_hshub_req, runtime_client_open;
    int runtime_gr_reset_state;
    bool runtime_wq;
    struct gp104_client_request *runtime_client;
};

#define NV_RS_MAX_RUNTIME_OWNERS 2
static struct nv_rs_pci device, other;
static struct nv_rs_gpu_owner owner;
static struct nv_rs_gpu_owner *nv_rs_runtime_owners[2];
static int *nv_rs_runtime_tasks[2];
static int client, worker, foreign;
static _Thread_local int *current;
static bool enabled, timed_out, joined, entered, invalidate, caller_locked;
static int checks, calls, timeout_mode, revoked;
static bool api_locked, userd_live, refuse_publish;
static pthread_mutex_t runtime_owner_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t gate = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t cv = PTHREAD_COND_INITIALIZER;

#define mutex_lock(p) assert(!pthread_mutex_lock(p))
#define mutex_unlock(p) assert(!pthread_mutex_unlock(p))
#define READ_ONCE(x) __atomic_load_n(&(x), __ATOMIC_ACQUIRE)
#define WRITE_ONCE(x,y) __atomic_store_n(&(x), (y), __ATOMIC_RELEASE)
#define smp_load_acquire(p) READ_ONCE(*(p))
#define atomic_read(p) READ_ONCE(*(p))
#define msecs_to_jiffies(ms) (ms)
#define wait_event_idle_timeout(q,cond,ms) do { assert(cond); } while (0)
#define wait_until(cond) do { \
    while (!(cond)) assert(!pthread_cond_wait(&cv, &gate)); \
} while (0)
#define signal_all() assert(!pthread_cond_broadcast(&cv))

static int atomic_cmpxchg(int *p, int old, int val)
{
    __atomic_compare_exchange_n(p,&old,val,false,__ATOMIC_ACQ_REL,__ATOMIC_ACQUIRE);
    return old;
}

static void wake_up(bool *q)
{
    mutex_lock(&gate);
    *q = true;
    signal_all();
    mutex_unlock(&gate);
}
static void init_completion(struct completion *c) { c->done = false; }
static void complete(struct completion *c) { wake_up(&c->done); }
static int wait_for_completion_timeout(struct completion *c, int ms)
{
    assert(ms == 5000 && current == &client);
    mutex_lock(&gate);
    if (timeout_mode == 2)
        wait_until(entered);
    if (timeout_mode)
        timed_out = true;
    else
        wait_until(c->done);
    mutex_unlock(&gate);
    return !timed_out;
}
static void wait_for_completion(struct completion *c)
{
    mutex_lock(&gate);
    assert(timed_out && entered);
    joined = true;
    signal_all();
    wait_until(c->done);
    mutex_unlock(&gate);
}

static unsigned nv_rs_pci_gpu_id(struct nv_rs_pci *p)
{
    assert(p == &device);
    return 0x100;
}
static void nv_rs_rmapi_runtime_userd_ready(unsigned gpu, bool resume)
{
    assert(gpu == 0x100 && !resume && !userd_live && api_locked && enabled);
    userd_live = true;
}
static void nv_rs_rmapi_revoke_runtime_userd(unsigned gpu, bool lost)
{
    assert(gpu == 0x100 && !lost && userd_live && !api_locked && enabled);
    assert(!owner.runtime_client_open && !owner.runtime_client);
    userd_live = false;
    revoked++;
}
#ifndef NV_RS_PCI_TEST_EDU
static bool nv_rs_gp104_rm_client_gr(void) { return enabled; }
static int nv_rs_pci_gp104_client_current(struct nv_rs_pci *p, bool scheduling)
{
    assert(!scheduling && p == &device && current == &worker);
    checks++;
    return p->valid ? 0 : -ESTALE;
}
#endif

static struct nv_rs_gpu_owner *find_runtime_owner(struct nv_rs_pci *p)
{
    assert(p == &device);
    return &owner;
}
static int nv_rs_pci_call_unless_suspend_revoked(struct nv_rs_pci *p,
                                                  void *f, void *ctx)
{
    (void)p; (void)f; (void)ctx;
    assert(false);
    return -1;
}
static void nv_rs_runtime_publish_ready_cb(void *o)
{
    assert(o == &owner && api_locked);
    assert(owner.runtime_client_open == enabled && userd_live == enabled);
    owner.runtime_parked = true;
}
static int nv_rs_pci_publish_runtime_ready(struct nv_rs_pci *p,
                                            void (*f)(void *), void *o)
{
    assert(p == &device && api_locked);
    assert(owner.runtime_client_open == enabled && userd_live == enabled);
    if (refuse_publish)
        return -ESTALE;
    f(o);
    return 0;
}
static void nv_rs_rm_api_unlock(void)
{
    assert(api_locked);
    api_locked = false;
}
static void nv_rs_rm_api_lock(void)
{
    assert(!owner.runtime_client && !owner.runtime_client_open);
    assert(!api_locked && !userd_live);
    api_locked = true;
}
"""

CASES = r"""
static void reset(void)
{
    enabled = true;
    timed_out = joined = entered = invalidate = caller_locked = false;
    checks = calls = timeout_mode = revoked = 0;
    userd_live = true;
    api_locked = refuse_publish = false;
    device.valid = true;
    owner = (struct nv_rs_gpu_owner){
        .pci = &device, .runtime_task = &worker, .runtime_started = true,
        .runtime_client_open = true, .runtime_parked = true,
    };
    nv_rs_runtime_tasks[0] = &worker;
    nv_rs_runtime_tasks[1] = &foreign;
    nv_rs_runtime_owners[0] = &owner;
    current = &client;
}

static int leaf(void *context)
{
    assert(current == &worker && caller_locked && context == &client);
    assert(nv_rs_gp104_client_on_worker(&device));
    assert(!nv_rs_gp104_client_on_worker(&other));
    assert(!pthread_mutex_trylock(&runtime_owner_lock));
    mutex_unlock(&runtime_owner_lock);
    calls++;
    if (invalidate)
        device.valid = false;
    return 0;
}
static int nested(void *context)
{
    return nv_rs_gp104_client_call(&device, leaf, context);
}
static int busy(void *context)
{
    assert(current == &worker && context == &client);
    mutex_lock(&gate);
    entered = true;
    signal_all();
    wait_until(joined);
    mutex_unlock(&gate);
    assert(caller_locked && timed_out);
    calls++;
    return -EIO;
}
static void *service(void *unused)
{
    (void)unused;
    current = &worker;
    mutex_lock(&gate);
    wait_until(owner.runtime_wq);
    mutex_unlock(&gate);
    assert(nv_rs_runtime_park_wait(&device) == (owner.runtime_stop_req ? 0 : 2));
    return NULL;
}
static int delegate(int (*run)(void *))
{
    pthread_t thread;
    assert(!pthread_create(&thread,NULL,service,NULL));
    caller_locked = true;
    int rc = nv_rs_gp104_client_call(&device,run,&client);
    caller_locked = false;
    assert(!pthread_join(thread,NULL));
    assert(!owner.runtime_client);
    return rc;
}

int main(void)
{
    reset();
    assert(!nv_rs_gp104_client_on_worker(&device));
    assert(nv_rs_gp104_client_call(&device,NULL,&client) == -EINVAL);
    assert(nv_rs_gp104_client_call(&device,leaf,NULL) == -EINVAL);
    assert(nv_rs_gp104_client_call(NULL,leaf,&client) == -EINVAL);
    assert(nv_rs_gp104_client_call(&other,leaf,&client) == -ENODEV);
    enabled = false;
    assert(nv_rs_gp104_client_call(&device,leaf,&client) == -EOPNOTSUPP);
    enabled = true;
    current = &foreign;
    assert(nv_rs_gp104_client_call(&device,leaf,&client) == -EXDEV);
    current = &client;
#define REJECT(field, value) do { \
    reset(); owner.field = value; \
    assert(nv_rs_gp104_client_call(&device,leaf,&client) == -ENODEV); \
    assert(!owner.runtime_client && !checks && !calls); \
} while (0)
    REJECT(runtime_client_open,false);
    REJECT(runtime_started,false);
    REJECT(runtime_stopping,true);
    REJECT(runtime_stop_req,true);
    REJECT(aer_recovering,true);
    REJECT(runtime_gr_reset_state,1);
    REJECT(runtime_hshub_req,true);
    reset();
    struct gp104_client_request occupied;
    owner.runtime_client = &occupied;
    assert(nv_rs_gp104_client_call(&device,leaf,&client) == -EBUSY);
    assert(owner.runtime_client == &occupied);
    reset();
    timeout_mode = 1;
    assert(nv_rs_gp104_client_call(&device,leaf,&client) == -ETIMEDOUT);
    assert(!owner.runtime_client && !checks && !calls);

    reset();
    assert(!delegate(nested) && calls == 1 && checks == 4);
    reset();
    device.valid = false;
    assert(delegate(leaf) == -ESTALE && !calls && checks == 1);
    reset();
    invalidate = true;
    assert(delegate(leaf) == -ESTALE && calls == 1 && checks == 2);
    reset();
    timeout_mode = 2;
    assert(delegate(busy) == -EIO && timed_out && joined && calls == 1);

    /* A queued request must be cancelled before the worker takes rm_api. */
    reset();
    current = &worker;
    struct gp104_client_request pending = { .run = leaf, .arg = &client };
    owner.runtime_client = &pending;
    owner.runtime_stop_req = true;
    assert(!nv_rs_runtime_park_wait(&device));
    assert(pending.claimed && pending.done.done && pending.rc == -ESHUTDOWN);
    assert(!owner.runtime_client && !owner.runtime_client_open && !calls);
    assert(revoked == 1 && api_locked);

    /* A rejected readiness signal requires full rollback. */
    reset();
    current = &worker;
    owner.runtime_parked = owner.runtime_client_open = userd_live = false;
    api_locked = refuse_publish = true;
    assert(nv_rs_runtime_park_wait(&device) == -ESTALE);
    assert(!owner.runtime_parked && api_locked && revoked == 1 && !userd_live);
    assert(!owner.runtime_client_open);
    reset();
    enabled = false;
    current = &worker;
    owner.runtime_parked = owner.runtime_client_open = userd_live = false;
    api_locked = owner.runtime_stop_req = true;
    assert(!nv_rs_runtime_park_wait(&device));
    assert(!revoked && !userd_live && !owner.runtime_client_open && api_locked);
    reset();
    current = &worker;
    owner.runtime_parked = owner.runtime_client_open = userd_live = false;
    api_locked = owner.runtime_hshub_req = true;
    assert(nv_rs_runtime_park_wait(&device) == 3 && owner.runtime_client_open);
    owner.runtime_gr_reset_state = 1;
    assert(nv_rs_runtime_park_wait(&device) == 1);
    assert(owner.runtime_gr_reset_state == 2);
    assert(userd_live && !api_locked);
    owner.runtime_stop_req = true;
    assert(!nv_rs_runtime_park_wait(&device));
    assert(api_locked && !userd_live && revoked == 1);
    return 0;
}
"""


if __name__ == "__main__":
    unittest.main()
