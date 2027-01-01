/* SPDX-License-Identifier: MIT */
#ifndef NV_RS_PCI_ADAPTER_H
#define NV_RS_PCI_ADAPTER_H
#ifndef NV_RS_PCI_HOST_FIXTURE
#include <linux/types.h>
#endif
struct pci_dev;
struct device;
struct task_struct;
struct nv_rs_pci;
/* Called only by this driver's PCI probe, after Linux has assigned ownership.
 * Does not initialize engines or claim CUDA readiness. */
int nv_rs_pci_open(struct pci_dev *pdev, struct nv_rs_pci **out);
/* Private Max-Q qualification only. No fallback to a shared BAR0 claim. */
int nv_rs_pci_open_gp104_exclusive(struct pci_dev *pdev, struct nv_rs_pci **out);
bool nv_rs_pci_gp104_maxq(struct pci_dev *pdev);
/* Dedicated compute probe only. Caller excludes earlier userspace mappings and
 * display users independently. Never promote a console/observation lease.
 * The host apertures and active-power pin last through the final PCI put. */
int nv_rs_pci_open_gp104_compute(struct pci_dev *pdev, struct nv_rs_pci **out);
/* Kernel-private, synchronous dispatch from the surrendering allocator.
 * The owner retains all exclusions even if the device core declines probe. */
int nv_rs_pci_gp104_attach(struct pci_dev *pdev, void *ctx,
                         int (*deliver)(void *ctx, void *pdev, u32 *quarantine));
/* Internal dedicated probe, under the Linux device lock, before publication.
 * The caller excludes old clients and mappings until this call returns. The
 * synchronous callbacks run at most once in order, first before PCI open,
 * then with a driver-pinned KernelGpu. No node, registry or operation lock
 * may span this call. Transfer must leave hardware quiescent, with no IRQ,
 * DMA or engine started, and release the operation mutex before returning. */
int nv_rs_pci_gp104_compute_probe(struct pci_dev *pdev, void *ctx,
        int (*authorize)(void *ctx, void *pdev),
        int (*transfer)(void *ctx, void *pdev, void *pci, void *gpu));
/* After owner removal, with an independent PCI reference. */
int nv_rs_pci_gp104_compute_retired(struct nv_rs_pci *pci);
/* One registered GPU operation, process context. Keep that operation mutex
 * and this PCI lease on the same task from begin through end or abandon.
 * Begin drains inherited mastering. Current/drain do not wait for access.
 * End is legal only after GPU retirement. On any failure after begin the
 * caller must abandon, retaining the PCI and power pins in quarantine.
 * None of these calls attests GPU-local memory, engines or scheduler state. */
int nv_rs_pci_gp104_compute_begin(struct nv_rs_pci *pci, u64 *token);
int nv_rs_pci_gp104_compute_current(struct nv_rs_pci *pci, u64 token);
int nv_rs_pci_gp104_compute_drain(struct nv_rs_pci *pci, u64 token);
int nv_rs_pci_gp104_compute_end(struct nv_rs_pci *pci, u64 token);
int nv_rs_pci_gp104_compute_abandon(struct nv_rs_pci *pci, u64 token);
void nv_rs_pci_gp104_compute_revoke(struct nv_rs_pci *pci);
/* Linux resource index of GPU BAR0 (0), BAR1 (1) or BAR3 (2); see pci_adapter.c. */
int nv_rs_pci_bar_index(struct pci_dev *pdev, unsigned int bar);
/* enable_resizable_bar: whether probe resizes BAR1 (false in builds without the ReBAR path). */
bool nv_rs_pci_resizable_bar_enabled(void);
/* NVreg_EnablePCIERelaxedOrderingMode: 0=off (stock default), 1=safe enable, 2=force enable. */
u32 nv_rs_pci_relaxed_ordering_mode(void);
/* Per-device authorization: true iff Relaxed Ordering is enabled and active on this PCI lease. */
bool nv_rs_pci_relaxed_ordering_active(struct nv_rs_pci *pci);
/* Drain deferred Relaxed Ordering restore entries and drop their pci_dev references on module exit. */
void nv_rs_pci_ro_exit(void);
bool nv_rs_pci_get(struct nv_rs_pci *pci);
void nv_rs_pci_put(struct nv_rs_pci *pci);
struct device *nv_rs_pci_device(struct nv_rs_pci *pci);
void *nv_rs_pci_pdev(struct nv_rs_pci *pci);
bool nv_rs_pci_is_removed(struct nv_rs_pci *pci);
bool nv_rs_pci_is_suspended(struct nv_rs_pci *pci);
/* Internal mapping metadata only. Caller retains the PCI lease throughout use;
 * mapped is this driver's kernel mapping, never a userspace-visible address.
 * Refuses missing mappings or current geometry that differs from the geometry
 * retained at mapping creation. Error paths leave the outputs unchanged. */
int nv_rs_pci_bar0_info(struct nv_rs_pci *,u64 *mapped,u64 *physical,u64 *bytes);
/* Caller quiesces engines/IRQs first; leases retain OS resources until drained. */
void nv_rs_pci_mark_removed(struct nv_rs_pci *pci);
int nv_rs_pci_power_get(struct nv_rs_pci *pci);
void nv_rs_pci_power_put(struct nv_rs_pci *pci);
void nv_rs_pci_pm_resume_enter(struct nv_rs_pci *pci);
void nv_rs_pci_pm_resume_leave(struct nv_rs_pci *pci);
bool nv_rs_pci_is_pm_resuming_current(struct nv_rs_pci *pci);
bool nv_rs_pci_is_pm_resume_caller(struct nv_rs_pci *pci);
void nv_rs_pci_pm_resume_set_rt_task(struct nv_rs_pci *pci, struct task_struct *task);
void nv_rs_pci_pm_runtime_err_schedule(struct nv_rs_pci *pci,
                                       bool (*can_retry)(struct pci_dev *pdev));
void nv_rs_pci_pm_runtime_err_flush(struct nv_rs_pci *pci);
void nv_rs_pci_pm_runtime_err_stop(struct nv_rs_pci *pci);
int nv_rs_pci_negotiate_dma(struct nv_rs_pci *pci, unsigned int bits);
int nv_rs_pci_dma_acquire(struct nv_rs_pci *pci, unsigned int bits);
int nv_rs_pci_widen_dma(struct nv_rs_pci *pci, unsigned int bits);
void nv_rs_pci_dma_release(struct nv_rs_pci *pci);
/* Enable returns -EIO only after attempting to set PCI_COMMAND_MASTER. */
int nv_rs_pci_bus_master(struct nv_rs_pci *pci, bool enable);
int nv_rs_pci_bus_master_disable_for_gen(struct nv_rs_pci *pci, u64 expected_gen);
/* Revoke Bus Master enable authority and clear PCI_COMMAND_MASTER under p->access
 * on lost-device PM suspend so no concurrent boot worker can re-enable Bus Master. */
void nv_rs_pci_revoke_bus_master_for_suspend(struct nv_rs_pci *pci);
bool nv_rs_pci_clear_suspend_dma_revoked(struct nv_rs_pci *pci);
bool nv_rs_pci_is_suspend_dma_revoked(struct nv_rs_pci *pci);
u64 nv_rs_pci_suspend_dma_gen(struct nv_rs_pci *pci);
void nv_rs_pci_advance_suspend_dma_gen(struct nv_rs_pci *pci);
/* Process-context metadata lookup only; acquires/releases the target PCI ref.
 * Inputs stay wide until validated, before PCI_DEVFN can truncate them. */
/* Disable bus mastering, verify it in PCI config, and drain pending transactions. */
int nv_rs_pci_quiesce_dma(struct nv_rs_pci *pci);
/* Probe only, before publishing the lease. */
bool nv_rs_pci_gp104_handoff_allowed(struct pci_dev *pdev);
int nv_rs_pci_gp104_handoff(struct nv_rs_pci *pci);
/* Snapshot of Linux's boot screen. No GPU addresses or ownership grant. */
struct nv_rs_gp104_screen {
    u64 base, resource_start, resource_bytes, bar1;
    u32 type, width, height, depth, pitch;
};
/* Private Max-Q RM probe. Open and ready never evict a console or drain
 * another binding. Only after independent owner approval and explicit
 * display consent may the probe call handoff, before publishing any key.
 * The firmware display may still fetch pixels after Linux detaches. */
int nv_rs_pci_open_gp104_runtime(struct pci_dev *pdev, struct nv_rs_pci **out,
                                 unsigned int initial_mode);
int nv_rs_pci_gp104_runtime_ready(struct nv_rs_pci *pci);
int nv_rs_pci_gp104_runtime_handoff(struct nv_rs_pci *pci);
/* First open only. Serialize begin through end on one powered GPU task.
 * Begin drains inherited mastering. Keep all GPU resources until verified
 * retirement. On uncertainty after begin call nv_rs_pci_gp104_compute_revoke
 * and retain the owner. None of these calls supplies VRAM or FIFO rights. */
int nv_rs_pci_gp104_runtime_begin(struct nv_rs_pci *pci, struct nv_rs_gp104_screen *screen);
/* Mode 133 only. Bind the empty 32-bit preparation context before the
 * FECS_EVENT allocation, unbind it after the last verified release. */
struct nv_rs_dma_context;
struct nv_rs_dma_backing;
struct nv_rs_dma_mapping;
int nv_rs_pci_gp104_client_loan(struct nv_rs_pci *, struct nv_rs_dma_context *, bool start);
int nv_rs_pci_gp104_client_event(struct nv_rs_pci *, struct nv_rs_dma_context *,
                                 const struct nv_rs_dma_backing *,
                                 const struct nv_rs_dma_mapping *, bool start);
int nv_rs_pci_gp104_client_current(struct nv_rs_pci *pci, bool scheduling);
/* Application profile only. Prepare borrows fourteen VRAM addresses in
 * list order for this call only. Each change is paired on the same worker,
 * with a 4-bit local membership mask and the new byte address, even empty. */
int nv_rs_pci_gp104_client_ce_prepare(struct nv_rs_pci *, const u64 *pairs);
int nv_rs_pci_gp104_client_ce(struct nv_rs_pci *, u32 list, u32 before, u32 after,
                              u64 base, bool complete);
int nv_rs_pci_gp104_client_engines(struct nv_rs_pci *pci, bool start);
int nv_rs_pci_gp104_client_abort(struct nv_rs_pci *pci);
int nv_rs_pci_gp104_client_master(struct nv_rs_pci *pci, bool start);
int nv_rs_pci_gp104_runtime_current(struct nv_rs_pci *pci);
/* Bracket the two shared CEs on the published execution ticket. */
int nv_rs_pci_gp104_private_engines(struct nv_rs_pci *pci, bool start);
/* Terminal worker only. Requires validated private mappings, staged
 * descriptor and suspended list 0. No second submission on this lease. */
int nv_rs_pci_gp104_private_put(struct nv_rs_pci *pci);
/* Published private channel 0 only. GP_PUT must read back as 1.
 * Return GP_GET, Get and Put in order, even while GP_GET is pending.
 * Separate running and re-parked masks. Neither call permits retirement.
 * Leave the output untouched on error. */
int nv_rs_pci_gp104_private_progress(struct nv_rs_pci *pci, u32 sample[3]);
int nv_rs_pci_gp104_private_suspended(struct nv_rs_pci *pci, u32 sample[3]);
int nv_rs_pci_gp104_private_withdrawn(struct nv_rs_pci *pci, u32 sample[3]);
/* Private SM61 coherent sysmem DMA helpers (initial_mode 61 or 125).
 * Strict single-window lifecycle: alloc -> write -> enable MASTER (only
 * after 0x100c10 verified) -> disable MASTER + TRPND drain -> read -> free. */
int nv_rs_pci_gp104_private_dma_bind(struct nv_rs_pci *, struct nv_rs_dma_context *);
int nv_rs_pci_gp104_private_dma_alloc(struct nv_rs_pci *pci, u64 addrs[3]);
int nv_rs_pci_gp104_private_dma_write(struct nv_rs_pci *pci, u32 slot,
                                      u32 start_word, const u32 *words, u32 count);
int nv_rs_pci_gp104_private_dma_read(struct nv_rs_pci *pci, u32 slot,
                                     u32 start_word, u32 *words, u32 count);
int nv_rs_pci_gp104_private_dma_master(struct nv_rs_pci *pci, bool enable);
/* Only mode 125, after private channel withdrawal and before the PCI drain. */
int nv_rs_pci_gp104_private_context_check(struct nv_rs_pci *pci);
int nv_rs_pci_gp104_private_dma_free(struct nv_rs_pci *pci);
int nv_rs_pci_gp104_runtime_drain(struct nv_rs_pci *pci);
int nv_rs_pci_gp104_runtime_end(struct nv_rs_pci *pci);
int nv_rs_pci_gp104_bootfb_owned(struct nv_rs_pci *pci, u64 bar3,
                                struct nv_rs_gp104_screen *screen);
enum nv_rs_gp104_image_op {
    NV_RS_IMAGE_SAVE, NV_RS_IMAGE_BEGIN, NV_RS_IMAGE_FINISH
};
int nv_rs_pci_gp104_image(struct nv_rs_pci *pci, u64 bar3, u64 generation,
                          const void *pixels, u64 size, u32 op);
/* GP104 Max-Q lab only: claim CPU apertures, report primary-display status.
 * Does not establish ownership of physical VRAM or stop scanout. */
int nv_rs_pci_gp104_claim_framebuffer(struct nv_rs_pci *pci, u32 *primary);
int nv_rs_pci_quiesce_retained_dma(struct nv_rs_pci *pci);
int nv_rs_pci_save_state_master_disabled(struct pci_dev *pdev);
void nv_rs_pci_retain_devinit_dma(struct nv_rs_pci *pci);
int nv_rs_pci_drain_removed_dma(struct nv_rs_pci *pci);
/* Takes a PCI reference for the deferred LiveEngine DMA handoff. */
void nv_rs_pci_retain_removed_dma(struct nv_rs_pci *pci);
int nv_rs_pci_function_present(struct nv_rs_pci *pci, u32 domain, u32 bus,
                               u32 slot, u32 function, bool *present);
/* Read-only target config access. Missing target is ENOENT, disconnected owner
 * or target ENODEV, PCI read failure EIO. A successful ffffffff is a value. */
int nv_rs_pci_read_config32(struct nv_rs_pci *pci, u32 domain, u32 bus,
                           u32 slot, u32 function, u32 offset, u32 *value);
int nv_rs_pci_bar2_map(struct nv_rs_pci *pci, u64 bytes);
void nv_rs_pci_bar2_unmap(struct nv_rs_pci *pci);
int nv_rs_pci_bar2_read32(struct nv_rs_pci *pci, u64 offset, u32 *value);
int nv_rs_pci_bar2_write32(struct nv_rs_pci *pci, u64 offset, u32 value);
int nv_rs_pci_bar1_bytes(struct nv_rs_pci *pci, u64 *bytes);
int nv_rs_pci_bar1_map(struct nv_rs_pci *pci, u64 offset, u64 bytes);
void nv_rs_pci_bar1_unmap(struct nv_rs_pci *pci);
int nv_rs_pci_bar1_read32(struct nv_rs_pci *pci, u64 offset, u32 *value);
int nv_rs_pci_bar1_write32(struct nv_rs_pci *pci, u64 offset, u32 value);
int nv_rs_pci_bar1_userd_echo(struct nv_rs_pci *pci, u64 offset, u32 value);
int nv_rs_pci_bar1_zero_wc(struct nv_rs_pci *pci, u64 offset, u64 bytes);
int nv_rs_pci_bar1_zero(struct nv_rs_pci *pci, u64 offset, u64 bytes);
int nv_rs_pci_bar1_wc_map(struct nv_rs_pci *pci, u64 offset, u64 bytes);
void nv_rs_pci_bar1_wc_unmap(struct nv_rs_pci *pci);
int nv_rs_pci_bar1_wc_read64(struct nv_rs_pci *pci, u64 rel_off, u64 *value);
int nv_rs_pci_bar1_wc_write64(struct nv_rs_pci *pci, u64 rel_off, u64 value);
int nv_rs_pci_bar1_wc_write64_batch(struct nv_rs_pci *pci, u64 rel_off,
                                    const u64 *vals, u32 count);
int nv_rs_pci_bar1_wc_zero64_batch(struct nv_rs_pci *pci, u64 rel_off, u32 count);
int nv_rs_pci_bar1_wc_write_words(struct nv_rs_pci *pci, u64 rel_off, const u32 *words, u32 count);
int nv_rs_pci_bar1_wc_fill32(struct nv_rs_pci *pci, u64 rel_off, u32 value, u32 count);
int nv_rs_pci_bar1_wc_write_vram_ptes(struct nv_rs_pci *pci, u64 rel_off, u64 phys_start,
                                      u64 step_bytes, u64 flags, u32 count);
int nv_rs_pci_bar1_wc_write_sysmem_ptes(struct nv_rs_pci *pci, u64 rel_off, const u64 *dmas,
                                        u64 flags, u32 count);
int nv_rs_pci_read32(struct nv_rs_pci *pci, u64 offset, u32 *value);
int nv_rs_pci_write32(struct nv_rs_pci *pci, u64 offset, u32 value);
/* BAR0 32-bit write serialized under p->access against suspend DMA revocation. */
int nv_rs_pci_write32_unless_suspend_revoked(struct nv_rs_pci *pci, u64 offset, u32 value);
/* Execute a non-sleeping callback under p->access iff the PCI lease is neither
 * removed (-ENODEV) nor suspend-DMA-revoked (-EIO). */
int nv_rs_pci_call_unless_suspend_revoked(struct nv_rs_pci *pci,
                                          void (*fn)(void *),
                                          void *ctx);
/* Only for the runtime worker's non-sleeping readiness completion. */
int nv_rs_pci_publish_runtime_ready(struct nv_rs_pci *pci, void (*fn)(void *), void *ctx);
/* Perform a release store `*dst = value` under p->access iff the PCI lease is
 * neither removed (-ENODEV) nor suspend-DMA-revoked (-EIO), serializing shared
 * queue write-pointer commits against suspend DMA revocation. */
int nv_rs_pci_store_u32_release_unless_suspend_revoked(struct nv_rs_pci *pci,
                                                       u32 *dst,
                                                       u32 value);
/* Publish session state under p->access only for the current live DMA generation. */
int nv_rs_pci_store_u32_release_for_gen(struct nv_rs_pci *pci, u32 *dst,
                                       u32 value, u64 generation);
int nv_rs_pci_bar0_read64(struct nv_rs_pci *pci, u64 offset, u64 *value);
int nv_rs_pci_bar0_write64(struct nv_rs_pci *pci, u64 offset, u64 value);
int nv_rs_pci_bar0_is_zero64(struct nv_rs_pci *pci, u64 offset, u32 count, bool *all_zero);
int nv_rs_pci_bar0_fill32(struct nv_rs_pci *pci, u64 offset, u32 value, u32 count);
int nv_rs_pci_bar0_write_vram_ptes(struct nv_rs_pci *pci, u64 offset, u64 phys_start,
                                   u64 step_bytes, u64 flags, u32 count);
int nv_rs_pci_bar0_write_sysmem_ptes(struct nv_rs_pci *pci, u64 offset, const u64 *dmas,
                                     u64 flags, u32 count);
/* Hardirq callers hold a PCI lease; close/synchronize IRQs before remove.
 * No sleeping or register-RMW serialization is provided by these primitives. */
int nv_rs_pci_read32_irq(struct nv_rs_pci *pci, u64 offset, u32 *value);
int nv_rs_pci_write32_irq(struct nv_rs_pci *pci, u64 offset, u32 value);
unsigned long nv_rs_pci_timer_irq_lock(struct nv_rs_pci *pci);
void nv_rs_pci_timer_irq_unlock(struct nv_rs_pci *pci, unsigned long flags);
unsigned long nv_rs_pci_fifo_irq_lock(struct nv_rs_pci *pci);
void nv_rs_pci_fifo_irq_unlock(struct nv_rs_pci *pci, unsigned long flags);
void nv_rs_pci_context_wc_flush(void);
unsigned long nv_rs_pci_context_irq_lock(struct nv_rs_pci *pci);
void nv_rs_pci_context_irq_unlock(struct nv_rs_pci *pci, unsigned long flags);
unsigned long nv_rs_pci_pmu_mutex_lock(struct nv_rs_pci *pci);
void nv_rs_pci_pmu_mutex_unlock(struct nv_rs_pci *pci, unsigned long flags);
unsigned long nv_rs_pci_pmu_dmem_lock(struct nv_rs_pci *pci);
void nv_rs_pci_pmu_dmem_unlock(struct nv_rs_pci *pci, unsigned long flags);
int nv_rs_pci_flush32(struct nv_rs_pci *pci, u64 offset, u32 *value);
#endif
