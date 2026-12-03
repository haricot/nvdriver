// SPDX-License-Identifier: MIT
/* Export all nv_rs_modeset_* Rust FFI entry points from nvidia_rs.ko.
 *
 * Keeping these in the nv_rs_* namespace avoids colliding with stock nvidia.ko's
 * nvidia_get_rm_ops export during host Dual-GPU Parity runs, while allowing the
 * standalone nvidia_rs_modeset_bridge.ko module to expose nvidia_get_rm_ops with
 * the exact 580.178.04 C prototype and CONFIG_MODVERSIONS CRC to stock
 * nvidia-modeset.ko and nvidia-drm.ko. */
#include <linux/module.h>
#include <linux/types.h>

extern u32 nv_rs_modeset_get_rm_ops(void *rm_ops);
extern int nv_rs_modeset_alloc_stack(void **sp);
extern void nv_rs_modeset_free_stack(void *sp);
extern u32 nv_rs_modeset_enumerate_gpus(void *gpu_info);
extern int nv_rs_modeset_open_gpu(u32 gpu_id, void *sp);
extern void nv_rs_modeset_close_gpu(u32 gpu_id, void *sp);
extern void nv_rs_modeset_op(void *sp, void *ops_cmd);
extern int nv_rs_modeset_set_callbacks(const void *cb);
extern u32 nv_rs_nvkms_param_size_580(u32 cmd);
extern int nv_rs_nvkms_validate_alloc_device(u64 address, u32 size, u32 rm_device_id,
                                             u32 mig_device);
extern int nv_rs_nvkms_validate_event_interest(u64 address, u32 size, u32 mask);
extern int nv_rs_nvkms_validate_alloc_swap_group(u64 address, u32 size, const u32 *head_masks);
extern int nv_rs_nvkms_validate_free_device(u64 address, u32 size, u32 device_handle);
extern int nv_rs_nvkms_validate_query_disp(u64 address, u32 size, u8 device_exists,
                                           u32 disp_handle, u32 num_disps);
extern int nv_rs_nvkms_validate_query_framelock(u64 address, u32 size, u32 framelock_handle,
                                                u32 num_framelocks);
extern int nv_rs_nvkms_validate_get_next_event(u64 address, u32 size);
extern int nv_rs_nvkms_validate_free_swap_group(u64 address, u32 size, u32 device_handle,
                                                u32 swap_group_handle);
extern int nv_rs_nvkms_ownership_grab(u32 rm_device_id, u64 file_id, u32 device_handle);
extern int nv_rs_nvkms_ownership_release(u32 rm_device_id, u64 file_id, u32 device_handle);
extern u8 nv_rs_nvkms_ownership_is_owner(u32 rm_device_id, u64 file_id, u32 device_handle);
extern void nv_rs_nvkms_ownership_release_device(u64 file_id, u32 device_handle);
extern void nv_rs_nvkms_ownership_release_file(u64 file_id);
extern int nv_rs_nvkms_surface_register(u64 file_id, u32 device_handle, u32 rm_device_id,
                                        u8 use_fd, s32 plane0_fd, u64 plane0_offset,
                                        u32 plane0_pitch, u64 plane0_size, u32 width,
                                        u32 height, u32 layout, u32 format,
                                        u64 backing_token, u32 *out_surface_handle);
extern int nv_rs_nvkms_surface_unregister(u64 file_id, u32 device_handle, u32 surface_handle,
                                          u8 skip_sync);
extern int nv_rs_nvkms_surface_grant(u64 owner_file_id, u32 device_handle, u32 surface_handle,
                                     u64 grant_file_id);
extern int nv_rs_nvkms_surface_grant_rm_device(u64 grant_file_id, u32 *out_rm_device_id);
extern int nv_rs_nvkms_surface_acquire(u64 acquirer_file_id, u32 acquirer_device_handle,
                                       u32 acquirer_rm_device_id, u64 grant_file_id,
                                       u32 *out_surface_handle);
extern int nv_rs_nvkms_surface_release(u64 acquirer_file_id, u32 device_handle, u32 surface_handle);
extern void nv_rs_nvkms_surface_release_device(u64 file_id, u32 device_handle);
extern void nv_rs_nvkms_surface_release_file(u64 file_id);
extern u64 nv_rs_nvkms_surface_pop_reaped_backing(void);
extern int nv_rs_nvkms_validate_fbcon_disabled_userspace(u64 address, u32 size, u8 device_exists);
extern int nv_rs_drm_validate_gem_alloc_nvkms(u8 modeset_enabled, u16 pad0, u32 pad1,
                                              u64 memory_size, u64 page_size,
                                              u64 *out_aligned_size);
extern int nv_rs_drm_validate_gem_import_userspace(u64 address, u64 size, u64 page_size,
                                                   u64 *out_pages_count);

EXPORT_SYMBOL(nv_rs_modeset_get_rm_ops);
EXPORT_SYMBOL(nv_rs_modeset_alloc_stack);
EXPORT_SYMBOL(nv_rs_modeset_free_stack);
EXPORT_SYMBOL(nv_rs_modeset_enumerate_gpus);
EXPORT_SYMBOL(nv_rs_modeset_open_gpu);
EXPORT_SYMBOL(nv_rs_modeset_close_gpu);
EXPORT_SYMBOL(nv_rs_modeset_op);
EXPORT_SYMBOL(nv_rs_modeset_set_callbacks);
EXPORT_SYMBOL(nv_rs_nvkms_param_size_580);
EXPORT_SYMBOL(nv_rs_nvkms_validate_alloc_device);
EXPORT_SYMBOL(nv_rs_nvkms_validate_event_interest);
EXPORT_SYMBOL(nv_rs_nvkms_validate_alloc_swap_group);
EXPORT_SYMBOL(nv_rs_nvkms_validate_free_device);
EXPORT_SYMBOL(nv_rs_nvkms_validate_query_disp);
EXPORT_SYMBOL(nv_rs_nvkms_validate_query_framelock);
EXPORT_SYMBOL(nv_rs_nvkms_validate_get_next_event);
EXPORT_SYMBOL(nv_rs_nvkms_validate_free_swap_group);
EXPORT_SYMBOL(nv_rs_nvkms_ownership_grab);
EXPORT_SYMBOL(nv_rs_nvkms_ownership_release);
EXPORT_SYMBOL(nv_rs_nvkms_ownership_is_owner);
EXPORT_SYMBOL(nv_rs_nvkms_ownership_release_device);
EXPORT_SYMBOL(nv_rs_nvkms_ownership_release_file);
EXPORT_SYMBOL(nv_rs_nvkms_surface_register);
EXPORT_SYMBOL(nv_rs_nvkms_surface_unregister);
EXPORT_SYMBOL(nv_rs_nvkms_surface_grant);
EXPORT_SYMBOL(nv_rs_nvkms_surface_grant_rm_device);
EXPORT_SYMBOL(nv_rs_nvkms_surface_acquire);
EXPORT_SYMBOL(nv_rs_nvkms_surface_release);
EXPORT_SYMBOL(nv_rs_nvkms_surface_release_device);
EXPORT_SYMBOL(nv_rs_nvkms_surface_release_file);
EXPORT_SYMBOL(nv_rs_nvkms_surface_pop_reaped_backing);
EXPORT_SYMBOL(nv_rs_nvkms_validate_fbcon_disabled_userspace);
EXPORT_SYMBOL(nv_rs_drm_validate_gem_alloc_nvkms);
EXPORT_SYMBOL(nv_rs_drm_validate_gem_import_userspace);
