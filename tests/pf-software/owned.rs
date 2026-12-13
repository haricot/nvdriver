#![allow(dead_code)]
#[path = "../../src/nvidia/kernel/mmu_init.rs"]
mod mmu_init;
#[path = "../../src/nvidia/kernel/pf_software.rs"]
mod pf_software;
#[path = "../../src/nvidia/kernel/registry.rs"]
mod registry;
#[path = "../../src/nvidia/kernel/system_os.rs"]
mod system_os;
#[path = "../../src/nvidia/kernel/wpr_policy.rs"]
mod wpr_policy;
static FIXTURE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
use core::num::NonZeroU64;
use nv_rs_core::gpu::pf_construct::{Identity, PciSelection, Profile};
unsafe extern "C" {
    fn fixture_process(value: bool);
    fn fixture_failure(value: u32);
    fn fixture_live() -> u32;
}
fn profile() -> Profile {
    Profile::from_normal_pci(&PciSelection {
        boot42: 0x14000000,
        boot4: 0,
        virtualization_8f020: None,
        linux_is_virtfn: false,
    })
    .unwrap()
}
fn key() -> nv_rs_core::gpu::gpu_arch::Key {
    nv_rs_core::gpu::gpu_arch::Key {
        architecture: 0x14,
        implementation: 0,
        hidrev: 0,
        tegra_type: 0,
    }
}
fn identity() -> Identity {
    Identity {
        word_c9c: 2,
        word_ca8: 34,
        owner_9d0: 0x24030000,
        uuid: Some([2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17]),
    }
}
#[test]
fn actual_owned_cpu_constructor_retains_cleanup_and_immutable_canonical_state() {
    let _lock = FIXTURE_LOCK.lock().unwrap();
    unsafe {
        fixture_failure(0);
        let mut architectures =
            pf_software::ArchitectureRegistry::<1>::new(NonZeroU64::new(0x24030000).unwrap());
        let cached = architectures.get_or_create(key()).unwrap();
        assert_eq!(cached.logical_base().unwrap().get(), identity().owner_9d0);
        let same = architectures.get_or_create(key()).unwrap();
        assert_eq!(same.logical_base().unwrap(), cached.logical_base().unwrap());
        drop(same);
        drop(cached);
        let mut owner = pf_software::PfSoftware::construct_with_architecture(
            profile(),
            &identity(),
            NonZeroU64::new(0x24000000).unwrap(),
            architectures.get_or_create(key()).unwrap(),
        )
        .unwrap_or_else(|_| panic!("constructor"));
        assert_eq!(fixture_live(), 4);
        assert_eq!(owner.profile(), Ok(profile()));
        owner
            .with_image(|image| {
                let q = |offset| u64::from_le_bytes(image[offset..offset + 8].try_into().unwrap());
                assert_eq!(image.len(), 0x6e70);
                assert_eq!(q(0x80), 0x24000038);
                assert_eq!(q(0x88), 0x24000050);
                assert_eq!(
                    u16::from_le_bytes(image[0x48..0x4a].try_into().unwrap()),
                    0x23
                );
                assert_eq!(u16::from_le_bytes(image[0x60..0x62].try_into().unwrap()), 2);
                assert_eq!(q(0xa0), 0x06773c30);
                assert_eq!(q(0x53e8), 0x24010000);
                assert_eq!(q(0x6b48), 0x240100a0);
                assert_eq!(image[0xcbd..0xccd], identity().uuid.unwrap());
            })
            .unwrap();
        fixture_process(false);
        assert_eq!(owner.close(), Err(-11));
        assert_eq!(fixture_live(), 4);
        fixture_process(true);
        owner.close().unwrap();
        assert_eq!(fixture_live(), 1);
        assert!(owner.with_image(|_| ()).is_err());
        for fail in 1..=3 {
            fixture_failure(fail);
            let mut failure = pf_software::PfSoftware::construct_with_architecture(
                profile(),
                &identity(),
                NonZeroU64::new(0x24000000).unwrap(),
                architectures.get_or_create(key()).unwrap(),
            )
            .err()
            .expect("allocation failure");
            assert_eq!(failure.error, -12);
            assert!(failure.owner.with_image(|_| ()).is_err());
            if fail == 2 {
                assert_eq!(failure.owner.diagnostic().unwrap().site, 999);
            }
            fixture_process(false);
            assert_eq!(failure.owner.close(), Err(-11));
            fixture_process(true);
            failure.owner.close().unwrap();
            drop(failure);
            assert_eq!(fixture_live(), 1);
        }
        fixture_failure(0);
        architectures.close().unwrap();
        assert_eq!(fixture_live(), 0);
    }
}

#[test]
fn actual_system_os_links_into_parent_and_retains_mmu_prefix_without_forged_policy() {
    let _lock = FIXTURE_LOCK.lock().unwrap();
    unsafe {
        fixture_process(true);
        fixture_failure(0);
        let mut architectures =
            pf_software::ArchitectureRegistry::<1>::new(NonZeroU64::new(0x24030000).unwrap());
        let mut sys = system_os::SystemOs::construct(NonZeroU64::new(0x60000000).unwrap()).unwrap();
        let reference = sys.reference().unwrap();
        assert!(!reference.is_sim_mods());
        assert_eq!(
            reference.properties(),
            [0, 0, 0, 1, 0, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0]
        );
        let mut parent = pf_software::PfSoftware::construct_with_architecture(
            profile(),
            &identity(),
            NonZeroU64::new(0x24000000).unwrap(),
            architectures.get_or_create(key()).unwrap(),
        )
        .unwrap_or_else(|_| panic!("PF parent"));
        let mut mmu = mmu_init::MmuInitialization::prepare_prefix(&parent).unwrap();
        assert_eq!(mmu.software_max_va_bytes(), 1u64 << 49);
        assert_eq!(mmu.software_format_version(), Some(2));
        assert_eq!(mmu.configured_big_page(), None);
        assert_eq!(
            mmu.advance_parent(&parent),
            Err(mmu_init::Error::Missing(mmu_init::Dependency::SystemOsLink))
        );
        assert_eq!(sys.close(), Err(-16));
        parent.attach_system_os(reference.logical_base()).unwrap();
        mmu.attach_system_os(&parent, reference)
            .unwrap_or_else(|_| panic!("same actual SYS/parent"));
        assert_eq!(
            mmu.advance_parent(&parent),
            Err(mmu_init::Error::Missing(
                mmu_init::Dependency::RegistryOwner
            ))
        );
        assert_eq!(mmu.configured_big_page(), None);
        assert_eq!(sys.close(), Err(-16));
        let mut foreign = pf_software::PfSoftware::construct_with_architecture(
            profile(),
            &identity(),
            NonZeroU64::new(0x25000000).unwrap(),
            architectures.get_or_create(key()).unwrap(),
        )
        .unwrap_or_else(|_| panic!("foreign"));
        assert_eq!(
            mmu.advance_parent(&foreign),
            Err(mmu_init::Error::ForeignParent)
        );
        foreign.close().unwrap();
        fixture_process(false);
        assert_eq!(sys.close(), Err(-11));
        fixture_process(true);
        drop(mmu);
        parent.close().unwrap();
        sys.close().unwrap();
        architectures.close().unwrap();
        assert_eq!(fixture_live(), 0);
    }
}

#[test]
fn architecture_cache_seals_shutdown_and_retains_live_clients_without_aliasing() {
    let _lock = FIXTURE_LOCK.lock().unwrap();
    unsafe {
        fixture_process(true);
        fixture_failure(0);
        let mut cache =
            pf_software::ArchitectureRegistry::<1>::new(NonZeroU64::new(0x70000000).unwrap());
        let mut reference = cache.get_or_create(key()).unwrap();
        let mut same = cache.get_or_create(key()).unwrap();
        assert_eq!(reference.logical_base(), same.logical_base());
        assert_eq!(fixture_live(), 1);
        cache.close().unwrap();
        assert!(matches!(cache.get_or_create(key()), Err(-19)));
        reference
            .with_image(|bytes| {
                assert_eq!(
                    u32::from_le_bytes(bytes[0x88..0x8c].try_into().unwrap()),
                    0x14
                )
            })
            .unwrap();
        fixture_process(false);
        assert_eq!(reference.close(), Err(-11));
        assert_eq!(fixture_live(), 1);
        fixture_process(true);
        reference.close().unwrap();
        assert_eq!(fixture_live(), 1);
        same.close().unwrap();
        assert_eq!(fixture_live(), 0);
        fixture_failure(1);
        let mut failed =
            pf_software::ArchitectureRegistry::<1>::new(NonZeroU64::new(0x71000000).unwrap());
        assert!(matches!(failed.get_or_create(key()), Err(-12)));
        assert_eq!(fixture_live(), 0);
        fixture_failure(0);
        failed.close().unwrap();
    }
}

#[test]
fn actual_boot_hal_and_primary_register_aperture_bind_owned_mapping_without_mmio() {
    let _lock = FIXTURE_LOCK.lock().unwrap();
    unsafe {
        fixture_process(true);
        fixture_failure(0);
        let mut architectures =
            pf_software::ArchitectureRegistry::<1>::new(NonZeroU64::new(0x24030000).unwrap());
        let mut owner = pf_software::PfSoftware::construct_with_architecture(
            profile(),
            &identity(),
            NonZeroU64::new(0x24000000).unwrap(),
            architectures.get_or_create(key()).unwrap(),
        )
        .unwrap_or_else(|_| panic!("PF"));
        assert_eq!(
            owner.bind_legacy_boot(0x140000a1, 0x14000000, 0),
            Ok(nv_rs_abi::NvStatus::OK)
        );
        owner
            .with_image(|image| {
                assert_eq!(
                    u32::from_le_bytes(image[0x9e8..0x9ec].try_into().unwrap()),
                    35
                );
                assert_eq!(
                    u64::from_le_bytes(image[0x1e68..0x1e70].try_into().unwrap()),
                    0x24030100
                );
            })
            .unwrap();
        assert_eq!(owner.construct_primary_register_access(), Err(-95));
        owner
            .attach_primary_mapping(NonZeroU64::new(0xf0000000).unwrap(), 0xabcd0000, 0x200000)
            .unwrap();
        fixture_failure(1);
        assert_eq!(
            owner.construct_primary_register_access(),
            Ok(nv_rs_abi::NvStatus(0x51))
        );
        owner
            .with_image(|image| {
                assert_eq!(
                    u64::from_le_bytes(image[0x4120..0x4128].try_into().unwrap()),
                    0x24000000
                );
                assert_eq!(
                    u64::from_le_bytes(image[0x1d98..0x1da0].try_into().unwrap()),
                    0x24000e30
                );
                assert_eq!(
                    u64::from_le_bytes(image[0x1d30..0x1d38].try_into().unwrap()),
                    0
                );
            })
            .unwrap();
        assert_eq!(fixture_live(), 4);
        fixture_failure(0);
        assert_eq!(
            owner.construct_primary_register_access(),
            Ok(nv_rs_abi::NvStatus::OK)
        );
        assert_eq!(fixture_live(), 5);
        owner
            .with_image(|image| {
                assert_eq!(
                    u64::from_le_bytes(image[0x1d30..0x1d38].try_into().unwrap()),
                    0x24020000
                )
            })
            .unwrap();
        assert_eq!(owner.construct_primary_register_access(), Err(-114));
        owner.close().unwrap();
        assert_eq!(fixture_live(), 1);
        architectures.close().unwrap();
        assert_eq!(fixture_live(), 0);
    }
}

include!("aperture_vectors.rs");
#[test]
fn complete_original_register_access_prefixes_match_owned_kernel_production() {
    let _lock = FIXTURE_LOCK.lock().unwrap();
    unsafe {
        fixture_process(true);
        fixture_failure(0);
        let mut architectures =
            pf_software::ArchitectureRegistry::<1>::new(NonZeroU64::new(0x24030000).unwrap());
        for &(length, failed, status, access, cached, aperture) in ORIGINAL_APERTURE_PREFIX {
            fixture_failure(0);
            let mut owner = pf_software::PfSoftware::construct_with_architecture(
                profile(),
                &identity(),
                NonZeroU64::new(0x24000000).unwrap(),
                architectures.get_or_create(key()).unwrap(),
            )
            .unwrap_or_else(|_| panic!("PF"));
            owner
                .attach_primary_mapping(
                    NonZeroU64::new(0xf0000000).unwrap(),
                    0xabcd0000,
                    u64::from(length),
                )
                .unwrap();
            if failed {
                fixture_failure(1);
            }
            assert_eq!(
                owner.construct_primary_register_access(),
                Ok(nv_rs_abi::NvStatus(status))
            );
            owner
                .with_image(|image| {
                    let q =
                        |offset| u64::from_le_bytes(image[offset..offset + 8].try_into().unwrap());
                    assert_eq!(q(0x4120), access);
                    assert_eq!(q(0x1d98), cached);
                    assert_eq!(q(0x1d30), if aperture == 0 { 0 } else { 0x24020000 });
                })
                .unwrap();
            owner.close().unwrap();
            assert_eq!(fixture_live(), 1);
        }
        fixture_failure(0);
        architectures.close().unwrap();
        assert_eq!(fixture_live(), 0);
    }
}

#[test]
fn cpu_shadow_policy_requires_an_explicit_clear_bit_zero() {
    let _lock = FIXTURE_LOCK.lock().unwrap();
    unsafe {
        fixture_process(true);
        fixture_failure(0);
        unsafe extern "C" {
            fn fixture_registry_options(options: *const core::ffi::c_char);
        }
        let mut architectures =
            pf_software::ArchitectureRegistry::<1>::new(NonZeroU64::new(0x24030000).unwrap());
        let mut sys = system_os::SystemOs::construct(NonZeroU64::new(0x60000000).unwrap()).unwrap();
        let mut parent = pf_software::PfSoftware::construct_with_architecture(
            profile(),
            &identity(),
            NonZeroU64::new(0x24000000).unwrap(),
            architectures.get_or_create(key()).unwrap(),
        )
        .unwrap_or_else(|_| panic!("parent"));
        parent
            .attach_system_os(sys.reference().unwrap().logical_base())
            .unwrap();
        for (options, expected) in [
            (c"", None),
            (c"RMAcrUseCeForShadowCopy=0", Some(Ok(0))),
            (c"RMAcrUseCeForShadowCopy=1", Some(Err(1))),
            (c"RMAcrUseCeForShadowCopy=2", Some(Ok(2))),
            (c"RMAcrUseCeForShadowCopy=3", Some(Err(3))),
            (c"RMAcrUseCeForShadowCopy=256", Some(Ok(256))),
            (c"RMAcrUseCeForShadowCopy=257", Some(Err(257))),
        ] {
            fixture_registry_options(options.as_ptr());
            let mut registry = registry::LinuxRegistry::open(&parent, sys.reference().unwrap())
                .unwrap_or_else(|_| panic!("registry"));
            let result = wpr_policy::CpuShadowPolicy::read(&mut registry, &parent);
            match expected {
                None => assert!(matches!(
                    result,
                    Err(wpr_policy::Error::NeedsCompleteRegistry(_))
                )),
                Some(Ok(value)) => {
                    let policy = result.unwrap();
                    assert_eq!(policy.value(), value);
                    policy.validate().unwrap();
                }
                Some(Err(value)) => assert_eq!(
                    result.err(),
                    Some(wpr_policy::Error::CopyEngineRequired(value))
                ),
            }
            assert_eq!(registry.executed_reads(), 1);
            assert_eq!(registry.last_base_status(), None);
            registry.close().unwrap();
        }
        fixture_registry_options(core::ptr::null());
        parent.close().unwrap();
        sys.close().unwrap();
        architectures.close().unwrap();
        assert_eq!(fixture_live(), 0);
    }
}

fn gp104_key() -> nv_rs_core::gpu::gpu_arch::Key {
    nv_rs_core::gpu::gpu_arch::Key {
        architecture: 0x13, implementation: 4, hidrev: 0, tegra_type: 0,
    }
}
fn gp104_profile() -> Profile {
    // Explicit observed PF3 factors, not a live PCI selection.
    Profile { architecture: 0x13, implementation: 4, ..profile() }
}

#[test]
fn gp104_and_gv100_cache_distinct_actual_cpu_hal_owners() {
    let _lock = FIXTURE_LOCK.lock().unwrap();
    unsafe {
        fixture_process(true);
        fixture_failure(0);
        let mut cache = pf_software::ArchitectureRegistry::<2>::new(
            NonZeroU64::new(0x24030000).unwrap());
        let mut gv = cache.get_or_create(key()).unwrap();
        let mut gp = cache.get_or_create(gp104_key()).unwrap();
        let mut same = cache.get_or_create(gp104_key()).unwrap();
        assert_eq!(fixture_live(), 2);
        assert_ne!(gp.logical_base().unwrap(), gv.logical_base().unwrap());
        assert_eq!(gp.logical_base().unwrap(), same.logical_base().unwrap());
        assert_eq!(gp.key(), Ok(gp104_key()));
        for (owner, expected_index, descriptor) in [
            (&gv, 0x23u32, 0x0113b3f0u64),
            (&gp, 0x1fu32, 0x0113b430u64),
        ] {
            let base = owner.logical_base().unwrap();
            owner.with_image(|image| {
                assert_eq!(u16::from_le_bytes(image[0x48..0x4a].try_into().unwrap()),
                    expected_index as u16);
            }).unwrap();
            owner.with_legacy_hal(|hal| {
                assert_eq!(hal.index(), expected_index);
                assert_eq!(hal.logical_base().get(), base.get()+0x100);
                assert_eq!(u64::from_le_bytes(hal.image()[0x48..0x50].try_into().unwrap()),
                    descriptor);
            }).unwrap();
        }
        assert!(cache.has_external_references().unwrap());
        cache.close().unwrap();
        assert!(matches!(cache.get_or_create(gp104_key()), Err(-19)));
        gv.close().unwrap();
        gp.close().unwrap();
        assert_eq!(fixture_live(), 1);
        assert_eq!(same.with_legacy_hal(|hal| hal.index()), Ok(0x1f));
        fixture_process(false);
        assert_eq!(same.close(), Err(-11));
        fixture_process(true);
        same.close().unwrap();
        assert_eq!(fixture_live(), 0);

        let mut cache = pf_software::ArchitectureRegistry::<1>::new(
            NonZeroU64::new(0x25030000).unwrap());
        assert!(matches!(cache.get_or_create(nv_rs_core::gpu::gpu_arch::Key {
            implementation: 6, ..gp104_key()
        }), Err(-95)));
        assert_eq!(fixture_live(), 0);
        fixture_failure(1);
        assert!(matches!(cache.get_or_create(gp104_key()), Err(-12)));
        assert_eq!(fixture_live(), 0);
        fixture_failure(0);
        drop(cache.get_or_create(gp104_key()).unwrap());
        cache.close().unwrap();
        assert_eq!(fixture_live(), 0);
    }
}

#[test]
fn gp104_in_place_pf_owner_binds_selected_hal_and_cleans_partial_allocations() {
    let _lock = FIXTURE_LOCK.lock().unwrap();
    unsafe {
        fixture_process(true);
        fixture_failure(0);
        let mut cache = pf_software::ArchitectureRegistry::<1>::new(
            NonZeroU64::new(0x24030000).unwrap());
        // Retain one cached architecture, then inject failures only into PF.
        drop(cache.get_or_create(gp104_key()).unwrap());
        let base = NonZeroU64::new(0x24000000).unwrap();
        for fail in [1, 2, 3, 0] {
            fixture_failure(fail);
            let mut storage = core::mem::MaybeUninit::<pf_software::PfSoftware>::uninit();
            let result = pf_software::PfSoftware::construct_in_place(
                storage.as_mut_ptr(), gp104_profile(), &identity(), base,
                cache.get_or_create(gp104_key()).unwrap());
            let mut owner = storage.assume_init();
            if fail != 0 {
                assert_eq!(result.err().unwrap().0, -12);
                assert!(owner.with_image(|_| ()).is_err());
                assert!(owner.bind_legacy_boot(0x13400000, 0x13400000, 0).is_err());
            } else {
                assert!(result.is_ok());
                assert_eq!(owner.profile(), Ok(gp104_profile()));
                assert_eq!(fixture_live(), 4);
                // Reject a foreign HAL before binding the correct one.
                assert_eq!(owner.bind_legacy_boot(0x14000000, 0x14000000, 0),
                    Ok(nv_rs_abi::NvStatus(0x56)));
                assert_eq!(owner.bind_legacy_boot(0x13400000, 0x13400000, 0),
                    Ok(nv_rs_abi::NvStatus::OK));
                owner.with_image(|image| {
                    let q = |off| u64::from_le_bytes(image[off..off+8].try_into().unwrap());
                    assert_eq!(u16::from_le_bytes(image[0x48..0x4a].try_into().unwrap()), 0x1f);
                    assert_eq!(q(0x9d0), identity().owner_9d0);
                    assert_eq!(u32::from_le_bytes(image[0x9e8..0x9ec].try_into().unwrap()), 0x1f);
                    assert_eq!(q(0x1e68), 0x24030100);
                }).unwrap();
                // No physical mapping or register aperture was attached.
                assert_eq!(owner.construct_primary_register_access(), Err(-95));
            }
            fixture_process(false);
            assert_eq!(owner.close(), Err(-11));
            fixture_process(true);
            owner.close().unwrap();
            assert_eq!(fixture_live(), 1);
        }
        fixture_failure(0);
        cache.close().unwrap();
        assert_eq!(fixture_live(), 0);
    }
}

#[test]
fn explicit_gp104_owner_does_not_admit_pci_or_mixed_pf_identity() {
    let _lock = FIXTURE_LOCK.lock().unwrap();
    unsafe {
        fixture_process(true);
        fixture_failure(0);
        assert!(Profile::from_normal_pci(&PciSelection {
            boot42: 0x13400000, boot4: 0, virtualization_8f020: None,
            linux_is_virtfn: false,
        }).is_err());
        let mut cache = pf_software::ArchitectureRegistry::<1>::new(
            NonZeroU64::new(0x24030000).unwrap());
        let base = NonZeroU64::new(0x24000000).unwrap();
        for (profile, wrong_base) in [(profile(), false), (gp104_profile(), true)] {
            let mut id = identity();
            if wrong_base { id.owner_9d0 += 0x1000; }
            let mut storage = core::mem::MaybeUninit::<pf_software::PfSoftware>::uninit();
            let result = pf_software::PfSoftware::construct_in_place(
                storage.as_mut_ptr(), profile, &id, base,
                cache.get_or_create(gp104_key()).unwrap());
            let mut owner = storage.assume_init();
            assert_eq!(result, Err((-22, Some(nv_rs_abi::NvStatus(0x40)))));
            assert!(owner.with_image(|_| ()).is_err());
            assert!(owner.bind_legacy_boot(0x13400000, 0x13400000, 0).is_err());
            owner.close().unwrap();
            assert_eq!(fixture_live(), 1);
        }
        cache.close().unwrap();
        assert_eq!(fixture_live(), 0);
    }
}
