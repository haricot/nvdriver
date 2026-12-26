// SPDX-License-Identifier: MIT
// Kernel-unit only. Uses the real RM channel table and LiveEngine with the
// in-memory PCI/VRAM provider. No driver device, Falcon or GPU execution.
use crate::gp104_residency::compute::{self as transfer, probe::RetainedGpu};
use core::num::NonZeroU64;
use nv_rs_core::{
    fifo::load::BAR1_USERD_BASE,
    gpu::{
        gp104_compute::{self, Grants, Layout, Owner},
        gp104_fecs_lifecycle::GOLDEN_MIN_NONZERO_DWORDS,
        gp104_vram_check::GP104_STAGE_BASE,
        gp10x_activation::{self as activation, Binding, Plan, Step, Transaction, Undo},
        gp10x_secure_transport::residency,
        gp10x_vpr_scrub::{ProtectionSnapshot, FWSEC_SCRATCH_BASE, FWSEC_SCRATCH_END},
        legacy_hal::mmu_v2_pascal::Bar1VramSpan as Bar1,
        timeout::GpuId,
    },
    le,
    mmu::{
        engine_cache::EngineCache,
        engine_discovery::Topology,
        gp10x_geometry::{GeometryRequest, ReservationInventory},
        gp10x_reservations::{
            maxq, CaptureId, Evidence::Confirmed, OwnershipReport, ProtectionEvidence,
            ReservationSnapshot, Wpr1Observation,
        },
        gp10x_vram::Gp10xCapacity,
        pramin,
        vram::Range,
    },
    rmapi::{
        channel,
        gp10x_layout::USER_GRANULE,
        memory::NoOs,
        providers::class_db::{records_for_arch, Stage},
        vaspace::VaSpace,
    },
};

include!("../tests/gp104/fecs_fixture.rs");
include!("../tests/gp104/fifo_fixture.rs");
mod fixture {
    include!("../tests/gp104/compute_fixture.rs");
}

const GPU: u32 = 0x10de_1be0;
const CLIENT: u32 = 1;
const TSG: u32 = 2;
const CHANNEL: u32 = 3;
const COMPUTE: u32 = 4;
const FIFO_VA: u64 = 0x2_0040_0000;
// Values measured together. The simulator supplies its own image and grants.
const MAIN: u32 = 0xeb100;
const ATTRIB: u32 = 0x40f800;
type Channels = channel::Table<crate::rmapi_node::kernel_alloc::KernelAlloc>;

fn maxq_id(generation: u64) -> CaptureId {
    CaptureId {
        gpu_id: GPU,
        generation: NonZeroU64::new(generation).unwrap(),
    }
}

fn modeled_grants(id: CaptureId) -> Grants {
    Grants {
        vram: Some(id),
        fifo: [Some(id); 7],
    }
}

fn compute_layout(
    id: CaptureId,
    snap: ProtectionSnapshot,
    internal_bytes: u64,
) -> Result<Layout, gp104_compute::Error> {
    compute_layout_with_exclusions(
        id,
        snap,
        GeometryRequest {
            alignment: 0x20000,
            internal_bytes,
            min_user_bytes: 0x20_0000,
        },
        &[],
    )
}

fn compute_layout_with_exclusions(
    id: CaptureId,
    snap: ProtectionSnapshot,
    request: GeometryRequest,
    excluded: &[Range],
) -> Result<Layout, gp104_compute::Error> {
    let capacity = Gp10xCapacity::from_register(ChipId::Gp104, 0x208).unwrap();
    // Independent exclusion. Do not select either side of +ca8 from a size
    // register alone, or infer an empty inventory from the old teardown.
    let firmware = [
        Range {
            start: 0,
            end: maxq::WORK.end,
        },
        Range {
            start: 0x1d30_0000,
            end: 0x1_fd30_0000,
        },
        Range {
            start: GP104_STAGE_BASE,
            end: maxq::TOP,
        },
    ];
    Layout::from_inventory(
        capacity,
        OwnershipReport {
            id,
            exclusive_driver: Confirmed,
            memory_initialized: Confirmed,
            prior_engines_quiesced: Confirmed,
            display_detached: Confirmed,
            selectors_restored: Confirmed,
            inventory_complete: Confirmed,
        },
        ReservationSnapshot {
            id,
            capacity,
            wpr1: Wpr1Observation::DisabledVerified,
            vpr_status: Some(snap.vpr_info),
            inventory: ReservationInventory {
                wpr: Some(&[]),
                vpr: Some(&[]),
                firmware: Some(&firmware),
                display: Some(&[maxq::SCREEN, maxq::WORK, maxq::DEST]),
                existing_allocations: Some(&[]),
                other: Some(excluded),
            },
        },
        ProtectionEvidence {
            id,
            capacity,
            additional_wpr: Some(&[]),
            vpr: Some(&[]),
        },
        snap,
        request,
    )
}

fn compute_plan(layout: Layout, size: u32) -> Plan {
    let binding = layout.binding();
    let (discovery, evidence) = fixture::discovery(binding, size);
    Plan::new(binding, discovery, evidence).unwrap()
}

// Keep SD-34's upper limit and one frame below the descending heap. Only
// the simulator can use that frame for the channel's nine packet pages.
// Enlarging this fixture grants no VRAM to the driver.
fn maxq_arena(bytes: u64) -> Layout {
    maxq_arena_at(GP104_STAGE_BASE, bytes, USER_GRANULE)
}

fn maxq_arena_at(end: u64, bytes: u64, user_bytes: u64) -> Layout {
    let start = end - bytes;
    let layout = compute_layout_with_exclusions(
        maxq_id(1),
        snap_after_scrub(),
        GeometryRequest {
            alignment: USER_GRANULE,
            internal_bytes: bytes - user_bytes,
            min_user_bytes: user_bytes,
        },
        &[
            Range {
                start: 0,
                end: start,
            },
            Range {
                start: end,
                end: maxq::TOP,
            },
        ],
    )
    .unwrap();
    assert_eq!(layout.grant_range(), Range { start, end });
    assert_eq!(layout.binding().projection.user_bytes(), user_bytes);
    layout
}

#[test]
fn gp104_maxq_resident_firmware_requires_the_exact_transfer_geometry() {
    use nv_rs_core::gpu::{
        gp104_acr_lifecycle::MaxqAcrReservation, gp104_fecs_lifecycle::retained::Firmware,
    };

    let firmware = Firmware::fresh();
    let boot = MaxqAcrReservation::BOOT_BYTES;
    let bytes = 13 << 20;
    let control = maxq_arena(boot);
    let extended = maxq_arena(boot + USER_GRANULE);
    let resident = maxq_arena(bytes);
    assert_eq!(firmware.preflight(control.binding()), Ok(()));
    assert_eq!(firmware.preflight(extended.binding()), Err(-116));
    assert_eq!(firmware.preflight(resident.binding()), Err(-116));
    assert_eq!(firmware.preflight_transfer(&resident), Ok(()));

    // The aligned secure image still lands at the same address when the
    // upper granule disappears. Check the original ceiling as well.
    let shifted = maxq_arena_at(GP104_STAGE_BASE - USER_GRANULE, bytes, USER_GRANULE);
    assert_eq!(shifted.userd(), resident.userd());
    for other in [
        control,
        extended,
        shifted,
        maxq_arena(bytes - USER_GRANULE),
        maxq_arena(bytes + USER_GRANULE),
        maxq_arena_at(GP104_STAGE_BASE, bytes, 2 * USER_GRANULE),
    ] {
        assert_eq!(firmware.preflight_transfer(&other), Err(-116), "{other:?}");
    }
}

#[test]
fn gp104_maxq_resident_startup_stays_in_the_original_boot_heap() {
    use nv_rs_core::gpu::gp104_acr_lifecycle::MaxqAcrReservation;

    let control = maxq_arena(MaxqAcrReservation::BOOT_BYTES);
    let resident = maxq_arena(13 << 20);
    let boot = compute_plan(control, MAIN);
    let live = compute_plan(resident, MAIN);
    let (fecs, _) = fixture::discovery(resident.binding(), MAIN);
    let group = resident.resident_buffers(&live, ATTRIB).unwrap().group.1;
    assert_eq!(group.start, 0x1_fe22_c000);
    assert_eq!(
        resident.projected_group_start(&fecs, ATTRIB),
        Some(group.start)
    );
    assert_eq!(resident.projected_group_start(&fecs, 0), None);
    assert_eq!(resident.projected_group_start(&fecs, 0x52_7400), None);
    assert_eq!(control.projected_group_start(&fecs, ATTRIB), None);
    let (foreign, _) = fixture::discovery(control.binding(), MAIN);
    assert_eq!(resident.projected_group_start(&foreign, ATTRIB), None);
    let a = boot.allocations();
    let b = live.allocations();
    assert_eq!(resident.userd(), control.userd());
    assert_eq!(resident.tables(), control.tables());
    assert_eq!(b.dummy(), a.dummy());
    assert_eq!(b.runlists(), a.runlists());
    assert_eq!(b.main_context(), a.main_context());
    assert_eq!(b.main_context().start, 0x1_fe74_d000);
    assert!(control.fits_maxq_boot(a));
    assert!(resident.fits_maxq_boot(b));
    // Equal addresses do not make the two projections interchangeable.
    assert!(!resident.fits_maxq_boot(a));

    let original = activation_layout(&mut Model::isolated(control));
    let full = activation_layout(&mut Model::isolated(resident));
    assert_eq!(original.internal_floor() - full.internal_floor(), 5 << 20);
    assert_eq!(control.maxq_control_layout(original, a), Some(original));
    assert_eq!(resident.maxq_control_layout(full, b), Some(original));
    assert_eq!(resident.maxq_control_layout(original, b), None);
    assert_eq!(resident.maxq_control_layout(full, a), None);

    // MAIN may reach the bottom of the original internal heap. The next
    // aligned FECS word consumes a page from the withheld user frame.
    let floor = control.binding().projection.internal().start;
    let limit = 0x12_9000;
    let edge = compute_plan(resident, limit);
    let over = compute_plan(resident, limit + 0x100);
    assert_eq!(edge.allocations().main_context().start, floor);
    assert_eq!(over.allocations().main_context().start, floor - Bar1::PAGE);
    assert!(resident.fits_maxq_boot(edge.allocations()));
    assert!(!resident.fits_maxq_boot(over.allocations()));
    assert_eq!(resident.maxq_control_layout(full, over.allocations()), None);
}

#[test]
fn gp104_maxq_resident_gr_requires_more_than_the_control_arena() {
    use nv_rs_core::{
        gpu::gp104_acr_lifecycle::MaxqAcrReservation,
        rmapi::gp10x_layout::{Error::InsufficientSpace, Resource},
    };

    let preflight = |arena_bytes| {
        let layout = maxq_arena(arena_bytes);
        layout.resident_buffers(&compute_plan(layout, MAIN), ATTRIB)
    };

    assert_eq!(
        preflight(MaxqAcrReservation::BOOT_BYTES),
        Err(gp104_compute::Error::Layout(InsufficientSpace {
            resource: Resource::Attributes,
            required_bytes: 0x410000,
            remaining_bytes: 0x1a000,
        }))
    );

    // Measure the exact footprint from the last allocation in the plan.
    // The full arena must round up to a user frame, even though the
    // internal allocator only rounds each individual buffer to a page.
    let minimum = 0xcf0000;
    let buffers = preflight(minimum).unwrap();
    let occupied = GP104_STAGE_BASE - buffers.group.1.start + USER_GRANULE;
    assert_eq!(occupied, 0xce4000);
    assert_eq!(occupied.next_multiple_of(USER_GRANULE), minimum);
    assert_eq!(
        preflight(minimum - USER_GRANULE),
        Err(gp104_compute::Error::Layout(InsufficientSpace {
            resource: Resource::GroupContext,
            required_bytes: 0xec000,
            remaining_bytes: 0xe8000,
        }))
    );

    // At the buffer-only minimum there are twelve pages left. The live
    // engine simulation must reject the channel and unwind before Publish.
    let mut tx = Model::isolated(maxq_arena(minimum)).transaction();
    assert_eq!(
        tx.activate(),
        Err(activation::ActivationError::Failed {
            step: Step::StageConsumers,
            cause: activation::Cause::Provider(status::NO_MEMORY),
            cleanup: None,
        })
    );
    assert_eq!(tx.phase(), activation::Phase::Retired);
    let m = tx.backend();
    assert!(m.quiesced && !m.published && !m.claim.occupied());
}

// BAR1 and PRAMIN must see the same data. The existing engine separately
// verifies the complete table image and the bind and invalidation sequence.
// Any unrequested access in another kernel test remains a fixture failure.
fn with_userd_bar<R>(pci: *mut c_void, f: impl FnOnce(&mut MockPramin, Range, bool) -> R) -> R {
    assert_eq!(ACTIVE_MOCK_PCI.with(Cell::get), pci);
    MOCK_PRAMIN.with(|m| {
        let mut m = m.borrow_mut();
        let m = m.as_mut().expect("BAR1 requires mock PCI");
        let (span, mapped) = m.userd_fixture.expect("unexpected BAR1 call");
        f(m, span, mapped)
    })
}

#[unsafe(no_mangle)]
extern "C" fn nv_rs_pci_bar1_map(pci: *mut c_void, offset: u64, bytes: u64) -> i32 {
    with_userd_bar(pci, |m, span, mapped| {
        assert!(!mapped);
        assert_eq!((offset, bytes), (Bar1::VA, span.end - span.start));
        m.userd_fixture = Some((span, true));
    });
    0
}

#[unsafe(no_mangle)]
extern "C" fn nv_rs_pci_bar1_unmap(pci: *mut c_void) {
    with_userd_bar(pci, |m, span, mapped| {
        assert!(mapped);
        m.userd_fixture = Some((span, false));
    });
}

fn userd_word(pci: *mut c_void, offset: u64, write: Option<u32>) -> u32 {
    with_userd_bar(pci, |m, span, mapped| {
        assert!(mapped && offset.is_multiple_of(4) && offset < span.end - span.start);
        let addr = span.start + offset;
        if let Some(word) = write {
            if let Some(p) = &mut m.posted {
                p.userd_stores.push((addr, word, p.pending.len()));
            }
            m.vram.insert(addr, word);
        }
        // MockPramin omits zero words, including a freshly cleared USERD.
        m.vram.get(&addr).copied().unwrap_or(0)
    })
}

#[unsafe(no_mangle)]
extern "C" fn nv_rs_pci_bar1_read32(pci: *mut c_void, offset: u64, out: *mut u32) -> i32 {
    assert!(!out.is_null());
    // SAFETY: bind_pascal_userd_bar1 supplies a live, exclusive local word.
    unsafe { *out = userd_word(pci, offset, None) };
    0
}

#[unsafe(no_mangle)]
extern "C" fn nv_rs_pci_bar1_userd_echo(pci: *mut c_void, offset: u64, value: u32) -> i32 {
    nv_rs_pci_bar1_write32(pci, offset, value)
}

#[unsafe(no_mangle)]
extern "C" fn nv_rs_pci_bar1_write32(pci: *mut c_void, offset: u64, value: u32) -> i32 {
    userd_word(pci, offset, Some(value));
    0
}

impl pramin::Registers for MockPramin {
    fn read32(&mut self, offset: u32) -> Result<u32, NvStatus> {
        self.pci_read32(u64::from(offset))
    }
    fn write32(&mut self, offset: u32, value: u32) -> Result<(), NvStatus> {
        self.pci_write32(u64::from(offset), value)
    }
}

struct DefaultSpace;

impl channel::Resolver for DefaultSpace {
    fn space(&self, client: u32, handle: u32) -> Result<channel::SpaceInfo, NvStatus> {
        if (client, handle) != (CLIENT, 0) {
            return Err(status::OBJECT_NOT_FOUND);
        }
        Ok(channel::SpaceInfo {
            handle,
            space: VaSpace::DEVICE_DEFAULT,
            directory: None,
        })
    }
    fn memory(&self, _: u32, _: u32) -> Option<channel::MemoryInfo> {
        None
    }
}

fn rm_ok(status: NvStatus) -> Result<(), NvStatus> {
    if status == NvStatus::OK {
        Ok(())
    } else {
        Err(status)
    }
}

struct Isolated {
    owner: Owner,
    cache: EngineCache<10>,
    grants: Cell<Grants>,
}

type ListPairs = [[u64; 2]; MAX_RUNLISTS];

// The registered test must not create another Owner, cache or reservation.
// Both paths drive the same LiveEngine, RM table and SM61 interpreter.
enum ClaimSource<'op, 'slot, 'io> {
    Isolated(Box<Isolated>),
    Registered {
        held: RefCell<&'op mut RetainedGpu<'slot, 'io>>,
        binding: Binding,
        pairs: Option<ListPairs>,
        released: bool,
    },
}

fn fixture_cache(
    c: &EngineCache<10>,
) -> Result<nv_rs_core::mmu::engine_cache::Published<'_>, NvStatus> {
    c.published(c.owner()).map_err(|_| status::INVALID_STATE)
}

impl ClaimSource<'_, '_, '_> {
    fn isolated(&self) -> &Isolated {
        let Self::Isolated(local) = self else {
            panic!("isolated fixture required")
        };
        local
    }

    fn isolated_mut(&mut self) -> &mut Isolated {
        let Self::Isolated(local) = self else {
            panic!("isolated fixture required")
        };
        local
    }

    fn occupied(&self) -> bool {
        match self {
            Self::Isolated(local) => local.owner.occupied(),
            Self::Registered { released, .. } => !released,
        }
    }
}

struct Model<'op, 'slot, 'io> {
    mock: MockPraminGuard,
    claim: ClaimSource<'op, 'slot, 'io>,
    layout: Layout,
    engine: LiveEngine,
    channels: Channels,
    published: bool,
    quiesced: bool,
    sparse: bool,
    stale_group_copy: bool,
    wrong_buffer: bool,
    foreign_controller: bool,
}

impl<'op, 'slot, 'io> Model<'op, 'slot, 'io> {
    fn maxq() -> Self {
        Self::maxq_with_internal(32 << 20)
    }

    fn maxq_with_internal(bytes: u64) -> Self {
        Self::isolated(compute_layout(maxq_id(1), snap_after_scrub(), bytes).unwrap())
    }

    fn isolated(layout: Layout) -> Self {
        let mut cache = EngineCache::<10>::new(GpuId(GPU)).unwrap();
        cache
            .construct_gp104(cache.owner(), &gp104_fifo_topology())
            .unwrap();
        let claim = ClaimSource::Isolated(Box::new(Isolated {
            owner: Owner::new(GPU),
            cache,
            grants: Cell::new(modeled_grants(layout.binding().id)),
        }));
        Self::for_claim(claim, layout, MockPraminGuard::install())
    }

    fn registered(
        held: &'op mut RetainedGpu<'slot, 'io>,
        layout: Layout,
        pci: *mut c_void,
    ) -> Self {
        assert!(!pci.is_null());
        let claim = ClaimSource::Registered {
            held: RefCell::new(held),
            binding: layout.binding(),
            pairs: None,
            released: false,
        };
        // One PCI token and one transfer claim. The C fixture models parking
        // and restoring the seven lists, while engine accesses (PRAMIN, BAR1
        // and scheduling) stay in the separate Rust simulation.
        Self::for_claim(claim, layout, MockPraminGuard::install_for(pci))
    }

    fn for_claim(
        claim: ClaimSource<'op, 'slot, 'io>,
        layout: Layout,
        mock: MockPraminGuard,
    ) -> Self {
        let snap = snap_after_scrub();
        mock.with(|m| {
            let [size, base] = snap.fwsec_scratch.unwrap();
            m.plain_regs.insert(u64::from(FWSEC_SCRATCH_BASE), size);
            m.plain_regs.insert(u64::from(FWSEC_SCRATCH_END), base);
            m.plain_regs.insert(0x200, 0x4000_2121 | 0x1000);
            m.plain_regs.insert(0x2008, 4096);
            m.bar1_bytes = Some(256 << 20);
            m.userd_fixture = Some((layout.userd(), false));
        });
        Self {
            mock,
            claim,
            layout,
            engine: LiveEngine::new(),
            channels: Channels::new_in(),
            published: false,
            quiesced: false,
            sparse: false,
            stale_group_copy: false,
            wrong_buffer: false,
            foreign_controller: false,
        }
    }

    fn transaction(self) -> Transaction<Self> {
        Transaction::new(compute_plan(self.layout, MAIN), self)
    }

    fn stage_engine(&mut self, plan: &Plan) -> Result<(), NvStatus> {
        let layout = match &mut self.claim {
            ClaimSource::Isolated(local) => {
                local.owner.bound_layout(&self.layout, local.grants.get())
            }
            ClaimSource::Registered { held, .. } => held.get_mut().bound_layout(),
        }
        .ok_or(status::INVALID_STATE)?;
        let a = plan.allocations();
        let engine = &mut self.engine;
        engine
            .activate_legacy(
                plan.binding().id.gpu_id,
                self.mock.pci(),
                legacy_hal::chip::profile_for_chip(ChipId::Gp104),
                u64::from(a.main_context_word()),
                layout,
            )
            .map_err(|_| status::INVALID_STATE)?;
        if self.wrong_buffer {
            engine.runlist_bufs[6][1] = engine.runlist_bufs[0][0];
        }
        assert_eq!(
            self.layout.tables().start,
            plan.binding().projection.internal().end
        );
        match &mut self.claim {
            ClaimSource::Isolated(local) => {
                let (actual, reported) = engine.gp104_memory()?;
                let cache = fixture_cache(&local.cache)?;
                local
                    .owner
                    .bind_runtime_memory(plan, local.grants.get(), actual, &cache, reported)
                    .map_err(|_| status::INVALID_STATE)
            }
            ClaimSource::Registered { held, pairs, .. } => {
                let held = held.get_mut();
                if self.foreign_controller {
                    // Route the foreign token only to the thread-local mock.
                    // Holding its exclusive borrow traps even an attempted
                    // engine register read before controller validation.
                    let mut tag = 0u8;
                    let foreign = core::ptr::from_mut(&mut tag).cast();
                    let pci = core::mem::replace(&mut engine.pci, foreign);
                    assert_ne!(pci, foreign);
                    let result = ACTIVE_MOCK_PCI.with(|active| {
                        assert_eq!(active.replace(foreign), pci);
                        let result = self
                            .mock
                            .with(|_| transfer::probe::bind_gp104_memory(engine, held, plan));
                        active.set(pci);
                        result
                    });
                    engine.pci = pci;
                    assert_eq!(result, Err(status::INVALID_STATE));
                    assert!(held.bound_layout().is_none());
                    return result;
                }
                transfer::probe::bind_gp104_memory(engine, held, plan)?;
                *pairs = Some(engine.runlist_bufs);
                Ok(())
            }
        }
    }

    fn fifo_matches(&self) -> bool {
        let actual = &self.engine.runlist_bufs;
        match &self.claim {
            ClaimSource::Isolated(local) => fixture_cache(&local.cache)
                .is_ok_and(|cache| local.owner.fifo_matches(local.grants.get(), &cache, actual)),
            // Per-word model checks cannot reborrow the provider from inside
            // its own staging callback. Compare all addresses to the set
            // accepted at binding. Each queue entry separately revalidates
            // the actual owner, lease, topology, addresses and GR mappings.
            ClaimSource::Registered {
                pairs, released, ..
            } => !released && pairs.as_ref() == Some(actual),
        }
    }

    fn prepare_resident_gr(&mut self, plan: &Plan) -> Result<(), NvStatus> {
        let buffers = self
            .layout
            .resident_buffers(plan, ATTRIB)
            .map_err(|_| status::NO_MEMORY)?;
        let e = &mut self.engine;
        let main = e.gr_ctx_vram;
        // The FecsSim save fixture writes a fresh image in this generation.
        self.mock.with(|m| {
            m.vram.insert(main + 0x1c, 1);
            m.vram.extend(simulated_fecs_words(main, self.sparse));
            // Exercise the non-page-aligned end of MAIN and its padding.
            m.vram.insert(main + u64::from(MAIN) - 4, 0x1357_9bdf);
            m.vram
                .insert(buffers.group.1.start + u64::from(MAIN), 0x2468_ace0);
        });
        let image = self.mock.with(|m| {
            m.vram
                .range(main..main + u64::from(MAIN))
                .filter(|(_, w)| **w != 0)
                .count()
        });
        if image < GOLDEN_MIN_NONZERO_DWORDS as usize {
            return Err(status::INVALID_STATE);
        }
        for (_, span) in buffers.globals {
            assert_eq!(
                e.alloc_vram(span.end - span.start, Bar1::PAGE),
                Some(span.start)
            );
        }
        Ok(())
    }

    fn open_compute_channel(&mut self, plan: &Plan) -> Result<(), NvStatus> {
        let buffers = self
            .layout
            .resident_buffers(plan, ATTRIB)
            .map_err(|_| status::NO_MEMORY)?;
        let e = &mut self.engine;
        let table = &mut self.channels;
        let next = Cell::new(0x100u32);
        let internal = |_, _| {
            next.set(next.get() + 1);
            Some(next.get())
        };
        let mut group_params = [0; channel::GROUP_PARAMS];
        le::idx::put_u32(&mut group_params, 12, 1);
        rm_ok(table.group_alloc(
            e,
            &DefaultSpace,
            &channel::GroupRequest {
                client: CLIENT,
                handle: TSG,
                gpu: plan.binding().id.gpu_id,
                va_mode: 0,
                params: &group_params,
                internal: &internal,
            },
        ))?;
        let group = table.group(CLIENT, TSG).unwrap();
        assert_eq!(e.vram_cursor, buffers.methods.start);
        let (phys, size) = e.gr_context_buffer_for_group(group.id, table)?;
        assert_eq!((phys, size), (buffers.group.1.start, u64::from(MAIN)));
        assert_eq!(
            e.gr_context_buffer_for_group(group.id, table)?,
            (phys, size)
        );
        self.mock.with(|m| {
            assert_ne!(phys, e.gr_ctx_vram);
            assert_eq!(m.vram[&(phys + size)], 0x2468_ace0);
            for offset in (0..size).step_by(4) {
                assert_eq!(
                    m.vram.get(&(phys + offset)).copied().unwrap_or(0),
                    m.vram.get(&(e.gr_ctx_vram + offset)).copied().unwrap_or(0)
                );
            }
        });
        for (va, span) in buffers.globals.into_iter().chain([buffers.group]) {
            rm_ok(e.map_rm_default_vram(va, span.start, span.end - span.start, 0))?;
        }
        // Two GPFIFO pages, input/output and the five Pascal packet pages.
        let user = plan.binding().projection.user_region();
        let size_bytes = PAGES.push + Bar1::PAGE - FIFO_VA;
        assert!(user.last >= user.base + size_bytes - 1);
        rm_ok(e.map_rm_default_vram(FIFO_VA, user.base, size_bytes, 0))?;
        let mut params = [0; channel::CHANNEL_PARAMS];
        le::idx::put_u64(&mut params, 8, FIFO_VA);
        le::idx::put_u32(&mut params, 0x10, pascal::ENTRIES);
        rm_ok(table.channel_alloc(
            e,
            &mut NoOs,
            &DefaultSpace,
            &|_| Some(1),
            &mut channel::ChannelRequest {
                class: channel::CLASS_CHANNEL_PASCAL,
                client: CLIENT,
                handle: CHANNEL,
                parent: TSG,
                parent_is_group: true,
                va_mode: 0,
                gpu: plan.binding().id.gpu_id,
                admin: false,
                allow_sysmem_userd: false,
                owner: channel::IsolationId(1),
                userd_owner: channel::UserdFileOwner(1),
                params: &mut params,
                internal: &internal,
            },
        ))?;
        rm_ok(table.object_alloc(
            e,
            &DefaultSpace,
            &channel::ObjectRequest {
                client: CLIENT,
                handle: COMPUTE,
                parent: CHANNEL,
                class: channel::CLASS_COMPUTE_PASCAL_B,
                params: &[0; 16],
                class_on: &|class, desc| {
                    records_for_arch([0x130, 4, 0], Stage::Constructed).any(|p| p == (class, desc))
                },
            },
        ))?;
        let obj = table.object(CLIENT, COMPUTE).unwrap();
        assert_eq!((obj.class, obj.engine), (0xc1c0, 1));
        let ch = table.channel(CLIENT, CHANNEL).unwrap();
        assert_eq!(
            (ch.runlist, ch.pascal_bar1_userd, ch.gpfifo),
            (0, true, FIFO_VA)
        );
        assert_eq!(
            ch.userd,
            e.pascal_userd_slot(plan.binding().id.gpu_id, ch.id)?
                .unwrap()
                .1
        );
        let mut promote = [0; 560];
        le::idx::put_u32(&mut promote, 16, CHANNEL);
        le::idx::put_u32(&mut promote, 40, 1);
        le::idx::put_u64(&mut promote, 48, phys);
        le::idx::put_u64(&mut promote, 56, buffers.group.0);
        le::idx::put_u64(&mut promote, 64, size);
        rm_ok(table.promote_ctx(e, CLIENT, &promote))?;
        if self.stale_group_copy {
            e.pramin_write32_checked(phys + size - 4, 0).unwrap();
        }
        let view = Self::gr_view(e, table);
        match &mut self.claim {
            ClaimSource::Isolated(local) => {
                let cache = fixture_cache(&local.cache)?;
                local.owner.pin_resident_gr(
                    plan,
                    ATTRIB,
                    local.grants.get(),
                    &cache,
                    &e.runlist_bufs,
                    &view,
                )
            }
            ClaimSource::Registered { held, .. } => {
                held.get_mut()
                    .pin_resident_gr(plan, ATTRIB, &e.runlist_bufs, &view)
            }
        }
        .map_err(|_| status::INVALID_STATE)
    }

    fn gr_view<'a>(
        engine: &'a LiveEngine,
        table: &'a Channels,
    ) -> Gp104GrView<'a, crate::rmapi_node::kernel_alloc::KernelAlloc> {
        Gp104GrView {
            engine,
            table,
            client: CLIENT,
            channel: CHANNEL,
        }
    }

    fn gp104_queue<T>(
        &self,
        op: impl FnOnce(&mut roundtrip::Channel<'_>) -> T,
    ) -> Result<T, NvStatus> {
        let view = Self::gr_view(&self.engine, &self.channels);
        let actual = &self.engine.runlist_bufs;
        match &self.claim {
            ClaimSource::Isolated(local) => {
                let cache = fixture_cache(&local.cache)?;
                local
                    .owner
                    .with_launch_queue(local.grants.get(), &cache, actual, &view, op)
            }
            ClaimSource::Registered { held, .. } => held
                .try_borrow_mut()
                .map_err(|_| status::INVALID_STATE)?
                .with_launch_queue(actual, &view, op),
        }
        .ok_or(status::INVALID_STATE)
    }
}

impl activation::Backend for Model<'_, '_, '_> {
    fn binding(&self) -> Option<Binding> {
        let binding = self.layout.binding();
        match &self.claim {
            ClaimSource::Isolated(local) => {
                local.grants.get().covers(binding.id).then_some(binding)
            }
            // The transfer callback keeps its capture through the final
            // transaction step. A binding identifies it but cannot issue I/O.
            ClaimSource::Registered { binding, .. } => Some(*binding),
        }
    }
    fn prepare(&mut self, step: Step, plan: &Plan) -> Result<(), NvStatus> {
        if self.layout.binding() != plan.binding() {
            return Err(status::INVALID_STATE);
        }
        match step {
            Step::Reserve => match &mut self.claim {
                ClaimSource::Isolated(local) => local
                    .owner
                    .acquire(self.layout, local.grants.get())
                    .map_err(|_| status::INVALID_STATE),
                // Storage::with_transfer acquired this claim before invoking us.
                ClaimSource::Registered { held, .. } => held
                    .get_mut()
                    .bound_layout()
                    .map(|_| ())
                    .ok_or(status::INVALID_STATE),
            },
            Step::InitializeInternal => self.stage_engine(plan),
            Step::PrepareEngines => self.prepare_resident_gr(plan),
            Step::StageConsumers => self.open_compute_channel(plan),
            Step::Publish => {
                self.gp104_queue(|_| ())?;
                rm_ok(self.channels.schedule(
                    &mut self.engine,
                    &DefaultSpace,
                    CLIENT,
                    TSG,
                    &[1, 0, 0],
                ))?;
                self.published = true;
                Ok(())
            }
        }
    }
    fn undo(&mut self, step: Undo, _: &Plan) -> Result<(), NvStatus> {
        match step {
            Undo::CloseAdmission => self.published = false,
            Undo::DrainConsumers => {
                self.channels
                    .object_free(&mut self.engine, &DefaultSpace, CLIENT, COMPUTE);
                self.channels
                    .channel_free(&mut self.engine, CLIENT, CHANNEL);
                self.channels.group_free(&mut self.engine, CLIENT, TSG);
                assert!(self.channels.channel(CLIENT, CHANNEL).is_none());
                assert!(self.channels.group(CLIENT, TSG).is_none());
            }
            Undo::QuiesceHardware => {
                let clean = if self.engine.active {
                    self.engine.deactivate()
                } else {
                    self.engine.retry_retirement(self.mock.pci())
                };
                if !clean {
                    return Err(status::TIMEOUT);
                }
                self.quiesced = true;
            }
            Undo::DiscardPrivateState => self.engine.clear_and_free(),
            Undo::ReleaseReservations if self.claim.occupied() => {
                assert!(self.quiesced && !self.published);
                match &mut self.claim {
                    ClaimSource::Isolated(local) => self.mock.with(|m| {
                        local.owner.release_after_quiescence(
                            &self.layout,
                            local.grants.get(),
                            self.quiesced,
                            m,
                        )
                    }),
                    ClaimSource::Registered { held, released, .. } => {
                        let outcome = held.get_mut().release_after_quiescence();
                        *released = outcome.is_ok();
                        outcome
                    }
                }
                .map_err(|_| status::INVALID_STATE)?;
            }
            Undo::ReleaseReservations => {}
        }
        Ok(())
    }
}

#[test]
fn gp104_resident_sm61_channel() {
    let minimum = 13 << 20;
    let mut tx = Model::isolated(maxq_arena(minimum)).transaction();
    tx.activate().unwrap();
    let m = tx.backend();
    assert!(tx.is_active() && m.published && m.claim.occupied());
    assert!(m.engine.present(GPU));
    assert_eq!(m.engine.used_runlists, 1);
    assert_eq!(m.engine.runlist_entries, 2);
    assert!(m.fifo_matches());
    // Measure after promotion and scheduling, before any CE allocation.
    // One PDB, PDE2, PDE1, two double-page PDE0s, six leaf tables and
    // one instance follow the TSG copy in the fresh descending heap.
    let view = Model::gr_view(&m.engine, &m.channels);
    let link = gp104_compute::GrReadback::gr_link(&view).unwrap();
    assert_eq!(link.root + Bar1::PAGE, link.copy);
    assert_eq!(link.instance, m.engine.vram_cursor);
    assert_eq!(link.copy - m.engine.vram_cursor, 14 * Bar1::PAGE);
    let occupied = GP104_STAGE_BASE - m.engine.vram_cursor + USER_GRANULE;
    assert_eq!(occupied, 0xcf2000);
    assert_eq!(occupied.next_multiple_of(USER_GRANULE), minimum);
    for va in (FIFO_VA..=PAGES.push).step_by(Bar1::PAGE as usize) {
        mapped_page(&tx, va).unwrap();
    }
    // _nv040400rm requests two 64 KiB GR buffers and twelve 32 KiB
    // buffers. GP104 _nv043691rm places each on a distinct 64 KiB page.
    let mut ceiling = m.engine.dummy_page & !0xffff;
    for list in [0, 5, 1, 3, 2, 4, 6] {
        for base in m.engine.runlist_bufs[list] {
            ceiling -= 0x10000;
            assert_eq!(base, ceiling);
        }
    }
    assert!(ceiling >= m.engine.gr_ctx_vram + 0xec000);
    assert_eq!(m.engine.runlist_bufs[7..], [[0; 2]; 9]);
    let local = m.claim.isolated();
    let cache = fixture_cache(&local.cache).unwrap();
    for index in 0..m.engine.runlist_bufs.len() {
        let mut changed = m.engine.runlist_bufs;
        changed[index][1] ^= 0x1000;
        assert!(!local
            .owner
            .fifo_matches(local.grants.get(), &cache, &changed));
    }
    assert!(m.mock.with(|io| io.reg_writes.iter().any(|&(reg, value)| {
        reg == RUNLIST_BASE_REG && value == (m.engine.runlist_bufs[0][0] >> 12) as u32
    })));
    assert_eq!(m.engine.runlist_write_pos, 16);
    assert_eq!(m.engine.runlist_pending[0], [false; 2]);
    tx.retire().unwrap();
    let m = tx.backend();
    assert!(!m.published && !m.claim.occupied() && !m.engine.present(GPU));
    assert_eq!(
        m.mock
            .with(|m| (m.bar1_block, m.plain_regs[&u64::from(BAR1_USERD_BASE)])),
        (0, 0)
    );
    assert_eq!(
        tx.activate(),
        Err(activation::ActivationError::InvalidState)
    );
}

#[test]
fn gp104_resident_transfer_rejects_stale_group_before_scheduling() {
    reject_transfer_before_publication(Step::StageConsumers, |model| model.stale_group_copy = true);
}

#[test]
fn gp104_resident_transfer_rejects_foreign_controller_before_engine_read() {
    reject_transfer_before_publication(Step::InitializeInternal, |model| {
        model.foreign_controller = true
    });
}

fn reject_transfer_before_publication(expected: Step, inject: impl FnOnce(&mut Model)) {
    transfer::with_test_probe(|held, layout, pci| {
        let mut model = Model::registered(held, layout, pci);
        inject(&mut model);
        let mut tx = model.transaction();
        assert!(matches!(
            tx.activate(),
            Err(activation::ActivationError::Failed {
                step,
                cleanup: None,
                ..
            }) if step == expected
        ));
        assert_eq!(tx.phase(), activation::Phase::Retired);
        let m = tx.backend();
        assert!(!m.published && m.quiesced && !m.claim.occupied());
        assert!(!m.engine.present(layout.binding().id.gpu_id));
        Ok(())
    })
    .unwrap();
}

#[test]
fn gp104_resident_requires_fresh_exclusive_grants_and_complete_protections() {
    use nv_rs_core::gpu::gp104_compute::Error;
    let mut m = Model::maxq();
    let id = maxq_id(1);
    let local = m.claim.isolated_mut();
    let grants = local.grants.get();
    let layout = m.layout;
    let next = compute_layout(maxq_id(2), snap_after_scrub(), 32 << 20).unwrap();
    let a = compute_plan(layout, MAIN);
    assert_eq!(
        a.allocations().main_context().end - a.allocations().main_context().start,
        0xec000
    );
    assert_eq!(
        layout.binding().projection.user_region().base,
        maxq::WORK.end
    );
    assert_eq!(layout.userd().end, 0x1d24_0000);
    assert_eq!(
        layout.resident_buffers(&compute_plan(next, MAIN), ATTRIB),
        Err(Error::Binding)
    );
    assert_eq!(
        layout.resident_buffers(&compute_plan(layout, MAIN + 4), ATTRIB),
        Err(Error::Context)
    );
    assert_eq!(layout.resident_buffers(&a, 0), Err(Error::Context));
    let small = compute_layout(id, snap_after_scrub(), 8 << 20).unwrap();
    assert!(matches!(
        small.resident_buffers(&compute_plan(small, MAIN), ATTRIB),
        Err(Error::Layout(_))
    ));
    let mut missing = snap_after_scrub();
    missing.fwsec_scratch = None;
    assert_eq!(
        compute_layout(id, missing, 32 << 20),
        Err(Error::Protection)
    );
    let mut corrupt = snap_after_scrub();
    corrupt.wpr2[0] = 0xbad0_0004;
    assert_eq!(
        compute_layout(id, corrupt, 32 << 20),
        Err(Error::Protection)
    );
    let mut collision = snap_after_scrub();
    collision.fwsec_scratch = Some([0x1e00, 0x6860_01d2]);
    assert_eq!(
        compute_layout(id, collision, 32 << 20),
        Err(Error::Protection)
    );
    let mut missing = grants;
    missing.vram = None;
    assert_eq!(local.owner.acquire(layout, missing), Err(Error::Grants));
    for index in 0..grants.fifo.len() {
        let mut partial = grants;
        partial.fifo[index] = None;
        assert_eq!(local.owner.acquire(layout, partial), Err(Error::Grants));
        partial.fifo[index] = Some(maxq_id(2));
        assert_eq!(local.owner.acquire(layout, partial), Err(Error::Grants));
    }
    assert!(!local.owner.occupied());
    local.owner.acquire(layout, grants).unwrap();
    assert_eq!(
        local.owner.acquire(next, modeled_grants(maxq_id(2))),
        Err(Error::Residency(residency::Error::Busy))
    );
    assert!(local.owner.bound_layout(&next, grants).is_none());
    m.mock.with(|io| {
        assert_eq!(
            local
                .owner
                .release_after_quiescence(&layout, grants, false, io),
            Err(Error::Busy)
        );
        assert_eq!(
            local
                .owner
                .release_after_quiescence(&layout, missing, true, io),
            Err(Error::Binding)
        );
        assert!(local.owner.occupied());
        local
            .owner
            .release_after_quiescence(&layout, grants, true, io)
            .unwrap();
        assert_eq!(
            local.owner.acquire(layout, grants),
            Err(Error::Residency(residency::Error::StaleCapture))
        );
        let fresh = modeled_grants(maxq_id(2));
        local.owner.acquire(next, fresh).unwrap();
        local
            .owner
            .release_after_quiescence(&next, fresh, true, io)
            .unwrap();
    });
}

#[test]
fn gp104_resident_rejects_foreign_cache_or_changed_fifo_capacity() {
    for case in 0..3 {
        let mut model = Model::maxq();
        if case == 0 {
            let mut foreign = EngineCache::<10>::new(GpuId(GPU + 1)).unwrap();
            foreign
                .construct_gp104(foreign.owner(), &gp104_fifo_topology())
                .unwrap();
            model.claim.isolated_mut().cache = foreign;
        } else {
            model.mock.with(|m| {
                m.plain_regs
                    .insert(0x2008, if case == 1 { 2048 } else { u32::MAX });
            });
        }
        let mut tx = model.transaction();
        assert!(matches!(
            tx.activate(),
            Err(activation::ActivationError::Failed {
                step: Step::InitializeInternal,
                cleanup: None,
                ..
            })
        ));
        assert!(!tx.backend().published && !tx.backend().claim.occupied());
    }
}

#[test]
fn gp104_resident_rejects_an_aliased_fifo_pair_before_scheduling() {
    let mut model = Model::maxq();
    model.wrong_buffer = true;
    let mut tx = model.transaction();
    assert!(matches!(
        tx.activate(),
        Err(activation::ActivationError::Failed {
            step: Step::InitializeInternal,
            cause: activation::Cause::Provider(status::INVALID_STATE),
            cleanup: None
        })
    ));
    assert!(tx.backend().mock.with(|io| io.runlist_writes.is_empty()));
    assert!(!tx.backend().claim.occupied());
}

fn activation_layout(model: &mut Model) -> nv_rs_core::mmu::vram::LegacyVramLayout {
    let local = model.claim.isolated_mut();
    let grants = local.grants.get();
    local.owner.acquire(model.layout, grants).unwrap();
    local.owner.bound_layout(&model.layout, grants).unwrap()
}

#[test]
fn gp104_resident_activation_rolls_back_partial_storage() {
    enum Fault {
        Capacity,
        Aperture,
        Dummy,
        Main,
    }
    let profile = legacy_hal::chip::profile_for_chip(ChipId::Gp104);
    // Narrow the real descending arena, keeping the secure tail and USERD.
    // The first limit exhausts the runlist pairs, the second leaves too
    // little for MAIN after all pairs have been allocated.
    let sample = compute_layout(maxq_id(1), snap_after_scrub(), 32 << 20).unwrap();
    let tail = sample.grant_range().end - sample.tables().start;
    let through_pairs = tail + Bar1::PAGE + MAX_RUNLISTS as u64 * 2 * RUNLIST_BYTES;
    let aligned = through_pairs.next_multiple_of(0x20000);
    for (bytes, fault) in [
        (aligned - 0x20000, Fault::Capacity),
        (aligned, Fault::Capacity),
        (32 << 20, Fault::Aperture),
        (32 << 20, Fault::Dummy),
        (32 << 20, Fault::Main),
    ] {
        let mut m = Model::maxq_with_internal(bytes);
        let layout = activation_layout(&mut m);
        let error = match fault {
            Fault::Capacity => -12,
            Fault::Aperture => {
                m.mock.with(|io| io.bar1_bytes = None);
                -22
            }
            Fault::Dummy | Fault::Main => {
                let plan = compute_plan(m.layout, MAIN);
                let a = plan.allocations();
                let page = if matches!(fault, Fault::Dummy) {
                    a.dummy()
                } else {
                    a.main_context()
                };
                m.mock.with(|io| io.fail_write_phys = Some(page.start));
                -5
            }
        };
        let engine = &mut m.engine;
        assert_eq!(
            engine.activate_legacy(GPU, m.mock.pci(), profile, u64::from(MAIN), layout),
            Err(error)
        );
        assert!(engine.available() && engine.pci.is_null());
        assert_eq!(engine.gpu_id, 0);
        assert_eq!(engine.vram_cursor, layout.internal_cursor());
        assert_eq!(
            (engine.dummy_page, engine.gr_ctx_vram, engine.gr_ctx_count),
            (0, 0, 0)
        );
        assert!(engine.runlist_bufs.iter().flatten().all(|&a| a == 0));
        m.mock.with(|io| {
            assert_eq!(io.bar1_block, 0);
            assert_eq!(
                io.plain_regs
                    .get(&u64::from(BAR1_USERD_BASE))
                    .copied()
                    .unwrap_or(0),
                0
            );
            assert_eq!(io.userd_fixture, Some((m.layout.userd(), false)));
            assert!(io.runlist_writes.is_empty());
        });
    }
}

#[test]
fn gp104_resident_activation_retains_unconfirmed_bar1_until_recovery() {
    let mut m = Model::maxq();
    let layout = activation_layout(&mut m);
    let profile = legacy_hal::chip::profile_for_chip(ChipId::Gp104);
    let mut pool = LiveEnginePool::new();
    let activate = |pool: &mut LiveEnginePool| {
        pool.activate_legacy(GPU, m.mock.pci(), profile, u64::from(MAIN), layout)
    };
    m.mock.with(|io| io.fail_bar1_write = true);
    assert_eq!(activate(&mut pool), Err(-5));
    assert!(pool.by_gpu(GPU).is_none() && pool.retains_gpu(GPU));
    let held = &pool.engines[0];
    assert!(held.pci.is_null() && held.has_pascal_userd_bar1());
    assert!(held.vram_cursor < layout.internal_cursor());
    m.mock.with(|io| {
        io.fail_bar1_write = false;
        io.fail_bar1_read = true;
    });
    assert_eq!(activate(&mut pool), Err(-16));
    assert!(pool.by_gpu(GPU).is_none() && pool.retains_gpu(GPU));
    m.mock.with(|io| io.fail_bar1_read = false);
    activate(&mut pool).unwrap();
    let generation = pool.by_gpu(GPU).unwrap().runtime_gen;
    assert_eq!(activate(&mut pool), Err(-16));
    assert_eq!(pool.by_gpu(GPU).unwrap().runtime_gen, generation);
    assert!(pool.deactivate_gpu(GPU));
    assert!(!pool.retains_gpu(GPU));
    pool.clear_and_free();
}

#[test]
fn gp104_resident_no_publication_without_userd_or_a_complete_image() {
    for step in [
        Step::InitializeInternal,
        Step::PrepareEngines,
        Step::StageConsumers,
        Step::Publish,
    ] {
        let mut m = Model::maxq();
        match step {
            Step::InitializeInternal => m.mock.with(|io| io.bar1_bytes = None),
            Step::PrepareEngines => m.sparse = true,
            Step::StageConsumers => m.stale_group_copy = true,
            Step::Publish => m
                .mock
                .with(|io| io.fail_runlist_write = Some(RUNLIST_SUBMIT_REG)),
            _ => unreachable!(),
        }
        let mut tx = m.transaction();
        let err = tx.activate().unwrap_err();
        let activation::ActivationError::Failed {
            step: at, cleanup, ..
        } = err
        else {
            panic!("{err:?}")
        };
        assert_eq!(step, at);
        assert_eq!(cleanup.is_some(), step == Step::Publish);
        if step == Step::Publish {
            // The same failed submit also blocks the empty-list drain.
            retry_failed_drain(&mut tx);
        }
        assert_eq!(tx.phase(), activation::Phase::Retired);
        assert!(!tx.backend().claim.occupied() && !tx.backend().published);
    }
}

#[test]
fn gp104_resident_holds_reservations_until_quiescence_retry() {
    fail_then_retry_quiescence(Model::maxq());
}

#[test]
fn gp104_resident_transfer_holds_reservations_until_quiescence_retry() {
    transfer::with_test_probe(|held, layout, pci| {
        fail_then_retry_quiescence(Model::registered(held, layout, pci));
        Ok(())
    })
    .unwrap();
}

fn fail_then_retry_quiescence(model: Model) {
    let mut tx = model.transaction();
    tx.activate().unwrap();
    tx.backend()
        .mock
        .with(|io| io.fail_sched_restore_write = true);
    assert!(tx.retire().is_err());
    retry_failed_drain(&mut tx);
}

fn retry_failed_drain(tx: &mut Transaction<Model>) {
    assert_eq!(tx.phase(), activation::Phase::Quarantined);
    assert_eq!(tx.pending_cleanup(), Some(Undo::QuiesceHardware));
    assert!(!tx.backend().published && tx.backend().claim.occupied());
    assert!(tx.backend().engine.pt_quiescence_unconfirmed());
    assert!(tx.backend().fifo_matches());
    if let ClaimSource::Registered { held, .. } = &tx.backend().claim {
        // Check the retained owner itself before allowing the retry.
        assert!(held
            .borrow_mut()
            .fifo_matches(&tx.backend().engine.runlist_bufs));
    }
    tx.backend().mock.with(|io| {
        io.fail_sched_restore_write = false;
        io.fail_runlist_write = None;
    });
    tx.retire().unwrap();
    assert_eq!(tx.phase(), activation::Phase::Retired);
    assert!(!tx.backend().claim.occupied());
}

const INPUT: u64 = PAGES.input;
const OUTPUT: u64 = PAGES.output;

fn mapped_page(tx: &Transaction<Model>, va: u64) -> Result<(u64, u64), NvStatus> {
    let m = tx.backend();
    let e = &m.engine;
    if !tx.is_active()
        || !m.published
        || !m.claim.occupied()
        || !m.fifo_matches()
        || e.live_pascal_userd().is_none()
        || !(FIFO_VA..=PAGES.push).contains(&va)
        || !va.is_multiple_of(Bar1::PAGE)
    {
        return Err(status::INVALID_STATE);
    }
    let (pt, index, _) = e.unmap_leaf_checked(e.rm_default_pdb, 0, va)?;
    if pt == 0 {
        return Err(status::INVALID_ADDRESS);
    }
    let addr = pt + 8 * index;
    let phys = m.layout.binding().projection.user_region().base + (va - FIFO_VA);
    if e.pramin_read64_checked(addr)? != default_space_vram_pte(phys, 0, false, false) {
        return Err(status::INVALID_ADDRESS);
    }
    Ok((phys, addr))
}

fn copy_page(
    tx: &Transaction<Model>,
    va: u64,
    bytes: &mut [u8],
    to_device: bool,
) -> Result<(), NvStatus> {
    if !matches!(va, INPUT | OUTPUT) {
        return Err(status::INVALID_ADDRESS);
    }
    if !queue_access(tx, |queue, _, _, _| queue.packet_idle())? {
        return Err(status::INVALID_STATE);
    }
    let drain = || {
        tx.backend()
            .engine
            .flush_pascal_bar1()
            .map_err(|_| status::INVALID_STATE)
    };
    if to_device {
        transfer_page(tx, va, bytes, true)?;
        drain()?;
        let mut actual = vec![0; bytes.len()];
        transfer_page(tx, va, &mut actual, false)?;
        if actual != bytes {
            return Err(status::INVALID_STATE);
        }
        Ok(())
    } else {
        drain()?;
        transfer_page(tx, va, bytes, false)
    }
}

fn transfer_page(
    tx: &Transaction<Model>,
    va: u64,
    bytes: &mut [u8],
    to_device: bool,
) -> Result<(), NvStatus> {
    if bytes.len() > Bar1::PAGE as usize {
        return Err(status::INVALID_ARGUMENT);
    }
    let (phys, _) = mapped_page(tx, va)?;
    tx.backend().mock.with(|io| {
        let mut window = pramin::Window::new();
        let saved = io.win;
        let result = if to_device {
            window.write(io, phys, bytes)
        } else {
            window.read(io, phys, bytes)
        };
        if result.is_err() {
            window.recover(io).unwrap()
        }
        assert_eq!(io.win, saved);
        result.map_err(|_| status::INVALID_STATE)
    })
}

#[test]
fn gp104_resident_pramin_copy_checks_grants_and_mappings() {
    let mut tx = Model::maxq().transaction();
    let mut bytes = [0; 128];
    for (i, byte) in bytes.iter_mut().enumerate() {
        *byte = (3 * i + 17) as u8;
    }
    assert!(copy_page(&tx, INPUT, &mut bytes, true).is_err());
    tx.activate().unwrap();
    copy_page(&tx, INPUT, &mut bytes, true).unwrap();
    let mut readback = [0; 128];
    copy_page(&tx, INPUT, &mut readback, false).unwrap();
    assert_eq!(readback, bytes);
    assert!(copy_page(&tx, FIFO_VA, &mut bytes, true).is_err());
    let (phys, pte) = mapped_page(&tx, INPUT).unwrap();
    let m = tx.backend();
    m.mock.with(|io| {
        io.write64(
            pte,
            default_space_vram_pte(phys + Bar1::PAGE, 0, false, false),
        )
    });
    assert_eq!(
        copy_page(&tx, INPUT, &mut bytes, true),
        Err(status::INVALID_ADDRESS)
    );
    m.mock
        .with(|io| io.write64(pte, default_space_vram_pte(phys, 0, false, false)));
    let local = m.claim.isolated();
    let grants = local.grants.get();
    let mut lost = grants;
    lost.fifo[6] = None;
    local.grants.set(lost);
    assert!(!tx.is_active());
    assert!(copy_page(&tx, OUTPUT, &mut bytes, true).is_err());
    assert!(tx.retire().is_err());
    assert!(tx.backend().claim.occupied());
    assert_eq!(tx.pending_cleanup(), Some(Undo::CloseAdmission));
    tx.backend().claim.isolated().grants.set(grants);
    assert!(copy_page(&tx, OUTPUT, &mut bytes, true).is_err());
    tx.retire().unwrap();
    assert!(copy_page(&tx, INPUT, &mut readback, false).is_err());
}

include!("../../../tests/kernel-unit/pascal_submit.rs");
include!("../../../tests/kernel-unit/sm61.rs");

include!("gp104_residency/active_gr_tests.rs");
include!("gp104_residency/coherence_integration_tests.rs");

#[test]
fn gp104_resident_cession_keeps_gr_bound_through_dma_probe() {
    transfer::with_test_cession(|held, layout, pci| {
        let mut tx = Model::registered(held, layout, pci).transaction();
        tx.activate().unwrap();
        let m = tx.backend();
        active_gr_tests::bind(m);
        use transfer::coherence::{
            tests::{simulated, Fault},
            with_device,
        };
        let ClaimSource::Registered { held, .. } = &m.claim else {
            panic!()
        };
        let mut copies = 0;
        for fault in [Fault::NoAdmission, Fault::ReleaseOnly, Fault::None] {
            let mut device = active_gr_tests::with_active(m, |active| {
                Ok(simulated(active, m.mock.pci(), fault))
            })
            .unwrap();
            let result = with_device(
                &mut held.borrow_mut(),
                &compute_plan(m.layout, MAIN),
                &Model::gr_view(&m.engine, &m.channels),
                &mut device,
                &mut |_| {
                    copies += 1;
                    Ok(())
                },
            );
            match fault {
                Fault::NoAdmission => assert_eq!(result, Err(-16)),
                Fault::ReleaseOnly => assert_eq!(result, Err(-5)),
                _ => result.unwrap(),
            }
            assert_eq!(copies, u32::from(fault == Fault::None));
        }
        active_gr_tests::unload(m);
        tx.retire().unwrap();
        Ok(())
    })
    .unwrap();
}
