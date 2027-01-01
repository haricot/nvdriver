// SPDX-License-Identifier: MIT
//! FECS_EVENT (UVM resource 9). On the GP104 profile _nv041001rm
//! requests a single global buffer through _nv040996rm, entry 23.
//! Borrow the PCI owner's prepared context without changing the DMA mask
//! or enabling bus mastering. No userspace or physical address is input.
use super::channel::PROBE_DMA_BITS;
use crate::{
    dma::LinuxDma,
    gpu::{GpuLease, LockedGpuRegisters},
};
use core::mem::ManuallyDrop;
use nv_rs_core::dma::{Backend, Backing, DeviceMapping};

const BYTES: u64 = 0x10000;
const ALIGN: u64 = 0x1000;

// Keep the Linux backend tokens together. Only the address may escape
// into the UVM translation. LinuxDma retains a lost context on Drop and
// the corresponding GPU reference must stay pinned in that case too.
#[must_use]
pub(crate) struct Event {
    owner: ManuallyDrop<Option<GpuLease>>,
    dma: LinuxDma,
    backing: Backing,
    mapping: DeviceMapping,
    live: bool,
}

fn valid(b: &Backing, m: &DeviceMapping) -> bool {
    b.coherent
        && b.token != 0
        && b.cpu_token == b.token
        && b.bytes == BYTES
        && b.alignment == ALIGN
        && m.token == b.token
        && m.bytes == BYTES
        && m.address != 0
        && m.address.is_multiple_of(ALIGN)
        && m.address <= (1u64 << PROBE_DMA_BITS) - BYTES
}

fn current(lease: &GpuLease, guard: &LockedGpuRegisters) -> Result<(), i32> {
    unsafe extern "C" {
        fn nv_rs_pci_gp104_client_current(pci: *mut core::ffi::c_void, scheduling: bool) -> i32;
    }
    if !guard.matches_gpu(lease) || lease.identity() != Ok((0x13, 4)) {
        return Err(-116);
    }
    // SAFETY: the live guard pins this adapter. C verifies the powered
    // worker's ticket, exclusive BARs and the one prepared 32-bit context.
    if unsafe { nv_rs_pci_gp104_client_current(guard.pci_token(), false) } != 0 {
        return Err(-116);
    }
    Ok(())
}

// The Linux coherent allocator cleared the complete allocation. Verify
// every byte before publication and again after the retirement scrub.
#[inline(never)]
fn verify_zero(dma: &mut LinuxDma, b: &Backing, m: &DeviceMapping) -> Result<(), i32> {
    dma.sync_for_cpu(b, m, 0, BYTES).map_err(|e| e.0)?;
    let mut line = [0u8; 64];
    for offset in (0..BYTES).step_by(line.len()) {
        // SAFETY: private mapping, either unpublished or fully drained.
        unsafe { dma.read_backing(b, offset, &mut line) }.map_err(|e| e.0)?;
        if line.iter().any(|&v| v != 0) {
            return Err(-5);
        }
    }
    Ok(())
}

impl Event {
    /// # Safety
    /// Keep the powered worker's exclusive PCI grant and module pin
    /// throughout the loan, including its sleep between the two guarded
    /// transitions. On -116 quarantine the owner and retain its pins.
    /// This loan cannot coexist with the private SM61 DMA probe.
    #[inline(never)]
    pub(crate) unsafe fn acquire(
        lease: &GpuLease,
        guard: &mut LockedGpuRegisters,
    ) -> Result<Self, i32> {
        current(lease, guard)?;
        let owner = lease.try_clone()?;
        // SAFETY: the caller holds the exclusions of take_gp104_dma.
        let mut dma = unsafe { lease.take_gp104_dma() }?;
        let mut owner = ManuallyDrop::new(Some(owner));
        let pci = guard.pci_token();
        // SAFETY: sole empty preparation context. Snapshot the domain
        // before any allocation and keep this loan across worker sleep.
        unsafe { dma.gp104_client_loan(pci, true) }.map_err(|_| -116)?;
        let mut backing = None;
        let mut mapping = None;
        let result = (|| {
            let b = dma.allocate(BYTES, ALIGN).map_err(|e| e.0)?;
            backing = Some(b);
            let m = dma.map(&b).map_err(|e| e.0)?;
            mapping = Some(m);
            if !valid(&b, &m) {
                return Err(-34);
            }
            verify_zero(&mut dma, &b, &m)?;
            dma.sync_for_device(&b, &m, 0, BYTES).map_err(|e| e.0)?;
            Ok((b, m))
        })();
        // A lost ticket forbids publication and any attempt to reuse
        // this context, even if allocation failed before publication.
        current(lease, guard)?;
        match result {
            Ok((backing, mapping)) => {
                // SAFETY: map and context remain pinned through release.
                unsafe { dma.gp104_client_event(pci, &backing, &mapping, true) }
                    .map_err(|_| -116)?;
                Ok(Self {
                    owner,
                    dma,
                    backing,
                    mapping,
                    live: true,
                })
            }
            Err(error) => {
                // Nothing was published. Any ambiguous undo leaves the
                // context loaned and the reference pinned.
                if let Some(b) = backing {
                    if let Some(m) = mapping {
                        dma.unmap(&b, &m).map_err(|_| -116)?;
                    }
                    dma.release(&b).map_err(|_| -116)?;
                }
                // SAFETY: all allocations have been retired.
                unsafe { dma.gp104_client_loan(pci, false) }.map_err(|_| -116)?;
                unsafe { lease.return_gp104_dma(dma) }.map_err(|_| -116)?;
                drop(owner.take());
                Err(error)
            }
        }
    }

    pub(crate) fn address(&self) -> u64 {
        if self.live {
            self.mapping.address
        } else {
            0
        }
    }

    /// # Safety
    /// Keep the exclusions of acquire. All channel references, UVM
    /// translations and cached TLB entries must be gone and the owner
    /// must have confirmed DMA drain. An error is terminal.
    #[inline(never)]
    pub(crate) unsafe fn release(
        &mut self,
        lease: &GpuLease,
        guard: &mut LockedGpuRegisters,
    ) -> Result<(), i32> {
        if !core::mem::replace(&mut self.live, false)
            || !self.owner.as_ref().is_some_and(|gpu| gpu.same_owner(lease))
            || !valid(&self.backing, &self.mapping)
        {
            return Err(-116);
        }
        current(lease, guard)?;
        let (dma, b, m) = (&mut self.dma, &self.backing, &self.mapping);
        let pci = guard.pci_token();
        // SAFETY: the owner retired its UVM tree. C also requires either
        // no activation or the verified post-withdrawal stop and drain.
        unsafe { dma.gp104_client_event(pci, b, m, false) }.map_err(|_| -116)?;
        dma.sync_for_cpu(b, m, 0, BYTES).map_err(|_| -116)?;
        let zeros = [0u8; 64];
        for offset in (0..BYTES).step_by(zeros.len()) {
            // SAFETY: the caller retired all references and drained DMA.
            unsafe { dma.write_backing(b, offset, &zeros) }.map_err(|_| -116)?;
        }
        dma.sync_for_device(b, m, 0, BYTES).map_err(|_| -116)?;
        verify_zero(dma, b, m).map_err(|_| -116)?;
        current(lease, guard)?;
        dma.unmap(b, m).map_err(|_| -116)?;
        dma.release(b).map_err(|_| -116)?;
        // SAFETY: revalidate the empty context before returning it.
        unsafe { dma.gp104_client_loan(pci, false) }.map_err(|_| -116)?;
        let empty = dma.take_context().map_err(|_| -116)?;
        // SAFETY: same retained owner, no backing or mapping left.
        unsafe { lease.return_gp104_dma(empty) }.map_err(|_| -116)?;
        drop(self.owner.take());
        Ok(())
    }
}

#[test]
fn gp104_client_event_requires_one_complete_coherent_linux_mapping() {
    let b = Backing {
        token: 1,
        cpu_token: 1,
        bytes: BYTES,
        alignment: ALIGN,
        coherent: true,
    };
    let m = DeviceMapping {
        token: 1,
        address: (1u64 << 32) - BYTES,
        bytes: BYTES,
    };
    assert!(valid(&b, &m));
    assert!(valid(
        &b,
        &DeviceMapping {
            address: ALIGN,
            ..m
        }
    ));
    for address in [0, 1, m.address + ALIGN, u64::MAX - ALIGN + 1] {
        assert!(!valid(&b, &DeviceMapping { address, ..m }));
    }
    assert!(!valid(
        &Backing {
            coherent: false,
            ..b
        },
        &m
    ));
    assert!(!valid(&Backing { cpu_token: 2, ..b }, &m));
    assert!(!valid(&Backing { bytes: ALIGN, ..b }, &m));
    assert!(!valid(
        &Backing {
            alignment: ALIGN / 2,
            ..b
        },
        &m
    ));
    assert!(!valid(&b, &DeviceMapping { token: 2, ..m }));
    assert!(!valid(&b, &DeviceMapping { bytes: ALIGN, ..m }));
}
