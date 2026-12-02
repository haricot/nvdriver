//! Offline GP10x FB_GET_INFO_V2 projection, based on NVIDIA ctrl2080fb.h.
//! No live GpuFacts mutation, RM dispatch or NVML claim. Evidence here is
//! caller-supplied; a native supplier must bind it to a real current lease.
use super::{gp10x_layout::Projection, status};
use crate::mmu::gp10x_reservations::CaptureId;
use nv_rs_abi::NvStatus;

pub const MAX_LIST: usize = 128;
pub const PARAM_BYTES: usize = 4 + 8 * MAX_LIST;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum RamType {
    Gddr5 = 0x08,
    Ddr4 = 0x0c,
    Gddr5x = 0x10,
}

/// Initially only dedicated local framebuffer, no dedicated system-memory
/// contribution. These observations must independently establish the meanings
/// of the capacity registers for the actual board, not just echo a decoder.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LocalRam {
    pub physical_bytes: u64,
    pub total_bytes: u64,
    pub usable_bytes: u64,
}

/// Complete accounting of unavailable space within the user heap, including
/// allocated, pending, quarantined and otherwise unavailable extents. A
/// native supplier must avoid double-counting and take a serialized snapshot.
/// Some is an assertion that the heap is published and accounting complete.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HeapUsage {
    pub unavailable_bytes: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bar1 {
    pub bytes: u64,
    pub available_bytes: Option<u64>,
    pub max_contiguous_bytes: Option<u64>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Topology {
    pub ram_type: Option<RamType>,
    pub bus_width_bits: Option<u32>,
    pub fbpa_count: Option<u32>,
    pub fbpa_mask: Option<u64>,
    pub fbp_count: Option<u32>,
    pub fbp_mask: Option<u32>,
    pub ltc_count: Option<u32>,
    pub ltc_mask: Option<u64>,
    pub lts_count: Option<u32>,
    pub l2_bytes: Option<u32>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Observations {
    pub id: CaptureId,
    pub projection: Projection,
    pub local_ram: Option<LocalRam>,
    pub heap: Option<HeapUsage>,
    pub bar1: Option<Bar1>,
    pub topology: Topology,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    ForeignCapture,
    GeometryMismatch,
    CapacityMismatch,
    InvalidHeapUsage,
    InvalidBar1,
    InvalidTopology,
    UnrepresentableSize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Facts {
    observations: Observations,
}

fn kib(bytes: u64) -> Result<u32, Error> {
    if !bytes.is_multiple_of(1024) {
        return Err(Error::UnrepresentableSize);
    }
    u32::try_from(bytes / 1024).map_err(|_| Error::UnrepresentableSize)
}

fn count_matches(count: Option<u32>, mask: Option<u64>) -> bool {
    match (count, mask) {
        (Some(c), Some(m)) => c == m.count_ones(),
        _ => true,
    }
}

impl Facts {
    /// Validate one modeled snapshot. Capture identity and projection equality
    /// are correlation checks, not proof of kernel ownership or freshness.
    pub fn new(
        current: CaptureId,
        projection: Projection,
        observations: Observations,
    ) -> Result<Self, Error> {
        if current != observations.id {
            return Err(Error::ForeignCapture);
        }
        if projection != observations.projection {
            return Err(Error::GeometryMismatch);
        }
        if let Some(ram) = observations.local_ram {
            let c = projection.capacity();
            if ram.physical_bytes != c.reported_bytes()
                || ram.total_bytes != ram.physical_bytes
                || ram.usable_bytes != c.addressable_bytes()
            {
                return Err(Error::CapacityMismatch);
            }
            kib(ram.physical_bytes)?;
            kib(ram.total_bytes)?;
            kib(ram.usable_bytes)?;
        }
        if let Some(heap) = observations.heap {
            if heap.unavailable_bytes > projection.user_bytes()
                || heap.unavailable_bytes % super::memory::FRAME != 0
            {
                return Err(Error::InvalidHeapUsage);
            }
            kib(projection.user_bytes())?;
            kib(projection.user_region().base)?;
            kib(projection.user_bytes() - heap.unavailable_bytes)?;
        }
        if let Some(bar) = observations.bar1 {
            if bar.bytes == 0
                || bar.available_bytes.is_some_and(|v| v > bar.bytes)
                || bar.max_contiguous_bytes.is_some_and(|v| v > bar.bytes)
                || matches!((bar.available_bytes, bar.max_contiguous_bytes),
                    (Some(a), Some(m)) if m > a)
            {
                return Err(Error::InvalidBar1);
            }
            kib(bar.bytes)?;
            if let Some(v) = bar.available_bytes {
                kib(v)?;
            }
            if let Some(v) = bar.max_contiguous_bytes {
                kib(v)?;
            }
        }
        let t = observations.topology;
        if t.bus_width_bits.is_some_and(|v| v == 0 || v % 8 != 0)
            || !count_matches(t.fbpa_count, t.fbpa_mask)
            || !count_matches(t.fbp_count, t.fbp_mask.map(u64::from))
            || !count_matches(t.ltc_count, t.ltc_mask)
            || matches!((t.ltc_count, t.lts_count), (Some(c), Some(s)) if s < c)
        {
            return Err(Error::InvalidTopology);
        }
        Ok(Self { observations })
    }

    /// Known indices only, with units from the public ABI. None is not zero.
    /// All byte-to-KiB conversions were checked at construction.
    fn value(&self, index: u32) -> Option<u32> {
        let o = &self.observations;
        let p = o.projection;
        let t = &o.topology;
        let k = |v: u64| (v / 1024) as u32;
        match index {
            0x04 => t.fbpa_count,
            0x05 => o.bar1.map(|b| k(b.bytes)),
            0x07 => o.local_ram.map(|r| k(r.physical_bytes)),
            0x08 => o.local_ram.map(|r| k(r.total_bytes)),
            0x09 => o.heap.map(|_| k(p.user_bytes())),
            0x0b => t.bus_width_bits,
            0x0d => t.ram_type.map(|v| v as u32),
            0x14 => t.fbpa_mask.map(|v| v as u32),
            0x16 => o.heap.map(|h| k(p.user_bytes() - h.unavailable_bytes)),
            0x19 => t.fbp_count,
            0x1a => t.fbp_mask,
            0x1b => t.l2_bytes,
            0x1d => o.bar1.and_then(|b| b.available_bytes).map(k),
            0x1e => o.heap.map(|_| k(p.user_region().base)),
            0x1f => o.bar1.and_then(|b| b.max_contiguous_bytes).map(k),
            0x20 => o.local_ram.map(|r| k(r.usable_bytes)),
            0x22 => t.ltc_count,
            0x23 => t.lts_count,
            0x2b => t.ltc_mask.map(|v| v as u32),
            0x37 => t.fbpa_mask.map(|v| (v >> 32) as u32),
            0x38 => t.ltc_mask.map(|v| (v >> 32) as u32),
            _ => None,
        }
    }

    /// Encode a fixed-size FB_GET_INFO_V2 block. Validate the entire query
    /// before touching any reply word. Unknown supported-range indices fail
    /// the whole request; this is a qualification policy, not verified
    /// Pascal/NVML behavior for mixed unsupported queries.
    pub fn encode(
        &self,
        current: CaptureId,
        projection: Projection,
        params: &mut [u8],
    ) -> NvStatus {
        if current != self.observations.id || projection != self.observations.projection {
            return status::INVALID_STATE;
        }
        if params.len() != PARAM_BYTES {
            return status::INVALID_PARAM_STRUCT;
        }
        let count = get(params, 0) as usize;
        if count == 0 || count > MAX_LIST {
            return status::INVALID_ARGUMENT;
        }
        for i in 0..count {
            let idx = get(params, 4 + 8 * i);
            if idx > 0x3b {
                return status::INVALID_ARGUMENT;
            }
            if self.value(idx).is_none() {
                return status::NOT_SUPPORTED;
            }
        }
        for i in 0..count {
            let idx = get(params, 4 + 8 * i);
            // Same immutable snapshot and index words as the first pass.
            if let Some(value) = self.value(idx) {
                params[8 + 8 * i..12 + 8 * i].copy_from_slice(&value.to_le_bytes());
            }
        }
        status::OK
    }
}

fn get(params: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        params[offset],
        params[offset + 1],
        params[offset + 2],
        params[offset + 3],
    ])
}
