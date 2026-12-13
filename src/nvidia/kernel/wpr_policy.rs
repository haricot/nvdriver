//! Actual original016731 RMAcrUseCeForShadowCopy policy input. The explicit
//! CPU-copy policy is available only after a successful actual DWORD read; an
//! unset key requires complete registry/NBSI behavior, not an invented zero.
use crate::{
    pf_software::PfSoftware,
    registry::{self, LinuxRegistry},
};
use nv_rs_abi::NvStatus;
#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Registry(registry::Error),
    NeedsCompleteRegistry(NvStatus),
    CopyEngineRequired(u32),
}
/// Borrows the actual registry and parent, blocking configuration writes/close
/// while the policy is used. This is a copy-policy capability, not WPR/GPU-ready
/// authority. Actual VRAM ranges, Falcon owners and synchronization are separate.
pub struct CpuShadowPolicy<'r, 'p> {
    registry: &'r LinuxRegistry,
    parent: &'p PfSoftware,
    value: u32,
}
impl<'r, 'p> CpuShadowPolicy<'r, 'p> {
    pub fn read(registry: &'r mut LinuxRegistry, parent: &'p PfSoftware) -> Result<Self, Error> {
        let key = c"RMAcrUseCeForShadowCopy";
        let result = registry
            .read_dword_base(parent, key)
            .map_err(Error::Registry)?;
        if result.status != NvStatus::OK {
            return Err(Error::NeedsCompleteRegistry(result.status));
        }
        if nv_rs_core::gpu::acr_inputs::shadow_uses_copy_engine(result.value) {
            return Err(Error::CopyEngineRequired(result.value));
        }
        Ok(Self {
            registry,
            parent,
            value: result.value,
        })
    }
    pub fn value(&self) -> u32 {
        self.value
    }
    pub fn validate(&self) -> Result<(), Error> {
        self.registry
            .validate_parent(self.parent)
            .map_err(Error::Registry)
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum RunError<E> {
    Policy(Error),
    ForeignParent,
    Copy(nv_rs_core::gpu::wpr_shadow::Error<E>),
}
impl CpuShadowPolicy<'_, '_> {
    pub fn gather<B: nv_rs_core::gpu::wpr_shadow::CpuCopyIo>(
        &self,
        session: &mut nv_rs_core::gpu::wpr_shadow::Gather<B>,
        output: &mut [u8; 0x78],
        limits: nv_rs_core::gpu::wpr_shadow::Limits,
    ) -> Result<nv_rs_core::gpu::wpr_shadow::Receipt, RunError<B::Unavailable>> {
        self.validate().map_err(RunError::Policy)?;
        let identity = self
            .parent
            .logical_base()
            .map_err(|e| RunError::Policy(Error::Registry(registry::Error::Parent(e))))?;
        if session.parent_identity() != Some(identity) {
            return Err(RunError::ForeignParent);
        }
        session
            .run_cpu_shadow(output, limits)
            .map_err(RunError::Copy)
    }
}
