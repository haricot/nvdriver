//! Shared Linux threaded IRQ ABI.
use core::ffi::c_void;
#[repr(C)]
#[derive(Clone, Copy)]
pub struct IrqCallbacks {
    pub mask: unsafe extern "C" fn(*mut c_void) -> i32,
    pub unmask: unsafe extern "C" fn(*mut c_void) -> i32,
    pub top: unsafe extern "C" fn(*mut c_void, u32) -> u32,
    pub thread: unsafe extern "C" fn(*mut c_void, u32),
}
pub const MSIX: u32 = 1;
pub const MSI: u32 = 2;
pub const INTX: u32 = 4;
pub const NONE: u32 = 0;
pub const HANDLED: u32 = 1;
pub const WAKE_THREAD: u32 = 2;
