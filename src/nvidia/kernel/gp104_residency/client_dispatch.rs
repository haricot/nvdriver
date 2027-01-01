// SPDX-License-Identifier: MIT
//! Synchronous requests to the powered, task-bound GP104 owner.
//!
//! The caller keeps its RM/UVM locks and all kernel borrows. Never send
//! a file descriptor, userspace address, OS callback or the RM object table.
//! The worker must not re-enter RM, UVM or the API mutex. _nv039920rm,
//! _nv019368rm and _nv028267rm still determine the order of the operations.
//! The private PCI grant needs an explicit join even for failed operations.
use super::LiveEngine;
use core::ffi::c_void;

type Run = unsafe extern "C" fn(*mut c_void) -> i32;

#[cfg(all(not(test), not(nv_rs_edu_guest)))]
unsafe extern "C" {
    fn nv_rs_gp104_client_call(pci: *mut c_void, run: Run, arg: *mut c_void) -> i32;
    fn nv_rs_gp104_client_on_worker(pci: *mut c_void) -> bool;
}

struct Call<A, F, T> {
    input: Option<(A, F)>,
    output: Option<T>,
}

// SAFETY: invoked synchronously, once, on the worker. The caller cannot
// touch the stack record between enqueue and completion (or cancellation).
unsafe extern "C" fn run<A, F: FnOnce(A) -> T, T>(arg: *mut c_void) -> i32 {
    // SAFETY: submit instantiates this function for exactly this record.
    let call = unsafe { &mut *arg.cast::<Call<A, F, T>>() };
    let Some((engine, operation)) = call.input.take() else {
        return -116;
    };
    call.output = Some(operation(engine));
    0
}

#[inline(never)]
fn submit<A, F, T>(
    engine: A,
    operation: F,
    invoke: impl FnOnce(Run, *mut c_void) -> i32,
) -> Option<T>
where
    F: FnOnce(A) -> T + Send,
    T: Send + Copy,
{
    let mut call = Call {
        input: Some((engine, operation)),
        output: None::<T>,
    };
    let rc = invoke(run::<A, F, T>, core::ptr::addr_of_mut!(call).cast());
    // An error in the trailing PCI check overrides even a successful
    // callback. Cancellation must never produce a default success.
    if rc != 0 || call.input.is_some() {
        return None;
    }
    call.output
}

impl LiveEngine {
    #[inline]
    pub(super) fn client_remote(&self) -> bool {
        #[cfg(all(not(test), not(nv_rs_edu_guest)))]
        {
            // SAFETY: identity only. No driver resource is dereferenced here.
            self.gp104_source.is_some()
                && self.active
                && (self.pci.is_null() || !unsafe { nv_rs_gp104_client_on_worker(self.pci) })
        }
        #[cfg(any(test, nv_rs_edu_guest))]
        false
    }

    // Only borrow the engine of the locked node. In particular do not
    // declare LiveEngine Send or Sync to implement this scoped loan.
    pub(super) fn client_read<T: Send + Copy>(
        &self,
        op: impl FnOnce(&Self) -> T + Send,
    ) -> Option<T> {
        let pci = self.pci;
        submit(self, op, |run, arg| post(pci, run, arg))
    }

    pub(super) fn client_mut<T: Send + Copy>(
        &mut self,
        op: impl FnOnce(&mut Self) -> T + Send,
    ) -> Option<T> {
        let pci = self.pci;
        let result = submit(&mut *self, op, |run, arg| post(pci, run, arg));
        if result.is_none() {
            self.client_transport_failed();
        }
        result
    }
}

fn post(pci: *mut c_void, run: Run, arg: *mut c_void) -> i32 {
    #[cfg(all(not(test), not(nv_rs_edu_guest)))]
    {
        // SAFETY: the owner checks the device and ticket and either
        // synchronously joins the claimed callback or removes it untouched.
        unsafe { nv_rs_gp104_client_call(pci, run, arg) }
    }
    #[cfg(any(test, nv_rs_edu_guest))]
    {
        let _ = (pci, run, arg);
        -95
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn client_loan_requires_one_execution_and_both_transport_checks() {
        let mut writes = 0;
        for (start, end) in [(false, -16), (false, 0), (true, -116), (true, 0)] {
            let before = writes;
            let value = submit(
                &mut writes,
                |n| {
                    *n += 1;
                    0x56u32
                },
                |callback, ptr| {
                    if start {
                        // SAFETY: same stack loan, checked on the current thread.
                        assert_eq!(unsafe { callback(ptr) }, 0);
                        assert_eq!(unsafe { callback(ptr) }, -116);
                    }
                    end
                },
            );
            assert_eq!(writes, before + i32::from(start));
            assert_eq!(value, (start && end == 0).then_some(0x56u32));
        }
    }
}
