//! Exact Linux580 OS_TIMER services. This does not provide RM thread deadlines
//! or GPU timer access, and therefore does not itself implement timeout::Io.
unsafe extern "C" {
    fn nv_rs_clock_monotonic_ns() -> u64;
    fn nv_rs_clock_tick_resolution_ns() -> u64;
    fn nv_rs_clock_system_time(seconds: *mut u32, microseconds: *mut u32);
}

#[cfg(test)]
std::thread_local! {
    static TEST_MONOTONIC: core::cell::Cell<Option<(u64, u64)>> = const { core::cell::Cell::new(None) };
}

/// Advance only this test thread's clock, restoring its previous timeline on unwind.
#[cfg(test)]
pub(crate) fn with_monotonic_step<T>(step_ns: u64, run: impl FnOnce() -> T) -> T {
    struct Restore(Option<(u64, u64)>);
    impl Drop for Restore {
        fn drop(&mut self) {
            TEST_MONOTONIC.set(self.0);
        }
    }
    let _restore = Restore(TEST_MONOTONIC.replace(Some((0, step_ns))));
    run()
}

pub struct LinuxClock;
impl LinuxClock {
    pub fn system_time(&mut self) -> nv_rs_core::gpu::timer::init::SystemTime {
        let mut result = nv_rs_core::gpu::timer::init::SystemTime {
            seconds: 0,
            microseconds: 0,
        };
        unsafe { nv_rs_clock_system_time(&mut result.seconds, &mut result.microseconds) };
        result
    }
    pub fn monotonic_ns(&mut self) -> u64 {
        #[cfg(test)]
        if let Some((now, step)) = TEST_MONOTONIC.get() {
            TEST_MONOTONIC.set(Some((now.wrapping_add(step), step)));
            return now;
        }
        unsafe { nv_rs_clock_monotonic_ns() }
    }
    pub fn tick_resolution_ns(&mut self) -> u64 {
        unsafe { nv_rs_clock_tick_resolution_ns() }
    }
}
