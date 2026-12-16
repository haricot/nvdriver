//! ASUS GX501VIK only. Unprivileged reader of an inherited read-only PCI BAR0.
//! No address, length, file or value can be supplied on the command line.
use std::io::{self, Write};
mod class_sample;
mod core_masks;
mod core_sample;
mod core_words;
mod cycle_sample;
mod cycle_words;
mod irq;
mod repli;

const SELECTORS: [usize; 7] = [
    0x612308, 0x612388, 0x612408, 0x612488, 0x612508, 0x612588, 0x612608,
];
const PROFILE: [(usize, u32); 3] = [
    (0, 0x134000a1),
    // _nv024198rm reads HW_SYS_CAP. 0x61000c is the independent class
    // selector (_nv023865rm), which was 0x280 in both archived captures.
    (0x610018, 0x02080000),
    (0x612004, 0x30700f0f),
];
type Result<T> = io::Result<T>;
fn ensure(ok: bool, why: &'static str) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(io::Error::other(why))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Route {
    None,
    Sor(u32, u32),
    Invalid,
}

fn route(word: u32) -> Route {
    // _nv024877rm checks the range. _nv023486rm uses zero-based SORs,
    // _nv023297rm ignores bit 4 if the low nibble is zero.
    match word & 15 {
        0 => Route::None,
        n @ 1..=4 => Route::Sor(n - 1, 1 << ((word >> 4) & 1)),
        _ => Route::Invalid,
    }
}

#[derive(Debug, PartialEq, Eq)]
struct Frame {
    pads: [u32; 7],
    sor: [[u32; 4]; 2],
    vga: [u32; 4],
    power: u32,
    branch: Option<(u32, Option<u32>)>,
}

impl Frame {
    fn verdict(&self) -> &'static str {
        let routes = self.pads.map(route);
        if routes.contains(&Route::Invalid) {
            return "SELECTEUR_INVALIDE";
        }
        if self.sor != [[0, 0x901, 0, 0]; 2]
            || self.power != 1
            || self.vga.map(|v| v & 0xffff) != [1, 0, 0, 0]
        {
            return "CONTEXTE_DIFFERENT";
        }
        let mut matches = routes
            .iter()
            .enumerate()
            .filter(|(_, r)| **r == Route::Sor(1, 2));
        let first = matches.next().map(|(i, _)| i);
        if matches.next().is_some() {
            return "PLUSIEURS_LIENS_SOR1_B";
        }
        match first {
            None => "SOR1_B_NON_TROUVE",
            Some(3) => "D_VERS_SOR1_B_TETE0",
            Some(2) => "C_VERS_SOR1_B_ECART_DCB",
            _ => "AUTRE_LIEN_SOR1_B",
        }
    }

    fn print(&self, n: u8) {
        println!("LIENS_BRUTS_{n}={:08x?}", self.pads);
        println!(
            "SOR_660_{n}={:08x?} SOR_640_{n}={:08x?}",
            self.sor[0], self.sor[1]
        );
        println!(
            "VGA_{n}={:08x?} SOR1_POWER_{n}={:08x}",
            self.vga, self.power
        );
        if let Some((length, data)) = self.branch {
            println!("SOR1_B_61C984_{n}={length:08x}");
            if let Some(value) = data {
                println!("SOR1_B_61C980_{n}={value:08x}");
            }
        }
    }
}

fn snapshot(mut read: impl FnMut(usize) -> Result<u32>) -> Result<Frame> {
    for (reg, expected) in PROFILE {
        let actual = read(reg)?;
        if actual != expected {
            return Err(io::Error::other(format!(
                "PROFIL_REFUSE REG={reg:06x} ATTENDU={expected:08x} LU={actual:08x}"
            )));
        }
    }
    let mut pads = [0; 7];
    for (word, reg) in pads.iter_mut().zip(SELECTORS) {
        *word = read(reg)?;
    }
    let mut sor = [[0; 4]; 2];
    for (slots, base) in sor.iter_mut().zip([0x660200, 0x640200]) {
        for (i, word) in slots.iter_mut().enumerate() {
            *word = read(base + 32 * i)?;
        }
    }
    let mut vga = [0; 4];
    for (i, word) in vga.iter_mut().enumerate() {
        *word = read(0x619e08 + 16 * i)?;
    }
    let mut frame = Frame {
        pads,
        sor,
        vga,
        power: read(0x61c804)?,
        branch: None,
    };
    // Conditional inputs of _nv024456rm for SOR1/B only. Never follow a
    // register as an address or claim that the RM actually ran the resolver.
    if frame.verdict() == "D_VERS_SOR1_B_TETE0" {
        let length = read(0x61c984)?;
        let data = if matches!(length & 15, 1..=8) {
            Some(read(0x61c980)?)
        } else {
            None
        };
        frame.branch = Some((length, data));
    }
    Ok(frame)
}

fn report(a: &Frame, b: &Frame) {
    if a != b {
        println!("ROUTAGE=VARIABLE");
        return;
    }
    for (letter, value) in ('A'..='G').zip(a.pads) {
        let description = match route(value) {
            Route::Sor(s, link) => format!("SOR{s}_{}", if link == 1 { 'A' } else { 'B' }),
            Route::None => "NON_ROUTE".into(),
            Route::Invalid => "INVALIDE".into(),
        };
        println!("LIEN_{letter}={description}");
    }
    println!("ROUTAGE={}", a.verdict());
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod bar {
    use super::*;
    use std::{ffi::c_void, fs, os::unix::fs::MetadataExt, ptr};
    const PCI: &str = "/sys/bus/pci/devices/0000:01:00.0";
    const PAGES: [usize; 7] = [
        0, 0x610000, 0x612000, 0x619000, 0x61c000, 0x640000, 0x660000,
    ];
    unsafe extern "C" {
        fn geteuid() -> u32;
        fn mmap(
            addr: *mut c_void,
            len: usize,
            prot: i32,
            flags: i32,
            fd: i32,
            offset: i64,
        ) -> *mut c_void;
        fn munmap(addr: *mut c_void, len: usize) -> i32;
        fn fcntl(fd: i32, cmd: i32, ...) -> i32;
    }
    pub fn check() -> Result<()> {
        // SAFETY: no pointer arguments. F_GETFL=3, O_ACCMODE=3, O_RDONLY=0.
        ensure(
            unsafe { geteuid() != 0 && fcntl(3, 3) & 3 == 0 },
            "Compte ou descripteur non conforme",
        )?;
        let fd = fs::metadata("/proc/self/fd/3")?;
        let bar = fs::metadata(format!("{PCI}/resource0"))?;
        ensure(
            fd.dev() == bar.dev() && fd.ino() == bar.ino() && bar.len() == 0x1000000,
            "BAR0 inattendu",
        )?;
        let pci = std::path::Path::new(PCI);
        ensure(
            !pci.join("driver").try_exists()?
                && fs::read_to_string(pci.join("power_state"))?.trim() == "D0",
            "Pilote lié ou alimentation hors D0",
        )?;
        let taint = fs::read_to_string("/proc/sys/kernel/tainted")?;
        ensure(
            taint.trim().parse::<u64>().is_ok_and(|t| t & 128 == 0),
            "Erreur noyau",
        )?;
        Ok(())
    }
    #[test]
    fn memory_backed_bar() -> Result<()> {
        use std::{
            fs::File,
            os::{
                fd::{AsRawFd, FromRawFd},
                unix::fs::FileExt,
            },
        };
        unsafe extern "C" {
            fn memfd_create(name: *const i8, flags: u32) -> i32;
        }
        // Anonymous test memory only. Never open a device in this test.
        let fd = unsafe { memfd_create(c"gp104-test".as_ptr(), 1) };
        ensure(fd >= 0, "memfd")?;
        let file = unsafe { File::from_raw_fd(fd) };
        file.set_len(0x1000000)?;
        let expected = snapshot(|reg| {
            let value = super::tests::sample(reg);
            file.write_all_at(&value.to_le_bytes(), reg as u64)?;
            Ok(value)
        })?;
        let pages = Pages::map(file.as_raw_fd(), &PAGES)?;
        assert_eq!(snapshot(|reg| pages.read(reg))?, expected);
        assert!(pages.read(0x612489).is_err());
        assert!(pages.read(0x661000).is_err());
        for v in [u32::MAX, 0xbadf0000] {
            file.write_all_at(&v.to_le_bytes(), 0x612488)?;
            let err = snapshot(|reg| pages.read(reg)).unwrap_err();
            assert_eq!(
                err.to_string(),
                format!("MMIO_INVALIDE REG=612488 LU={v:08x}")
            );
        }
        Ok(())
    }

    pub struct Pages(Vec<(usize, *mut c_void)>);
    impl Drop for Pages {
        fn drop(&mut self) {
            for (_, p) in self.0.drain(..) {
                // SAFETY: only successful mappings owned by this object.
                unsafe {
                    munmap(p, 4096);
                }
            }
        }
    }
    impl Pages {
        pub fn open() -> Result<Self> {
            check()?;
            Self::map(3, &PAGES)
        }
        pub fn open_repli() -> Result<Self> {
            check()?;
            Self::map(
                3,
                &[
                    0, 0x610000, 0x611000, 0x612000, 0x616000, 0x619000, 0x61c000, 0x640000,
                    0x660000,
                ],
            )
        }
        pub fn open_core() -> Result<Self> {
            check()?;
            Self::map(
                3,
                &[
                    0, 0xe000, 0x610000, 0x611000, 0x612000, 0x616000, 0x619000, 0x61c000,
                    0x640000, 0x660000,
                ],
            )
        }
        pub fn open_cycle() -> Result<Self> {
            check()?;
            Self::map(
                3,
                &[
                    0, 0xe000, 0x610000, 0x611000, 0x612000, 0x616000, 0x619000, 0x61c000,
                    0x620000, 0x621000, 0x62c000, 0x62d000, 0x640000, 0x660000,
                ],
            )
        }
        fn map(fd: i32, bases: &[usize]) -> Result<Self> {
            let mut pages = Self(Vec::new());
            for &base in bases {
                // SAFETY: single aligned sysfs page, PROT_READ, MAP_SHARED.
                let p = unsafe { mmap(ptr::null_mut(), 4096, 1, 1, fd, base as i64) };
                if p as isize == -1 {
                    return Err(io::Error::last_os_error());
                }
                ensure(!p.is_null(), "Page nulle")?;
                pages.0.push((base, p));
            }
            Ok(pages)
        }
        pub fn read(&self, reg: usize) -> Result<u32> {
            let (_, page) = self
                .0
                .iter()
                .find(|(base, _)| *base == reg & !4095)
                .ok_or_else(|| io::Error::other("Page inconnue"))?;
            ensure(reg % 4 == 0, "Alignement MMIO")?;
            // SAFETY: fixed aligned offsets within this live read-only page.
            // One x86 little-endian 32-bit volatile load per requested word.
            let value = unsafe { ptr::read_volatile(page.byte_add(reg & 4095).cast::<u32>()) };
            if value == u32::MAX || value >> 16 == 0xbadf {
                return Err(io::Error::other(format!(
                    "MMIO_INVALIDE REG={reg:06x} LU={value:08x}"
                )));
            }
            Ok(value)
        }
    }
}

// _nv025068rm on SOR1 with both views at 0x901. Only two new
// addresses. Keep both reads by _nv056948rm -> _nv056946rm.
// The remaining VGA words are the _nv025028rm and field setter inputs
// previously sampled by EVO, now collected in the same pass.
const RETURN_REGS: [usize; 14] = [
    0x612b00, 0x612b00, 0x612004, 0x61c800, 0x619480, 0x619498, 0x619e04, 0x619e0c, 0x619e14,
    0x619e1c, 0x619e24, 0x619e2c, 0x619e34, 0x619e3c,
];

fn return_inputs(frame: &Frame, mut read: impl FnMut(usize) -> Result<u32>) -> Result<[u32; 14]> {
    ensure(
        frame.verdict() == "D_VERS_SOR1_B_TETE0"
            && frame.branch == Some((0, None))
            && frame.pads == [0x800, 0x800, 0x800, 0x732, 0x800, 0x800, 0x800]
            && frame.vga == [1, 0, 0, 0],
        "Écart au relevé des liens v2",
    )?;
    let mut raw = [0; 14];
    for (word, reg) in raw.iter_mut().zip(RETURN_REGS) {
        *word = read(reg)?;
        if reg == 0x612004 {
            ensure(*word == PROFILE[2].1, "SYS_CAP modifié pendant la passe")?;
        }
    }
    Ok(raw)
}

// This predicts just the assertion on a frozen-input hypothesis, not a
// successful restoration. A returning assertion in the emulator can still
// leave an apparently correct VGA mask.
fn compare(clock: u32, caps: u32) -> &'static str {
    match ((clock >> 16) & 3, (caps >> 24) & 3) {
        (0, 0) | (1, 1..=3) => "SANS_ASSERTION",
        (_, 0) => "ASSERTION_72",
        _ => "ASSERTION_60",
    }
}

fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args == ["--profile"] {
        // Compare the compiled-in addresses and expected words to both
        // archived EVO passes before opening BAR0. No user-defined offsets.
        for (reg, expected) in PROFILE {
            println!("{reg:06x}={expected:08x}");
        }
        return Ok(());
    }
    if args == ["--vectors"] {
        // CPU-only input for the Unicorn comparison.
        for (index, reg) in SELECTORS.iter().enumerate() {
            for value in (0..32).chain(0xfee0..0xff00) {
                let (sor, link) = match route(value) {
                    Route::Sor(s, l) => (s, l),
                    Route::None => (u32::MAX, 0),
                    Route::Invalid => (u32::MAX, 0xff),
                };
                println!("{index} {reg:x} {value:x} {sor:x} {link:x}");
            }
        }
        return Ok(());
    }
    if args == ["--return-vectors"] {
        println!("{RETURN_REGS:06x?}");
        for clock in 0..4 {
            for caps in 0..4 {
                println!("{clock} {caps} {}", compare(clock << 16, caps << 24));
            }
        }
        return Ok(());
    }
    if args == ["--irq-vectors"] {
        irq::vectors();
        return Ok(());
    }
    if args == ["--irq-fd3"] {
        return irq::capture(false);
    }
    if args == ["--cycle-vectors"] {
        cycle_sample::vectors();
        return Ok(());
    }
    if args == ["--cycle-fd3"] {
        return cycle_sample::capture();
    }
    if args == ["--classe-vectors"] {
        class_sample::vectors();
        return Ok(());
    }
    if args == ["--classe-fd3"] {
        return class_sample::capture();
    }
    if args == ["--core-vectors"] {
        core_sample::vectors();
        return Ok(());
    }
    if args == ["--core-fd3"] {
        return core_sample::capture();
    }
    if args == ["--pmc-vectors"] {
        irq::pmc_vectors();
        return Ok(());
    }
    if args == ["--pmc-fd3"] {
        return irq::capture(true);
    }
    if args == ["--repli-layout"] {
        repli::layout();
        return Ok(());
    }
    if args == ["--repli-vectors"] {
        repli::vectors();
        return Ok(());
    }
    if args == ["--repli-fd3"] {
        return repli::capture();
    }
    ensure(args == ["--retour-fd3"], "Mode inconnu")?;
    let pages = bar::Pages::open()?;
    let capture = |n| {
        bar::check()?;
        println!("PASSE_LIENS={n}");
        io::stdout().flush()?;
        let frame = snapshot(|reg| pages.read(reg))?;
        frame.print(n);
        io::stdout().flush()?;
        bar::check()?;
        let raw = return_inputs(&frame, |reg| pages.read(reg))?;
        println!("RETOUR_BRUT_{n}={raw:08x?}");
        io::stdout().flush()?;
        bar::check()?;
        ensure(raw[0] == raw[1], "SOR1 variable pendant la passe")?;
        Ok::<_, io::Error>((frame, raw))
    };
    let a = capture(1)?;
    std::thread::sleep(std::time::Duration::from_millis(50));
    let b = capture(2)?;
    drop(pages);
    report(&a.0, &b.0);
    ensure(a == b, "Relevés de retour différents")?;
    let raw = a.1;
    println!("SOR1_612B00={:08x} SOR1_61C800={:08x}", raw[1], raw[3]);
    println!(
        "HYPOTHESE_025068={} VGA_2E={:08x} VGA_17={:08x}",
        compare(raw[1], raw[3]),
        raw[4],
        raw[5]
    );
    println!("RETOUR_PHYSIQUE=NON_TENTE");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    pub(super) fn sample(reg: usize) -> u32 {
        match reg {
            0 => 0x134000a1,
            0x61000c => 0x00000280,
            0x610018 => 0x02080000,
            0x612004 => 0x30700f0f,
            0x612488 => 0x12,
            0x660220 | 0x640220 => 0x901,
            0x619e08 | 0x61c804 => 1,
            0x61c984 => 3,
            0x61c980 => 0x1abc,
            _ => 0,
        }
    }

    #[test]
    fn return_requires_complete_profile_and_stops_on_first_error() {
        let v2 = |reg| {
            Ok(match reg {
                0x612488 => 0x732,
                0x612308 | 0x612388 | 0x612408 | 0x612508 | 0x612588 | 0x612608 => 0x800,
                0x61c984 => 0,
                _ => sample(reg),
            })
        };
        let mut frame = snapshot(v2).unwrap();
        let mut seen = Vec::new();
        return_inputs(&frame, |r| {
            seen.push(r);
            v2(r)
        })
        .unwrap();
        assert_eq!(seen, RETURN_REGS);
        for at in 0..RETURN_REGS.len() {
            seen.clear();
            assert!(return_inputs(&frame, |r| {
                seen.push(r);
                if seen.len() == at + 1 {
                    Err(io::Error::other("stop"))
                } else {
                    v2(r)
                }
            })
            .is_err());
            assert_eq!(seen, RETURN_REGS[..=at]);
        }
        seen.clear();
        assert!(return_inputs(&frame, |r| {
            seen.push(r);
            Ok(0)
        })
        .is_err());
        assert_eq!(seen, RETURN_REGS[..3]);
        for i in 0..7 {
            for bit in 0..32 {
                frame.pads[i] ^= 1 << bit;
                assert!(return_inputs(&frame, |_| panic!()).is_err());
                frame.pads[i] ^= 1 << bit;
            }
        }
        frame.branch = Some((1, Some(0)));
        assert!(return_inputs(&frame, |_| panic!()).is_err());
        frame.branch = Some((0, None));
        frame.sor[1][1] = 0;
        assert!(return_inputs(&frame, |_| panic!()).is_err());
    }

    #[test]
    fn compare_uses_two_fields_only() {
        for c in 0..4 {
            for v in 0..4 {
                let expected = if c == u32::from(v != 0) {
                    "SANS_ASSERTION"
                } else if v == 0 {
                    "ASSERTION_72"
                } else {
                    "ASSERTION_60"
                };
                assert_eq!(
                    compare((c << 16) | 0xfffcffff, (v << 24) | 0xfcffffff),
                    expected
                );
            }
        }
    }

    #[test]
    fn class_never_substitutes_for_hardware_caps() {
        // The previous synthetic BAR accidentally stored the expected
        // HW_SYS_CAP at the class address. Reject that image before pads.
        let mut reads = Vec::new();
        let err = snapshot(|reg| {
            reads.push(reg);
            Ok(match reg {
                0x61000c => 0x02080000,
                0x610018 => 0,
                _ => sample(reg),
            })
        })
        .unwrap_err();
        assert_eq!(reads, [0, 0x610018]);
        assert_eq!(
            err.to_string(),
            "PROFIL_REFUSE REG=610018 ATTENDU=02080000 LU=00000000"
        );
        for class in [0x280, 0, u32::MAX] {
            let frame =
                snapshot(|reg| Ok(if reg == 0x61000c { class } else { sample(reg) })).unwrap();
            assert_eq!(frame.verdict(), "D_VERS_SOR1_B_TETE0");
        }
    }

    #[test]
    fn exact_trace() {
        let mut reads = Vec::new();
        let data = snapshot(|reg| {
            reads.push(reg);
            Ok(sample(reg))
        })
        .unwrap();
        assert_eq!(
            reads,
            [
                0, 0x610018, 0x612004, 0x612308, 0x612388, 0x612408, 0x612488, 0x612508, 0x612588,
                0x612608, 0x660200, 0x660220, 0x660240, 0x660260, 0x640200, 0x640220, 0x640240,
                0x640260, 0x619e08, 0x619e18, 0x619e28, 0x619e38, 0x61c804, 0x61c984, 0x61c980
            ]
        );
        assert_eq!(data.verdict(), "D_VERS_SOR1_B_TETE0");
        assert_eq!(data.branch, Some((3, Some(0x1abc))));
    }

    #[test]
    fn deny_unexpected_profile_and_stop_on_first_error() {
        for stop in 1..=25 {
            let mut n = 0;
            assert!(snapshot(|r| {
                n += 1;
                ensure(n != stop, "échec simulé")?;
                Ok(sample(r))
            })
            .is_err());
            assert_eq!(n, stop);
        }
        for (reg, _) in PROFILE {
            let mut last = None;
            let err = snapshot(|r| {
                last = Some(r);
                Ok(if r == reg { 0 } else { sample(r) })
            })
            .unwrap_err();
            assert_eq!(
                err.to_string(),
                format!(
                    "PROFIL_REFUSE REG={reg:06x} ATTENDU={:08x} LU=00000000",
                    sample(reg)
                )
            );
            assert_eq!(last, Some(reg));
        }
    }

    #[test]
    fn ambiguous_unmapped_invalid_or_other_connector() {
        for (c, d, expected) in [
            (0x12, 0x12, "PLUSIEURS_LIENS_SOR1_B"),
            (0, 0x10, "SOR1_B_NON_TROUVE"),
            (0x12, 2, "C_VERS_SOR1_B_ECART_DCB"),
            (15, 0x12, "SELECTEUR_INVALIDE"),
            (0, 0x11, "SOR1_B_NON_TROUVE"),
        ] {
            let frame = snapshot(|r| {
                Ok(match r {
                    0x612408 => c,
                    0x612488 => d,
                    _ => sample(r),
                })
            })
            .unwrap();
            assert_eq!(frame.verdict(), expected);
            assert!(frame.branch.is_none());
        }
    }

    #[test]
    fn skip_optional_reads_on_context_drift() {
        for reg in [0x619e08, 0x619e38, 0x61c804, 0x660220, 0x640220, 0x640240] {
            let frame = snapshot(|r| {
                assert!(!matches!(r, 0x61c984 | 0x61c980));
                Ok(sample(r) ^ u32::from(r == reg))
            })
            .unwrap();
            assert_eq!(frame.verdict(), "CONTEXTE_DIFFERENT");
        }
    }

    #[test]
    fn conditional_second_word() {
        for n in 0..16 {
            let mut loads = 0;
            let frame = snapshot(|r| {
                if r == 0x61c980 {
                    loads += 1;
                }
                Ok(if r == 0x61c984 { n } else { sample(r) })
            })
            .unwrap();
            assert_eq!(loads, usize::from((1..=8).contains(&n)));
            assert_eq!(frame.branch.unwrap().0, n);
        }
    }
}
