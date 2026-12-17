//! Exercise the real private probe entry points with memory instead of PCI.
use super::{Display, ALIAS, FRAME, LAST};
use crate::gp104_residency::retained::{nv_rs_gp104_roundtrip, nv_rs_gp104_signal};
use std::ffi::c_void;

struct Console {
    fault: &'static str,
    pixels: Vec<u32>,
    raster: u32,
    reads: usize,
    writes: usize,
    registered: bool,
}

#[unsafe(no_mangle)]
unsafe extern "C" fn nv_rs_pci_read32(p: *mut c_void, offset: u64, value: *mut u32) -> i32 {
    let c = unsafe { &mut *p.cast::<Console>() };
    let v = match offset {
        0 => 0x134000a1,
        0x100ce0 => 0x208,
        0x2004 => 4,
        0x2680 if c.fault == "engine" => 1 << 31,
        0x308c if c.fault == "pbdma" => 1 << 15,
        0x2630 | 0x2638 | 0x2640..=0x2680 | 0x3080..=0x308c => 0,
        0x610490 => 0x48070088,
        0x619480 => 0x1fdc0100,
        0x6194e8 if c.fault == "off" => 0x800,
        0x6194e8 => 0x803,
        0x619f00 => 9,
        0x619f04 => 0x20e09,
        0x619e04 | 0x619e08 | 0x619e0c | 0x610010 => 1,
        0x616340 => {
            if c.fault != "frozen" {
                c.raster += 1;
            }
            c.raster
        }
        0x612488 if c.fault != "route" => 0x732,
        0x612308..=0x612608 => 0x800,
        0x660220 | 0x640220 => 0x901,
        0x660200..=0x660260 | 0x640200..=0x640260 => 0,
        0x61c804 if c.fault == "lost" && c.writes > 0 => 0,
        0x61c804 if c.fault == "late" && c.registered => 0,
        0x61c804 => 1,
        _ => return -5,
    };
    unsafe { value.write(v) };
    0
}

const START: usize = 476 * 1920 + 576;

#[unsafe(no_mangle)]
unsafe extern "C" fn nv_rs_gp104_screen_io(
    p: *mut c_void,
    op: u32,
    src: *mut u32,
    bytes: u64,
) -> i32 {
    let c = unsafe { &mut *p.cast::<Console>() };
    assert!(!c.registered);
    assert_eq!(bytes, FRAME as u64);
    let slice = unsafe { std::slice::from_raw_parts_mut(src, LAST + 1) };
    match op {
        0 => {
            c.reads += 1;
            slice.copy_from_slice(&c.pixels);
            if (c.fault == "unstable" && c.reads == 2) || (c.fault == "corrupt" && c.writes == 2) {
                slice[LAST] ^= 1;
            }
        }
        1 => {
            c.writes += 1;
            for y in 476..604 {
                let i = y * 1920 + 576;
                c.pixels[i..i + 768].copy_from_slice(&slice[i..i + 768]);
                if c.writes == 1 && c.fault == "partial" {
                    return -5;
                }
            }
        }
        2 => {
            assert_eq!(c.writes, 1);
            assert_eq!(c.pixels[START - 1], 0xab101010);
            assert_eq!(c.pixels[START], 0xab00ffff);
            assert_eq!(c.pixels[START + 256], 0xabff00ff);
            assert_eq!(c.pixels[START + 512], 0xabffff00);
            assert_eq!(c.pixels[START + 768], 0xab101010);
            match c.fault {
                "foreign" => c.pixels[LAST] ^= 1,
                "inside" => c.pixels[START] ^= 1,
                "timeout" => return -110,
                _ => {}
            }
        }
        3 => {
            assert_eq!(c.writes, 2);
            assert_eq!(c.pixels, slice);
            if c.fault == "register" {
                return -16;
            }
            c.registered = true;
            c.pixels[START] = 0; // immediate fbcon redraw
        }
        _ => return -22,
    }
    0
}

#[test]
fn retained_console_restores_only_its_pixels_and_pins_failed_backup() {
    for fault in [
        "",
        "off",
        "engine",
        "pbdma",
        "route",
        "frozen",
        "flat",
        "unstable",
        "seal",
        "snapshot",
        "lost",
        "inside",
        "foreign",
        "partial",
        "timeout",
        "corrupt",
        "register",
        "late",
        "final_release",
    ] {
        crate::ACR_NOTES.with_borrow_mut(Vec::clear);
        ALIAS.set(Display {
            fault,
            ..Display::default()
        });
        let mut original = vec![0xab101010; LAST + 1];
        if fault != "flat" {
            original[LAST] = 0;
        }
        let mut c = Console {
            fault,
            pixels: original.clone(),
            raster: 0,
            reads: 0,
            writes: 0,
            registered: false,
        };
        let p = std::ptr::addr_of_mut!(c).cast();
        let mut a = vec![0; LAST + 1];
        let mut b = a.clone();
        let size = FRAME as u64;
        let rc = unsafe {
            assert_eq!(
                nv_rs_gp104_roundtrip(p, p, a.as_mut_ptr(), a.as_mut_ptr(), size),
                -22
            );
            assert_eq!(
                nv_rs_gp104_roundtrip(p, p, a.as_mut_ptr(), b.as_mut_ptr(), size - 4),
                -22
            );
            let pre = nv_rs_gp104_signal(p);
            let rc = nv_rs_gp104_roundtrip(p, p, a.as_mut_ptr(), b.as_mut_ptr(), size);
            if pre != 0 {
                assert_eq!(rc, pre);
            }
            rc
        };
        assert_eq!(rc == 0, fault.is_empty(), "{fault} rc={rc}");
        let writes = match fault {
            "off" | "engine" | "pbdma" | "route" | "frozen" | "flat" | "unstable" | "seal"
            | "snapshot" => 0,
            "lost" | "inside" | "foreign" => 1,
            _ => 2,
        };
        assert_eq!(c.writes, writes, "{fault}");
        assert_eq!(
            c.registered,
            matches!(fault, "" | "late" | "final_release"),
            "{fault}"
        );
        if c.registered {
            original[START] = 0;
        }
        if writes != 1 {
            assert!(c.pixels == original, "{fault}");
        }
        ALIAS.with_borrow(|d| {
            assert_eq!(
                d.backup.is_some(),
                (writes != 0 && rc != 0) || fault == "snapshot",
                "{fault}"
            );
            if rc == 0 {
                assert_eq!(d.ops, [0, 1, 2]);
            }
        });
        if rc == 0 {
            crate::ACR_NOTES.with_borrow(|n| {
                assert_eq!(
                    &n[..],
                    &[
                        (0x4c470c00, 0x803),
                        (0x4c470c01, 8294400),
                        (0x4c470c02, 98304),
                        (0x4c470c03, 8294400),
                        (0x4c470c04, 0x803)
                    ]
                )
            });
        }
    }
    ALIAS.set(Display::default());
}
