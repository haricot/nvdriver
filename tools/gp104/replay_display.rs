//! Offline comparison of the two EVO channel-number helpers already in the driver.
//! These are BAR0 register windows. They convey no physical VRAM addresses.
use nv_rs_core::gpu::{
    chip_arch::ArchFamily,
    display::{
        display_channels::{
            evo_user_area, evo_v0201_channel_num, evo_v0205_channel_num, DispChannelClass,
        },
        DisplayProfile,
    },
};

fn main() {
    let profile = DisplayProfile::for_family(ArchFamily::Pascal);
    assert_eq!(profile.max_heads, 4);
    for (selector, channel) in [
        (
            3,
            evo_v0201_channel_num as fn(DispChannelClass, u32) -> Result<u32, u32>,
        ),
        (7, evo_v0205_channel_num),
    ] {
        for id in [
            profile.core_channel_class,
            profile.window_channel_class,
            profile.overlay_channel_class,
        ] {
            let class = DispChannelClass::from_rm_class(id).unwrap();
            // The fifth instance is a negative control for Base and Overlay.
            for instance in 0..=u32::from(profile.max_heads) {
                let (rc, offset, size) = match channel(class, instance) {
                    Ok(n) => {
                        let area = evo_user_area(n);
                        (0, area.offset, area.size)
                    }
                    Err(rc) => (rc, u32::MAX, u32::MAX),
                };
                println!(
                    "{selector} {id} {} {instance} {rc} {offset} {size}",
                    class as u32
                );
            }
        }
    }
}
