// SPDX-License-Identifier: ISC

//! Compact 1-px-per-module QR rendering for Slint `Image` widgets.
//!
//! Renders into a small `Rgb8Pixel` buffer (1 px per QR module + 2-module quiet
//! zone, typically ~9 KiB) instead of allocating multi-megabyte upscaled RGBA +
//! `tiny_skia` rounded-corner masks on every animated QR timer tick. `QrDisplayBox`
//! displays the image with `image-rendering: pixelated` inside a rounded white card.

use qrcode::{Color as QrColor, EcLevel, QrCode};
use slint_keyos_platform::slint::{Image, Rgb8Pixel, SharedPixelBuffer};

const QUIET_ZONE: usize = 2;

/// Render a QR payload into a crisp 1-px-per-module `slint::Image`.
///
/// Uses `EcLevel::L` for dense payloads (such as animated UR fountain parts) so
/// QR version stays low and camera scanning stays reliable on Passport Prime.
pub fn render_qr_image(payload: &[u8]) -> Option<Image> {
    if payload.is_empty() {
        return None;
    }
    let code = QrCode::with_error_correction_level(payload, EcLevel::L)
        .or_else(|_| QrCode::new(payload))
        .ok()?;
    let width = code.width();
    let total = width.checked_add(QUIET_ZONE * 2)?;
    let total_u32 = u32::try_from(total).ok()?;

    let dark = Rgb8Pixel::new(12, 18, 34);
    let light = Rgb8Pixel::new(255, 255, 255);
    let mut buf = SharedPixelBuffer::<Rgb8Pixel>::new(total_u32, total_u32);
    let pixels = buf.make_mut_slice();
    pixels.fill(light);

    for my in 0..width {
        let row_start = (my + QUIET_ZONE) * total;
        for mx in 0..width {
            if matches!(code[(mx, my)], QrColor::Dark) {
                pixels[row_start + mx + QUIET_ZONE] = dark;
            }
        }
    }

    Some(Image::from_rgb8(buf))
}
