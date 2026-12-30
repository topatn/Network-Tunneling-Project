//! Native standalone desktop GUI module (`eframe`/`egui`) replacing HTML/WebView2
//! (`ADR-005` native amendment, `DESIGN.md`, `T-080`–`T-088`, `T-134`).

pub mod app;
pub mod commands;
pub mod components;
pub mod icons;
pub mod state;
pub mod theme;
pub mod views;
pub mod worker;

use std::sync::Arc;

use eframe::egui;

use crate::engine_bridge::EngineBridge;
use crate::ui::app::GttDesktopApp;

/// Generate a crisp anti-aliased 64×64 RGBA GTT tunnel emblem for the native desktop window.
pub fn build_app_icon() -> egui::IconData {
    const SIZE: usize = 64;
    let mut rgba = vec![0u8; SIZE * SIZE * 4];
    let half = (SIZE as f32) * 0.5;
    let tile_half = half - 3.0;
    let corner_r = 12.0_f32;

    for y in 0..SIZE {
        for x in 0..SIZE {
            let px = x as f32 + 0.5;
            let py = y as f32 + 0.5;
            // Signed distance to rounded square tile
            let qx = (px - half).abs() - (tile_half - corner_r);
            let qy = (py - half).abs() - (tile_half - corner_r);
            let sdf_tile = qx.max(0.0).hypot(qy.max(0.0)) + qx.max(qy).min(0.0) - corner_r;
            let tile_alpha = (0.5 - sdf_tile).clamp(0.0, 1.0);
            if tile_alpha <= 0.0 {
                continue;
            }

            // Background vertical subtle slate gradient + crisp border highlight
            let t = py / SIZE as f32;
            let bg_r = 24.0 + t * 14.0;
            let bg_g = 32.0 + t * 18.0;
            let bg_b = 52.0 + t * 24.0;

            // Tunnel arches centered horizontally
            let dx = px - half;
            let arch_cy = 34.0_f32;
            let dy = py - arch_cy;
            let radial = dx.hypot(dy);
            let leg_bottom = 50.0_f32;

            let dist_arch = |rad: f32, half_w: f32| -> f32 {
                let d_arc = if py <= arch_cy {
                    (radial - rad).abs()
                } else if py <= leg_bottom {
                    (dx.abs() - rad).abs()
                } else {
                    (dx.abs() - rad).hypot(py - leg_bottom)
                };
                (half_w - d_arc + 0.6).clamp(0.0, 1.0)
            };

            let outer_cov = dist_arch(18.0, 2.8);
            let inner_cov = dist_arch(10.5, 2.4);
            let dot_cov = (4.2 - dx.hypot(py - 43.0) + 0.6).clamp(0.0, 1.0);
            let rim_cov = (1.2 - (sdf_tile + 1.0).abs()).clamp(0.0, 1.0) * 0.35;

            let mut r = bg_r;
            let mut g = bg_g;
            let mut b = bg_b;

            // Subtle inner rim
            r += (138.0 - r) * rim_cov;
            g += (176.0 - g) * rim_cov;
            b += (255.0 - b) * rim_cov;

            // Accent arches (#8AB0FF) and emerald core node (#66D18C)
            let arch_cov = outer_cov.max(inner_cov);
            r += (138.0 - r) * arch_cov;
            g += (176.0 - g) * arch_cov;
            b += (255.0 - b) * arch_cov;

            r += (102.0 - r) * dot_cov;
            g += (209.0 - g) * dot_cov;
            b += (140.0 - b) * dot_cov;

            let idx = (y * SIZE + x) * 4;
            if let Some(slot) = rgba.get_mut(idx..idx + 4) {
                slot.copy_from_slice(&[
                    r.round().clamp(0.0, 255.0) as u8,
                    g.round().clamp(0.0, 255.0) as u8,
                    b.round().clamp(0.0, 255.0) as u8,
                    (tile_alpha * 255.0).round().clamp(0.0, 255.0) as u8,
                ]);
            }
        }
    }

    egui::IconData {
        rgba,
        width: SIZE as u32,
        height: SIZE as u32,
    }
}

/// Launch the standalone native desktop application window (zero HTML, zero browser, zero WebView2).
pub fn run_native_app(bridge: Arc<EngineBridge>) -> Result<(), String> {
    let viewport = egui::ViewportBuilder::default()
        .with_title("Game Tunnel Tooling (GTT)")
        .with_inner_size([1240.0, 820.0])
        .with_min_inner_size([720.0, 520.0])
        .with_icon(Arc::new(build_app_icon()));

    let options = eframe::NativeOptions {
        viewport,
        ..eframe::NativeOptions::default()
    };

    eframe::run_native(
        "Game Tunnel Tooling (GTT)",
        options,
        Box::new(move |_cc| Ok(Box::new(GttDesktopApp::new(Arc::clone(&bridge))))),
    )
    .map_err(|e| format!("failed to launch native desktop window: {e}"))
}
