//! First-run onboarding (`UX-001`, `FR-001`, `PRIV-005`, `SEC-011`) and Account & Privacy view
//! (`T-081`, `UX-007`).

use std::path::Path;

use eframe::egui::{self, RichText, Sense, Ui, Vec2};

use crate::ui::components::{
    accent_section_card, card_header, icon_primary_button, icon_secondary_button, section_card,
    section_heading, status_badge, StatusTone, CARD_GAP,
};
use crate::ui::icons::{paint_brand_mark, Icon};
use crate::ui::state::{
    DesktopUiState, NavView, ONBOARDING_ENCRYPTION_DISCLOSURE, RETENTION_POLICY_SUMMARY,
};
use crate::ui::theme::{GttPalette, ThemeMode, UiPrefs};

/// Render the first-run onboarding screen (`UX-001`).
pub fn render_onboarding(ui: &mut Ui, p: GttPalette, state: &mut DesktopUiState, data_root: &Path) {
    ui.add_space(6.0);
    ui.horizontal(|ui| {
        let (r, _) = ui.allocate_exact_size(Vec2::splat(48.0), Sense::hover());
        if ui.is_rect_visible(r) {
            paint_brand_mark(ui.painter(), r, p);
        }
        ui.add_space(10.0);
        ui.vertical(|ui| {
            ui.label(
                RichText::new("Host multiplayer game servers without port forwarding")
                    .size(22.0)
                    .strong()
                    .color(p.text),
            );
            ui.add_space(3.0);
            ui.label(
                RichText::new(
                    "Run Minecraft: Java Edition, Terraria, tModLoader, or your own local server on this PC \
                     and share it with friends via Tailscale, Radmin VPN, or GTT Relays.",
                )
                .color(p.text_muted),
            );
        });
    });
    ui.add_space(16.0);

    accent_section_card(ui, p, p.info, |ui| {
        section_heading(ui, p, Icon::Lock, "Privacy & Encryption Disclosure", None);
        ui.add_space(8.0);
        ui.label(RichText::new(ONBOARDING_ENCRYPTION_DISCLOSURE).color(p.text));
    });

    ui.add_space(16.0);
    section_card(ui, p, |ui| {
        section_heading(ui, p, Icon::Sparkle, "Get Started", None);
        ui.add_space(8.0);
        ui.horizontal_wrapped(|ui| {
            if icon_primary_button(ui, p, Icon::Servers, "Open My Servers", true).clicked() {
                state.onboarding_completed = true;
                state.active_view = NavView::MyServers;
                let prefs = UiPrefs {
                    theme: state.theme_mode,
                    onboarding_completed: true,
                };
                let _ = prefs.save(data_root);
                state.push_toast("Host console ready", false);
            }
            if icon_secondary_button(
                ui,
                p,
                Icon::Overlay,
                "Configure Overlay Network (Tailscale / Radmin)",
                true,
            )
            .clicked()
            {
                state.onboarding_completed = true;
                state.active_view = NavView::OverlayNetwork;
                let prefs = UiPrefs {
                    theme: state.theme_mode,
                    onboarding_completed: true,
                };
                let _ = prefs.save(data_root);
                state.push_toast("Host console ready", false);
            }
        });
        ui.add_space(6.0);
        ui.label(
            RichText::new(
                "No administrator rights required. All managed server files stay inside your \
                 per-user %LOCALAPPDATA%\\GTT folder.",
            )
            .small()
            .color(p.text_muted),
        );
    });
}

/// Render the Account & Privacy settings view (`T-081`, `PRIV-005`, `UX-007`).
pub fn render_account_privacy(
    ui: &mut Ui,
    p: GttPalette,
    state: &mut DesktopUiState,
    data_root: &Path,
) {
    let panel_paired = state
        .agent_status
        .as_ref()
        .and_then(|v| v.get("paired"))
        .and_then(|b| b.as_bool())
        .unwrap_or(false);

    section_card(ui, p, |ui| {
        card_header(ui, p, Icon::ShieldUser, "Host Console Status", None, |ui| {
            if panel_paired {
                status_badge(ui, p, StatusTone::Ok, "Paired with Web Panel");
            } else {
                status_badge(ui, p, StatusTone::Neutral, "Local & Overlay Mode");
            }
        });
        ui.label(
            RichText::new(format!("Host computer: {}", state.account_display_name))
                .color(p.text_muted),
        );
        ui.add_space(10.0);
        ui.horizontal_wrapped(|ui| {
            if icon_primary_button(
                ui,
                p,
                Icon::WebPanel,
                if panel_paired {
                    "Manage Web Panel Pairing"
                } else {
                    "Pair with Web Panel"
                },
                true,
            )
            .clicked()
            {
                state.active_view = NavView::WebPanel;
            }
            if icon_secondary_button(ui, p, Icon::Sparkle, "View Welcome Guide", true).clicked() {
                state.active_view = NavView::Onboarding;
            }
        });
    });

    ui.add_space(CARD_GAP);
    section_card(ui, p, |ui| {
        section_heading(
            ui,
            p,
            match state.theme_mode {
                ThemeMode::Light => Icon::Sun,
                ThemeMode::Dark => Icon::Moon,
                ThemeMode::System => Icon::Monitor,
            },
            "Appearance & Accessibility",
            None,
        );
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            ui.label(RichText::new("Color Theme:").color(p.text));
            let previous = state.theme_mode;
            egui::ComboBox::from_id_salt("account_theme_combo")
                .selected_text(state.theme_mode.label())
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut state.theme_mode, ThemeMode::System, "System");
                    ui.selectable_value(&mut state.theme_mode, ThemeMode::Light, "Light");
                    ui.selectable_value(&mut state.theme_mode, ThemeMode::Dark, "Dark");
                });
            if state.theme_mode != previous {
                let prefs = UiPrefs {
                    theme: state.theme_mode,
                    onboarding_completed: state.onboarding_completed,
                };
                let _ = prefs.save(data_root);
                state.push_toast(format!("Theme set to {}", state.theme_mode.label()), false);
            }
        });
        ui.add_space(6.0);
        ui.label(
            RichText::new(
                "Light and dark palettes are verified for WCAG AA contrast across text, controls, and focus rings.",
            )
            .small()
            .color(p.text_muted),
        );
    });

    ui.add_space(CARD_GAP);
    section_card(ui, p, |ui| {
        section_heading(ui, p, Icon::Lock, "Data & Retention Policy", None);
        ui.label(RichText::new(RETENTION_POLICY_SUMMARY).color(p.text));
        ui.add_space(10.0);
        ui.separator();
        ui.add_space(8.0);
        ui.label(
            RichText::new(ONBOARDING_ENCRYPTION_DISCLOSURE)
                .small()
                .color(p.text_muted),
        );
    });

    ui.add_space(CARD_GAP);
    section_card(ui, p, |ui| {
        section_heading(ui, p, Icon::LogoMark, "Application Environment", None);
        ui.add_space(6.0);
        let ver = env!("CARGO_PKG_VERSION");
        let runtime_summary = if ver == "0.0.0" {
            "Native Windows Desktop Application · Standard User Mode (No Admin Required)".to_owned()
        } else {
            format!(
                "Version {ver} · Native Windows Desktop Application · Standard User Mode (No Admin Required)"
            )
        };
        ui.label(RichText::new(runtime_summary).color(p.text_muted));
        ui.label(
            RichText::new(format!("Per-user data folder: {}", data_root.display()))
                .monospace()
                .small()
                .color(p.text_muted),
        );
    });
}
