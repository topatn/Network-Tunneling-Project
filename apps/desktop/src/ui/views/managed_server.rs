//! Managed Server Provisioning & Lifecycle View (`T-088`, `SRV-001`–`SRV-018`).
//!
//! Displays the separate 4th status indicator (never merged with Local Probe or Tunnel), enforces
//! explicit EULA confirmation (`SRV-015`), supports Mojang SHA-1 verified downloads and local
//! SHA-256 verification (`SRV-002`), world backup/restore (`SRV-008`), and active-tunnel update
//! confirmation (`DESIGN.md` §7).

use eframe::egui::{self, RichText, Ui};

use crate::ui::commands::{
    managed_backup_cmd, managed_provision_cmd, mojang_download_cmd, resolve_mojang_version_url,
};
use crate::ui::components::{
    chip_button, form_grid, icon_danger_button, icon_primary_button, icon_secondary_button,
    info_callout, managed_server_indicator_card, section_card, section_heading, sub_heading,
    StatusTone, CARD_GAP, INPUT_PORT_W, INPUT_SHORT_W, INPUT_STD_W, INPUT_WIDE_W,
};
use crate::ui::icons::Icon;
use crate::ui::state::{DesktopUiState, MINECRAFT_EULA_URL};
use crate::ui::theme::GttPalette;
use crate::ui::worker::{BridgeWorker, WorkerCommand};

/// Render the `Managed Server` view (`T-088`).
pub fn render_managed_server(
    ui: &mut Ui,
    p: GttPalette,
    state: &mut DesktopUiState,
    worker: &BridgeWorker,
) {
    let managed = state.status.as_ref().map(|s| &s.managed_server);
    let confirmed = state.status.as_ref().map(|s| &s.confirmed_presence);
    managed_server_indicator_card(ui, p, managed, confirmed);

    ui.add_space(CARD_GAP);
    section_card(ui, p, |ui| {
        section_heading(
            ui,
            p,
            Icon::ManagedBox,
            "Official Verified Provisioning",
            Some(
                "Downloads or verifies the official Minecraft: Java Edition server jar, generates \
                 least-exposure config (127.0.0.1 loopback, RCON/Query off by default, online-mode=true), \
                 and supervises the process inside %LOCALAPPDATA%\\GTT\\servers\\ with no admin rights.",
            ),
        );

        // Explicit EULA gate (SRV-015)
        ui.horizontal_wrapped(|ui| {
            ui.checkbox(
                &mut state.managed_draft.eula_accepted,
                "I have read and accept the official Minecraft End User License Agreement (EULA)",
            );
            ui.hyperlink_to("Read Minecraft EULA ↗", MINECRAFT_EULA_URL);
        });
        if !state.managed_draft.eula_accepted {
            ui.add_space(6.0);
            info_callout(
                ui,
                p,
                StatusTone::Warn,
                Icon::Warning,
                "EULA confirmation is required before provisioning.",
            );
        }

        ui.add_space(12.0);
        sub_heading(
            ui,
            p,
            "Option A: Download Official Release from Mojang (SHA-1 Verified)",
        );
        ui.horizontal_wrapped(|ui| {
            if icon_secondary_button(ui, p, Icon::Refresh, "Fetch Mojang Versions", true).clicked()
            {
                state.busy_label = Some("Fetching Mojang release manifest...".to_owned());
                worker.send(WorkerCommand::InvokeJson {
                    tag: "mojang_versions".to_owned(),
                    method: "GET",
                    path: "/api/engine/server/versions".to_owned(),
                    body: None,
                });
            }
            ui.add(
                egui::TextEdit::singleline(&mut state.managed_draft.selected_mojang_version)
                    .hint_text("Version ID (e.g. 1.21.4)")
                    .desired_width(INPUT_SHORT_W),
            );
            if icon_primary_button(
                ui,
                p,
                Icon::Download,
                "Download & Verify",
                state.can_provision_managed_server()
                    && !state
                        .managed_draft
                        .selected_mojang_version
                        .trim()
                        .is_empty(),
            )
            .clicked()
            {
                let ver = state
                    .managed_draft
                    .selected_mojang_version
                    .trim()
                    .to_owned();
                if let Some(url) = resolve_mojang_version_url(
                    &state.managed_draft.mojang_versions,
                    &ver,
                    &state.managed_draft.selected_mojang_version_url,
                ) {
                    state.busy_label = Some(format!("Downloading Minecraft {ver}..."));
                    worker.send(mojang_download_cmd(None, &ver, &url));
                } else {
                    state.error_banner = Some(
                        "Click 'Fetch Mojang Versions' and pick a release so its official verified URL is available."
                            .to_owned(),
                    );
                }
            }
        });

        if !state.managed_draft.mojang_versions.is_empty() {
            ui.add_space(8.0);
            ui.horizontal_wrapped(|ui| {
                for v in state.managed_draft.mojang_versions.iter().take(12) {
                    if let Some(id) = v.get("id").and_then(|s| s.as_str()) {
                        let url = v.get("url").and_then(|s| s.as_str()).unwrap_or("");
                        let sel = state.managed_draft.selected_mojang_version == id;
                        if chip_button(ui, p, id, sel).clicked() {
                            state.managed_draft.selected_mojang_version = id.to_owned();
                            state.managed_draft.selected_mojang_version_url = url.to_owned();
                        }
                    }
                }
            });
        }

        ui.add_space(12.0);
        ui.separator();
        ui.add_space(8.0);
        sub_heading(
            ui,
            p,
            "Option B: Provision from Local server.jar (SHA-256 Verified)",
        );
        form_grid("managed_provision_grid").show(ui, |ui| {
            ui.label(RichText::new("Local server.jar path:").color(p.text));
            ui.add(
                egui::TextEdit::singleline(&mut state.managed_draft.custom_jar_path)
                    .hint_text("Path to local server.jar")
                    .desired_width(INPUT_WIDE_W),
            );
            ui.end_row();
            ui.label(RichText::new("Expected SHA-256 (opt):").color(p.text));
            ui.add(
                egui::TextEdit::singleline(&mut state.managed_draft.expected_sha256)
                    .hint_text("64-character lowercase hex digest")
                    .desired_width(INPUT_WIDE_W),
            );
            ui.end_row();
        });
        ui.add_space(8.0);
        ui.horizontal_wrapped(|ui| {
            if icon_primary_button(
                ui,
                p,
                Icon::Check,
                "Verify & Provision Server",
                state.can_provision_managed_server(),
            )
            .clicked()
            {
                let jar = state.managed_draft.custom_jar_path.trim().to_owned();
                state.busy_label = Some("Verifying and provisioning server...".to_owned());
                worker.send(managed_provision_cmd(
                    "minecraft-java",
                    if jar.is_empty() { None } else { Some(&jar) },
                    true,
                ));
            }
            if icon_primary_button(ui, p, Icon::Play, "Start Managed Server", true).clicked() {
                state.busy_label = Some("Starting managed server...".to_owned());
                worker.send(WorkerCommand::InvokeJson {
                    tag: "managed_start".to_owned(),
                    method: "POST",
                    path: "/api/engine/server/start".to_owned(),
                    body: Some(serde_json::json!({ "profile_id": "minecraft-java" })),
                });
            }
            if icon_danger_button(ui, p, Icon::Stop, "Stop Managed Server", true).clicked() {
                state.busy_label = Some("Stopping managed server cleanly...".to_owned());
                worker.send(WorkerCommand::InvokeJson {
                    tag: "managed_stop".to_owned(),
                    method: "POST",
                    path: "/api/engine/server/stop".to_owned(),
                    body: Some(serde_json::json!({ "profile_id": "minecraft-java" })),
                });
            }
        });
    });

    ui.add_space(CARD_GAP);
    section_card(ui, p, |ui| {
        section_heading(ui, p, Icon::Backup, "World Backups & Updates", None);
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new("Backup label:").color(p.text));
            ui.add(
                egui::TextEdit::singleline(&mut state.managed_draft.backup_label)
                    .hint_text("Optional backup label")
                    .desired_width(INPUT_STD_W),
            );
            if icon_secondary_button(ui, p, Icon::Backup, "Create Backup", true).clicked() {
                let bid = state.managed_draft.backup_label.trim().to_owned();
                state.busy_label = Some("Backing up world...".to_owned());
                worker.send(managed_backup_cmd(
                    "minecraft-java",
                    if bid.is_empty() { None } else { Some(&bid) },
                ));
            }
            ui.add_space(12.0);
            ui.label(RichText::new("Update target:").color(p.text));
            ui.add(
                egui::TextEdit::singleline(&mut state.managed_draft.available_update_version)
                    .hint_text("Release version")
                    .desired_width(INPUT_PORT_W),
            );
            if icon_secondary_button(
                ui,
                p,
                Icon::Download,
                "Apply Server Update",
                !state
                    .managed_draft
                    .available_update_version
                    .trim()
                    .is_empty(),
            )
            .clicked()
            {
                let target = state
                    .managed_draft
                    .available_update_version
                    .trim()
                    .to_owned();
                if state.request_managed_server_update(target.clone()) {
                    if let Some(url) = resolve_mojang_version_url(
                        &state.managed_draft.mojang_versions,
                        &target,
                        &state.managed_draft.selected_mojang_version_url,
                    ) {
                        state.busy_label = Some(format!("Updating managed server to {target}..."));
                        worker.send(mojang_download_cmd(None, &target, &url));
                    } else {
                        state.error_banner = Some(
                            "Click 'Fetch Mojang Versions' first so the official verified update URL is available."
                                .to_owned(),
                        );
                    }
                }
            }
        });

        if !state.managed_draft.backup_ids.is_empty() {
            ui.add_space(8.0);
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new("Restore backup:").color(p.text_muted));
                for bid in state.managed_draft.backup_ids.clone() {
                    if icon_secondary_button(ui, p, Icon::Upload, &format!("Restore {bid}"), true)
                        .clicked()
                    {
                        state.busy_label = Some(format!("Restoring {bid}..."));
                        worker.send(WorkerCommand::InvokeJson {
                            tag: "managed_restore".to_owned(),
                            method: "POST",
                            path: "/api/engine/server/restore".to_owned(),
                            body: Some(serde_json::json!({
                                "profile_id": "minecraft-java",
                                "backup_id": bid,
                            })),
                        });
                    }
                }
            });
        }

        if let Some(m) = state.status.as_ref().map(|s| &s.managed_server) {
            if !m.last_log_excerpt.trim().is_empty() {
                ui.add_space(10.0);
                ui.collapsing("Latest Server Log Excerpt (Redacted)", |ui| {
                    ui.label(
                        RichText::new(&m.last_log_excerpt)
                            .monospace()
                            .small()
                            .color(p.text),
                    );
                });
            }
        }
    });
}
