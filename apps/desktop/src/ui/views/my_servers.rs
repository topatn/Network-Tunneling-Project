//! Multi-server Hub and Per-Server Manager view (`ADR-024`, `ADR-025`, `ADR-026`).
//!
//! Supports creating, configuring, downloading/importing binaries, starting/stopping, exposing
//! over Tailscale/Radmin, syncing linked Terraria worlds, managing daily/manual backups,
//! editing categorized properties with presets, inspecting whitelists/banlists, and configuring
//! tModLoader mods and ModPacks for multiple host-local game servers simultaneously.

use eframe::egui::{self, RichText, ScrollArea, Ui, Vec2};

use crate::ui::commands::{
    mojang_download_cmd, parse_backup_summaries, parse_tmodloader_mods, resolve_mojang_version_url,
    server_backup_policy_cmd, server_banlist_cmd, server_set_eula_cmd, server_update_meta_cmd,
    terraria_copy_password_cmd, terraria_import_world_cmd, terraria_install_local_cmd,
    terraria_install_zip_cmd, terraria_world_sync_cmd, terraria_world_unlink_cmd,
    tmodloader_import_mod_cmd, tmodloader_import_modpack_cmd, tmodloader_install_zip_cmd,
    tmodloader_link_local_cmd, tmodloader_list_mods_cmd, tmodloader_remove_mod_cmd,
    tmodloader_resync_mods_cmd, tmodloader_toggle_mod_cmd,
};
use crate::ui::components::{
    accent_section_card, action_bar, card_divider_heading, card_header, chip_button, chip_row,
    copy_field, empty_state_card, form_grid, game_badge, grid_input_width, icon_danger_button,
    icon_primary_button, icon_secondary_button, info_callout, inline_empty_state, inline_form_row,
    list_row, list_row_split, managed_server_tone, row_input_width, section_card, section_heading,
    segmented_tabs, status_badge, sub_heading, sub_panel, terminal_panel, StatusTone, BUTTON_GAP_X,
    BUTTON_GAP_Y, CARD_GAP, INPUT_PORT_W, INPUT_SHORT_W, INPUT_STD_W, INPUT_WIDE_W,
};
use crate::ui::icons::Icon;
use crate::ui::state::{ConfirmDialogState, DesktopUiState, ServerDetailTab};
use crate::ui::theme::GttPalette;
use crate::ui::views::server_config_console::{
    render_minecraft_properties_editor, render_terraria_properties_editor,
};
use crate::ui::worker::{BridgeWorker, WorkerCommand};

fn json_str<'a>(val: &'a serde_json::Value, key: &str) -> &'a str {
    val.get(key).and_then(|v| v.as_str()).unwrap_or("")
}

fn json_u64(val: &serde_json::Value, key: &str) -> u64 {
    val.get(key).and_then(|v| v.as_u64()).unwrap_or(0)
}

fn json_bool(val: &serde_json::Value, key: &str) -> bool {
    val.get(key).and_then(|v| v.as_bool()).unwrap_or(false)
}

fn format_bytes(bytes: u64) -> String {
    if bytes >= 1024 * 1024 {
        format!("{:.1} MiB", bytes as f64 / (1024.0 * 1024.0))
    } else if bytes >= 1024 {
        format!("{:.1} KiB", bytes as f64 / 1024.0)
    } else {
        format!("{bytes} B")
    }
}

/// Render the `My Servers` hub or the selected per-server manager.
pub fn render_my_servers(
    ui: &mut Ui,
    p: GttPalette,
    state: &mut DesktopUiState,
    worker: &BridgeWorker,
) {
    if let Some(slug) = state.selected_server_slug.clone() {
        render_per_server_manager(ui, p, state, worker, &slug);
        return;
    }

    // Header actions
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing = Vec2::new(BUTTON_GAP_X, BUTTON_GAP_Y);
        if icon_primary_button(
            ui,
            p,
            if state.show_create_server_form {
                Icon::Error
            } else {
                Icon::Plus
            },
            if state.show_create_server_form {
                "Close Create Form"
            } else {
                "Create Local Server"
            },
            true,
        )
        .clicked()
        {
            state.show_create_server_form = !state.show_create_server_form;
        }
        if icon_secondary_button(ui, p, Icon::Refresh, "Refresh Servers", true).clicked() {
            state.busy_label = Some("Refreshing servers...".to_owned());
            worker.send(WorkerCommand::RefreshOverview);
        }
    });

    ui.add_space(CARD_GAP);

    if state.show_create_server_form {
        render_create_server_card(ui, p, state, worker);
        ui.add_space(CARD_GAP);
    }

    let filter = state.global_filter.trim().to_ascii_lowercase();
    let servers = state.servers.clone();

    if servers.is_empty() {
        if empty_state_card(
            ui,
            p,
            Icon::Servers,
            "No host-local servers configured yet",
            "Create a sandboxed Minecraft: Java Edition, Vanilla Terraria, or tModLoader server under %LOCALAPPDATA%\\GTT\\servers\\ with zero router port forwarding.",
            if state.show_create_server_form {
                None
            } else {
                Some("Create Your First Server")
            },
        ) {
            state.show_create_server_form = true;
        }
        return;
    }

    for srv in &servers {
        let slug = json_str(srv, "slug");
        let name = json_str(srv, "display_name");
        let profile = json_str(srv, "game_profile_id");
        let local_port = json_u64(srv, "local_port");
        let ts_port = json_u64(srv, "tailscale_port");
        let radmin_port = json_u64(srv, "radmin_port");
        let runtime_state = json_str(srv, "state");
        let version = srv
            .get("mc_version")
            .and_then(|v| v.as_str())
            .unwrap_or("Not installed");
        let installed_mods = json_u64(srv, "installed_mod_count");
        let enabled_mods = json_u64(srv, "enabled_mod_count");
        let backup_count = json_u64(srv, "backup_count");

        if !filter.is_empty()
            && !name.to_ascii_lowercase().contains(&filter)
            && !slug.to_ascii_lowercase().contains(&filter)
            && !profile.to_ascii_lowercase().contains(&filter)
        {
            continue;
        }

        let is_running = runtime_state.eq_ignore_ascii_case("Running")
            || runtime_state.eq_ignore_ascii_case("Starting");

        let tone = managed_server_tone(runtime_state);
        accent_section_card(ui, p, tone.color(p), |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = Vec2::new(10.0, 8.0);
                game_badge(ui, p, profile);
                ui.label(RichText::new(name).strong().size(16.5).color(p.text));
                status_badge(
                    ui,
                    p,
                    tone,
                    if runtime_state.is_empty() {
                        "Stopped"
                    } else {
                        runtime_state
                    },
                );
            });
            ui.add_space(6.0);
            let mut meta = format!("v{version} · {backup_count} backups");
            if profile == "tmodloader" {
                meta.push_str(&format!(" · {enabled_mods}/{installed_mods} mods enabled"));
            }
            ui.label(RichText::new(meta).small().color(p.text_muted));
            ui.add_space(4.0);
            ui.label(
                RichText::new(format!(
                    "Slug: {slug} · Loopback: 127.0.0.1:{local_port} · Tailscale :{ts_port} · Radmin :{radmin_port}"
                ))
                .monospace()
                .small()
                .color(p.text_muted),
            );
            action_bar(ui, |ui| {
                if icon_primary_button(ui, p, Icon::Sliders, "Manage", true).clicked() {
                    state.select_server(srv.clone());
                    load_server_detail(worker, slug);
                }
                if is_running {
                    if icon_danger_button(ui, p, Icon::Stop, "Stop", true).clicked() {
                        state.busy_label = Some(format!("Stopping {name}..."));
                        worker.send(WorkerCommand::InvokeJson {
                            tag: format!("server_stop:{slug}"),
                            method: "POST",
                            path: format!("/api/engine/servers/{slug}/stop"),
                            body: Some(serde_json::json!({})),
                        });
                    }
                } else if icon_secondary_button(ui, p, Icon::Play, "Start", true).clicked() {
                    state.busy_label = Some(format!("Starting {name}..."));
                    worker.send(WorkerCommand::InvokeJson {
                        tag: format!("server_start:{slug}"),
                        method: "POST",
                        path: format!("/api/engine/servers/{slug}/start"),
                        body: Some(serde_json::json!({})),
                    });
                }
                if icon_danger_button(ui, p, Icon::Trash, "Remove / Delete", !is_running).clicked()
                {
                    state.confirm_dialog = Some(ConfirmDialogState::DeleteLocalServer {
                        slug: slug.to_owned(),
                        display_name: name.to_owned(),
                        delete_files: false,
                    });
                }
            });
        });
        ui.add_space(CARD_GAP);
    }
}

fn render_create_server_card(
    ui: &mut Ui,
    p: GttPalette,
    state: &mut DesktopUiState,
    worker: &BridgeWorker,
) {
    section_card(ui, p, |ui| {
        section_heading(
            ui,
            p,
            Icon::Plus,
            "Create New Host-Local Server",
            Some("Creates an isolated server directory under %LOCALAPPDATA%\\GTT\\servers\\ bound strictly to 127.0.0.1."),
        );

        let prev_game = state.create_server.game_profile_id.clone();
        let std_w = grid_input_width(ui, INPUT_STD_W);
        let wide_w = grid_input_width(ui, INPUT_WIDE_W);

        form_grid("create_server_grid").show(ui, |ui| {
            ui.label(RichText::new("Server Name:").color(p.text));
            ui.add(
                egui::TextEdit::singleline(&mut state.create_server.display_name)
                    .hint_text("e.g. Weekend SMP or Calamity Co-op")
                    .desired_width(std_w),
            );
            ui.end_row();

            ui.label(RichText::new("Game:").color(p.text));
            egui::ComboBox::from_id_salt("create_server_game")
                .width(std_w)
                .selected_text(match state.create_server.game_profile_id.as_str() {
                    "terraria" => "Vanilla Terraria",
                    "tmodloader" => "tModLoader (Modded Terraria)",
                    _ => "Minecraft: Java Edition",
                })
                .show_ui(ui, |ui| {
                    ui.selectable_value(
                        &mut state.create_server.game_profile_id,
                        "minecraft-java".to_owned(),
                        "Minecraft: Java Edition",
                    );
                    ui.selectable_value(
                        &mut state.create_server.game_profile_id,
                        "terraria".to_owned(),
                        "Vanilla Terraria",
                    );
                    ui.selectable_value(
                        &mut state.create_server.game_profile_id,
                        "tmodloader".to_owned(),
                        "tModLoader (Modded Terraria)",
                    );
                });
            ui.end_row();

            if prev_game != state.create_server.game_profile_id {
                if state.create_server.game_profile_id == "minecraft-java" {
                    state.create_server.preset = "smp".to_owned();
                } else {
                    state.create_server.preset = "classic-coop".to_owned();
                }
            }

            ui.label(RichText::new("Loopback Port (optional):").color(p.text));
            ui.add(
                egui::TextEdit::singleline(&mut state.create_server.local_port)
                    .hint_text("Auto-assign")
                    .desired_width(INPUT_SHORT_W),
            );
            ui.end_row();

            ui.label(RichText::new("Tailscale / Radmin Ports (opt):").color(p.text));
            inline_form_row(ui, |ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut state.create_server.tailscale_port)
                        .hint_text("Tailscale (auto)")
                        .desired_width(134.0),
                );
                ui.add(
                    egui::TextEdit::singleline(&mut state.create_server.radmin_port)
                        .hint_text("Radmin (auto)")
                        .desired_width(134.0),
                );
            });
            ui.end_row();

            ui.label(RichText::new("Max Players (optional):").color(p.text));
            ui.add(
                egui::TextEdit::singleline(&mut state.create_server.max_players)
                    .hint_text("Default for game/preset")
                    .desired_width(INPUT_SHORT_W),
            );
            ui.end_row();

            if state.create_server.game_profile_id == "minecraft-java" {
                ui.label(RichText::new("JVM Memory (MiB):").color(p.text));
                ui.add(
                    egui::TextEdit::singleline(&mut state.create_server.memory_mb)
                        .desired_width(INPUT_PORT_W),
                );
                ui.end_row();

                ui.label(RichText::new("Preset:").color(p.text));
                egui::ComboBox::from_id_salt("create_mc_preset")
                    .width(INPUT_STD_W)
                    .selected_text(&state.create_server.preset)
                    .show_ui(ui, |ui| {
                        ui.selectable_value(
                            &mut state.create_server.preset,
                            "smp".to_owned(),
                            "smp (Survival Multiplayer)",
                        );
                        ui.selectable_value(
                            &mut state.create_server.preset,
                            "creative".to_owned(),
                            "creative",
                        );
                        ui.selectable_value(
                            &mut state.create_server.preset,
                            "hardcore".to_owned(),
                            "hardcore",
                        );
                        ui.selectable_value(
                            &mut state.create_server.preset,
                            "defaults".to_owned(),
                            "defaults",
                        );
                    });
                ui.end_row();
            } else {
                ui.label(RichText::new("Preset:").color(p.text));
                egui::ComboBox::from_id_salt("create_terraria_preset")
                    .width(INPUT_STD_W)
                    .selected_text(&state.create_server.preset)
                    .show_ui(ui, |ui| {
                        ui.selectable_value(
                            &mut state.create_server.preset,
                            "classic-coop".to_owned(),
                            "classic-coop (Classic, Medium)",
                        );
                        ui.selectable_value(
                            &mut state.create_server.preset,
                            "expert-coop".to_owned(),
                            "expert-coop (Expert, Large)",
                        );
                        ui.selectable_value(
                            &mut state.create_server.preset,
                            "master".to_owned(),
                            "master (Master Challenge)",
                        );
                        ui.selectable_value(
                            &mut state.create_server.preset,
                            "journey".to_owned(),
                            "journey (Journey Sandbox)",
                        );
                    });
                ui.end_row();

                ui.label(RichText::new("World Name:").color(p.text));
                ui.add(
                    egui::TextEdit::singleline(&mut state.create_server.world_name)
                        .desired_width(INPUT_STD_W),
                );
                ui.end_row();

                ui.label(RichText::new("World Size:").color(p.text));
                egui::ComboBox::from_id_salt("create_terraria_size")
                    .width(INPUT_SHORT_W)
                    .selected_text(&state.create_server.world_size)
                    .show_ui(ui, |ui| {
                        ui.selectable_value(
                            &mut state.create_server.world_size,
                            "small".to_owned(),
                            "small",
                        );
                        ui.selectable_value(
                            &mut state.create_server.world_size,
                            "medium".to_owned(),
                            "medium",
                        );
                        ui.selectable_value(
                            &mut state.create_server.world_size,
                            "large".to_owned(),
                            "large",
                        );
                    });
                ui.end_row();

                ui.label(RichText::new("World Seed (optional):").color(p.text));
                ui.add(
                    egui::TextEdit::singleline(&mut state.create_server.seed)
                        .desired_width(INPUT_STD_W),
                );
                ui.end_row();

                if state.create_server.game_profile_id == "tmodloader" {
                    ui.label(RichText::new("Local tModLoader Dir (opt):").color(p.text));
                    ui.add(
                        egui::TextEdit::singleline(&mut state.create_server.tmodloader_dir)
                            .hint_text("Optional Steam tModLoader path")
                            .desired_width(wide_w),
                    );
                    ui.end_row();
                }
            }
        });

        action_bar(ui, |ui| {
            if icon_primary_button(
                ui,
                p,
                Icon::Plus,
                "Create Server",
                !state.create_server.display_name.trim().is_empty(),
            )
            .clicked()
            {
                let mut body = serde_json::json!({
                    "display_name": state.create_server.display_name.trim(),
                    "game_profile_id": state.create_server.game_profile_id,
                    "preset": state.create_server.preset,
                });
                if let Some(obj) = body.as_object_mut() {
                    if let Ok(port) = state.create_server.local_port.trim().parse::<u16>() {
                        obj.insert("local_port".to_owned(), serde_json::json!(port));
                    }
                    if let Ok(port) = state.create_server.tailscale_port.trim().parse::<u16>() {
                        obj.insert("tailscale_port".to_owned(), serde_json::json!(port));
                    }
                    if let Ok(port) = state.create_server.radmin_port.trim().parse::<u16>() {
                        obj.insert("radmin_port".to_owned(), serde_json::json!(port));
                    }
                    if let Ok(mp) = state.create_server.max_players.trim().parse::<u16>() {
                        obj.insert("max_players".to_owned(), serde_json::json!(mp));
                    }
                    if state.create_server.game_profile_id == "minecraft-java" {
                        if let Ok(mem) = state.create_server.memory_mb.trim().parse::<u32>() {
                            obj.insert("memory_mb".to_owned(), serde_json::json!(mem));
                        }
                    } else {
                        if !state.create_server.world_name.trim().is_empty() {
                            obj.insert(
                                "world_name".to_owned(),
                                serde_json::json!(state.create_server.world_name.trim()),
                            );
                        }
                        obj.insert(
                            "world_size".to_owned(),
                            serde_json::json!(state.create_server.world_size),
                        );
                        if !state.create_server.seed.trim().is_empty() {
                            obj.insert(
                                "seed".to_owned(),
                                serde_json::json!(state.create_server.seed.trim()),
                            );
                        }
                        if state.create_server.game_profile_id == "tmodloader"
                            && !state.create_server.tmodloader_dir.trim().is_empty()
                        {
                            obj.insert(
                                "tmodloader_install_dir".to_owned(),
                                serde_json::json!(state.create_server.tmodloader_dir.trim()),
                            );
                        }
                    }
                }
                state.busy_label = Some("Creating local server...".to_owned());
                worker.send(WorkerCommand::InvokeJson {
                    tag: "server_create".to_owned(),
                    method: "POST",
                    path: "/api/engine/servers".to_owned(),
                    body: Some(body),
                });
            }
        });
    });
}

fn load_server_detail(worker: &BridgeWorker, slug: &str) {
    worker.send(WorkerCommand::InvokeJson {
        tag: format!("server_detail:{slug}"),
        method: "GET",
        path: format!("/api/engine/servers/{slug}"),
        body: None,
    });
    worker.send(WorkerCommand::InvokeJson {
        tag: format!("server_settings:{slug}"),
        method: "GET",
        path: format!("/api/engine/servers/{slug}/settings"),
        body: None,
    });
    worker.send(WorkerCommand::RefreshServerLive {
        slug: Some(slug.to_owned()),
    });
}

fn fetch_setup_sources(worker: &BridgeWorker, profile: &str) {
    if profile == "minecraft-java" {
        worker.send(WorkerCommand::InvokeJson {
            tag: "mojang_versions".to_owned(),
            method: "GET",
            path: "/api/engine/server/versions".to_owned(),
            body: None,
        });
    } else if profile == "terraria" {
        worker.send(WorkerCommand::InvokeJson {
            tag: "terraria_sources".to_owned(),
            method: "GET",
            path: "/api/engine/terraria/sources".to_owned(),
            body: None,
        });
        worker.send(WorkerCommand::InvokeJson {
            tag: "terraria_worlds".to_owned(),
            method: "GET",
            path: "/api/engine/terraria/worlds".to_owned(),
            body: None,
        });
    } else if profile == "tmodloader" {
        worker.send(WorkerCommand::InvokeJson {
            tag: "tmodloader_sources".to_owned(),
            method: "GET",
            path: "/api/engine/tmodloader/sources".to_owned(),
            body: None,
        });
        worker.send(WorkerCommand::InvokeJson {
            tag: "tmodloader_worlds".to_owned(),
            method: "GET",
            path: "/api/engine/tmodloader/worlds".to_owned(),
            body: None,
        });
    }
}

fn render_per_server_manager(
    ui: &mut Ui,
    p: GttPalette,
    state: &mut DesktopUiState,
    worker: &BridgeWorker,
    slug: &str,
) {
    let detail = state
        .selected_server_detail
        .clone()
        .or_else(|| {
            state
                .servers
                .iter()
                .find(|s| json_str(s, "slug") == slug)
                .cloned()
        })
        .unwrap_or_else(|| serde_json::json!({ "slug": slug, "display_name": slug }));

    let display_name = json_str(&detail, "display_name");
    let profile = json_str(&detail, "game_profile_id");
    let runtime_state = json_str(&detail, "state");
    let is_tmod = profile == "tmodloader";
    let is_terraria = profile == "terraria" || is_tmod;
    let is_running = runtime_state.eq_ignore_ascii_case("Running")
        || runtime_state.eq_ignore_ascii_case("Starting");

    // Breadcrumb header bar (split right-aligned Refresh on wide viewports, wraps cleanly on narrow)
    let mut go_back = false;
    let avail_w = ui.available_width();
    let name_w = ui
        .painter()
        .layout_no_wrap(
            display_name.to_owned(),
            egui::FontId::proportional(18.5),
            p.text,
        )
        .size()
        .x;
    if avail_w >= name_w + 540.0 {
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 12.0;
            if icon_secondary_button(ui, p, Icon::ArrowLeft, "All Servers", true).clicked() {
                state.selected_server_slug = None;
                state.selected_server_detail = None;
                go_back = true;
                return;
            }
            game_badge(ui, p, profile);
            ui.label(
                RichText::new(display_name)
                    .strong()
                    .size(18.5)
                    .color(p.text),
            );
            status_badge(
                ui,
                p,
                managed_server_tone(runtime_state),
                if runtime_state.is_empty() {
                    "Stopped"
                } else {
                    runtime_state
                },
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if icon_secondary_button(ui, p, Icon::Refresh, "Refresh", true).clicked() {
                    load_server_detail(worker, slug);
                }
            });
        });
    } else {
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing = Vec2::new(BUTTON_GAP_X, BUTTON_GAP_Y);
            if icon_secondary_button(ui, p, Icon::ArrowLeft, "All Servers", true).clicked() {
                state.selected_server_slug = None;
                state.selected_server_detail = None;
                go_back = true;
                return;
            }
            game_badge(ui, p, profile);
            ui.label(
                RichText::new(display_name)
                    .strong()
                    .size(18.5)
                    .color(p.text),
            );
            status_badge(
                ui,
                p,
                managed_server_tone(runtime_state),
                if runtime_state.is_empty() {
                    "Stopped"
                } else {
                    runtime_state
                },
            );
            if icon_secondary_button(ui, p, Icon::Refresh, "Refresh", true).clicked() {
                load_server_detail(worker, slug);
            }
        });
    }
    if go_back {
        return;
    }

    ui.add_space(14.0);

    // Segmented sub-tab strip with crisp icons
    let console_label = if is_terraria {
        "Console & Banlist"
    } else {
        "Console & Whitelist"
    };
    let mut tabs = vec![
        (ServerDetailTab::Overview, Icon::Servers, "Overview"),
        (ServerDetailTab::Setup, Icon::Download, "Setup & Binary"),
        (ServerDetailTab::Properties, Icon::Sliders, "Properties"),
        (ServerDetailTab::Console, Icon::Terminal, console_label),
        (ServerDetailTab::Backups, Icon::Backup, "Backups"),
    ];
    if is_tmod {
        tabs.push((ServerDetailTab::Mods, Icon::Puzzle, "Mods (tModLoader)"));
    }
    if let Some(tab) = segmented_tabs(ui, p, &mut state.server_detail_tab, &tabs) {
        match tab {
            ServerDetailTab::Setup => fetch_setup_sources(worker, profile),
            ServerDetailTab::Properties => {
                worker.send(WorkerCommand::InvokeJson {
                    tag: format!("server_settings:{slug}"),
                    method: "GET",
                    path: format!("/api/engine/servers/{slug}/settings"),
                    body: None,
                });
            }
            ServerDetailTab::Console => {
                worker.send(WorkerCommand::RefreshServerLive {
                    slug: Some(slug.to_owned()),
                });
                if is_terraria {
                    worker.send(server_banlist_cmd(slug));
                }
            }
            ServerDetailTab::Mods => {
                worker.send(tmodloader_list_mods_cmd(slug));
                worker.send(WorkerCommand::InvokeJson {
                    tag: "tmodloader_sources".to_owned(),
                    method: "GET",
                    path: "/api/engine/tmodloader/sources".to_owned(),
                    body: None,
                });
            }
            _ => {}
        }
    }

    ui.add_space(CARD_GAP);

    match state.server_detail_tab {
        ServerDetailTab::Overview => {
            render_overview_tab(ui, p, state, worker, slug, &detail, is_terraria, is_running);
        }
        ServerDetailTab::Setup => {
            render_setup_tab(ui, p, state, worker, slug, profile, is_tmod);
        }
        ServerDetailTab::Properties => {
            render_per_server_properties(ui, p, state, worker, slug, &detail, is_terraria);
        }
        ServerDetailTab::Console => {
            render_per_server_console(ui, p, state, worker, slug, is_terraria);
        }
        ServerDetailTab::Backups => {
            render_backups_tab(ui, p, state, worker, slug, &detail, is_running);
        }
        ServerDetailTab::Mods => {
            render_mods_tab(ui, p, state, worker, slug);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn render_overview_tab(
    ui: &mut Ui,
    p: GttPalette,
    state: &mut DesktopUiState,
    worker: &BridgeWorker,
    slug: &str,
    detail: &serde_json::Value,
    is_terraria: bool,
    is_running: bool,
) {
    let profile = json_str(detail, "game_profile_id");
    let local_port = json_u64(detail, "local_port");
    let ts_port = json_u64(detail, "tailscale_port");
    let radmin_port = json_u64(detail, "radmin_port");

    section_card(ui, p, |ui| {
        section_heading(
            ui,
            p,
            Icon::Servers,
            "Server Controls & Overlay Sharing",
            None,
        );
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing = Vec2::new(BUTTON_GAP_X, BUTTON_GAP_Y);
            if is_running {
                if icon_danger_button(ui, p, Icon::Stop, "Stop Server", true).clicked() {
                    state.busy_label = Some(format!("Stopping {slug}..."));
                    worker.send(WorkerCommand::InvokeJson {
                        tag: format!("server_stop:{slug}"),
                        method: "POST",
                        path: format!("/api/engine/servers/{slug}/stop"),
                        body: Some(serde_json::json!({})),
                    });
                }
            } else if icon_primary_button(ui, p, Icon::Play, "Start Server", true).clicked() {
                state.busy_label = Some(format!("Starting {slug}..."));
                worker.send(WorkerCommand::InvokeJson {
                    tag: format!("server_start:{slug}"),
                    method: "POST",
                    path: format!("/api/engine/servers/{slug}/start"),
                    body: Some(serde_json::json!({})),
                });
            }
            if icon_secondary_button(ui, p, Icon::Overlay, "Expose via Tailscale", true).clicked() {
                state.busy_label = Some("Starting Tailscale forwarder...".to_owned());
                worker.send(WorkerCommand::InvokeJson {
                    tag: format!("server_expose:{slug}"),
                    method: "POST",
                    path: format!("/api/engine/servers/{slug}/expose"),
                    body: Some(serde_json::json!({ "transport": "tailscale", "action": "start" })),
                });
            }
            if icon_secondary_button(ui, p, Icon::ShieldUser, "Expose via Radmin", true).clicked() {
                state.busy_label = Some("Starting Radmin forwarder...".to_owned());
                worker.send(WorkerCommand::InvokeJson {
                    tag: format!("server_expose:{slug}"),
                    method: "POST",
                    path: format!("/api/engine/servers/{slug}/expose"),
                    body: Some(serde_json::json!({ "transport": "radmin", "action": "start" })),
                });
            }
            if icon_danger_button(ui, p, Icon::Stop, "Stop Overlay Forwarding", true).clicked() {
                worker.send(WorkerCommand::InvokeJson {
                    tag: format!("server_expose_stop:{slug}"),
                    method: "POST",
                    path: format!("/api/engine/servers/{slug}/expose"),
                    body: Some(serde_json::json!({ "transport": "both", "action": "stop" })),
                });
            }
        });
        ui.add_space(10.0);
        let host_addr = format!("127.0.0.1:{local_port}");
        if copy_field(ui, p, "Host Local Join Address:", &host_addr) {
            state.push_toast("Copied local join address", false);
        }

        if let Some(exp) = state.server_manage.last_expose_result.clone() {
            if let Some(eps) = exp.get("tailscale_endpoints").and_then(|v| v.as_array()) {
                for ep in eps {
                    let addr = json_str(ep, "address");
                    let dns = json_str(ep, "magic_dns");
                    if !addr.is_empty() {
                        ui.add_space(4.0);
                        if copy_field(ui, p, "Live Tailscale Address:", addr) {
                            state.push_toast("Copied Tailscale address", false);
                        }
                    }
                    if !dns.is_empty() {
                        ui.add_space(4.0);
                        if copy_field(ui, p, "Live MagicDNS Address:", dns) {
                            state.push_toast("Copied MagicDNS address", false);
                        }
                    }
                }
            }
            if let Some(eps) = exp.get("radmin_endpoints").and_then(|v| v.as_array()) {
                for ep in eps {
                    let addr = json_str(ep, "address");
                    if !addr.is_empty() {
                        ui.add_space(4.0);
                        if copy_field(ui, p, "Live Radmin Address:", addr) {
                            state.push_toast("Copied Radmin address", false);
                        }
                    }
                }
            }
        }

        ui.add_space(4.0);
        ui.label(
            RichText::new(format!(
                "Profile: {profile} · Tailscale Port: {ts_port} · Radmin Port: {radmin_port} · Loopback-only host binding enforced"
            ))
            .small()
            .color(p.text_muted),
        );
    });

    // Two-way linked world sync for Terraria / tModLoader
    if is_terraria {
        let linked_path = detail
            .get("linked_world_path")
            .and_then(|v| v.as_str())
            .map(str::to_owned);
        let sync_enabled = json_bool(detail, "linked_world_sync");
        let last_sync = detail
            .get("last_world_sync_at")
            .and_then(|v| v.as_str())
            .unwrap_or("Never");
        ui.add_space(CARD_GAP);
        section_card(ui, p, |ui| {
            card_header(
                ui,
                p,
                Icon::Sync,
                "Linked PC World Two-Way Sync (Host-Local Only)",
                None,
                |ui| {
                    status_badge(
                        ui,
                        p,
                        if linked_path.is_some() && sync_enabled {
                            StatusTone::Ok
                        } else {
                            StatusTone::Neutral
                        },
                        if linked_path.is_some() && sync_enabled {
                            "Linked & Syncing"
                        } else {
                            "Not Linked"
                        },
                    );
                },
            );
            if let Some(path) = linked_path {
                list_row(ui, p, |ui| {
                    ui.label(
                        RichText::new(format!("External .wld: {path}"))
                            .monospace()
                            .small()
                            .color(p.text),
                    );
                    ui.label(
                        RichText::new(format!("Last synced (epoch): {last_sync}"))
                            .small()
                            .color(p.text_muted),
                    );
                });
                action_bar(ui, |ui| {
                    if icon_primary_button(
                        ui,
                        p,
                        Icon::Sync,
                        "Sync Auto (Newest Wins)",
                        !is_running,
                    )
                    .clicked()
                    {
                        state.busy_label = Some("Syncing linked world...".to_owned());
                        worker.send(terraria_world_sync_cmd(slug, "auto"));
                    }
                    if icon_secondary_button(
                        ui,
                        p,
                        Icon::Download,
                        "Pull from PC Save",
                        !is_running,
                    )
                    .clicked()
                    {
                        state.busy_label = Some("Pulling world from PC...".to_owned());
                        worker.send(terraria_world_sync_cmd(slug, "pull"));
                    }
                    if icon_secondary_button(ui, p, Icon::Upload, "Push to PC Save", !is_running)
                        .clicked()
                    {
                        state.busy_label = Some("Pushing world to PC...".to_owned());
                        worker.send(terraria_world_sync_cmd(slug, "push"));
                    }
                    if icon_danger_button(ui, p, Icon::Trash, "Unlink World", true).clicked() {
                        worker.send(terraria_world_unlink_cmd(slug));
                    }
                });
            } else {
                info_callout(
                    ui,
                    p,
                    StatusTone::Info,
                    Icon::Info,
                    "Import an existing local .wld save in 'Setup & Binary' to enable safe atomic two-way world sync.",
                );
            }
        });
    }

    // Editable Server Metadata (`POST /meta`)
    ui.add_space(CARD_GAP);
    section_card(ui, p, |ui| {
        egui::CollapsingHeader::new(
            RichText::new("Edit Server Metadata (Name, Ports, Memory)")
                .strong()
                .size(15.0)
                .color(p.text),
        )
        .id_salt(format!("meta_edit_{slug}"))
        .default_open(false)
        .show(ui, |ui| {
            ui.add_space(8.0);
            form_grid(format!("meta_grid_{slug}")).show(ui, |ui| {
                ui.label(RichText::new("Display Name:").color(p.text));
                ui.add(
                    egui::TextEdit::singleline(&mut state.server_manage.meta_display_name)
                        .desired_width(INPUT_STD_W),
                );
                ui.end_row();
                ui.label(RichText::new("Loopback Port (when stopped):").color(p.text));
                ui.add(
                    egui::TextEdit::singleline(&mut state.server_manage.meta_local_port)
                        .desired_width(INPUT_PORT_W),
                );
                ui.end_row();
                ui.label(RichText::new("Tailscale Listen Port:").color(p.text));
                ui.add(
                    egui::TextEdit::singleline(&mut state.server_manage.meta_tailscale_port)
                        .desired_width(INPUT_PORT_W),
                );
                ui.end_row();
                ui.label(RichText::new("Radmin Listen Port:").color(p.text));
                ui.add(
                    egui::TextEdit::singleline(&mut state.server_manage.meta_radmin_port)
                        .desired_width(INPUT_PORT_W),
                );
                ui.end_row();
                if !is_terraria {
                    ui.label(RichText::new("JVM Memory (MiB):").color(p.text));
                    ui.add(
                        egui::TextEdit::singleline(&mut state.server_manage.meta_memory_mb)
                            .desired_width(INPUT_PORT_W),
                    );
                    ui.end_row();
                }
            });
            action_bar(ui, |ui| {
                if icon_primary_button(ui, p, Icon::Save, "Save Server Metadata", true).clicked() {
                    let mut map = serde_json::Map::new();
                    let name_trim = state.server_manage.meta_display_name.trim();
                    if !name_trim.is_empty() {
                        map.insert("display_name".to_owned(), serde_json::json!(name_trim));
                    }
                    if !is_running {
                        if let Ok(lp) = state.server_manage.meta_local_port.trim().parse::<u16>() {
                            map.insert("local_port".to_owned(), serde_json::json!(lp));
                        }
                    }
                    if let Ok(tp) = state
                        .server_manage
                        .meta_tailscale_port
                        .trim()
                        .parse::<u16>()
                    {
                        map.insert("tailscale_port".to_owned(), serde_json::json!(tp));
                    }
                    if let Ok(rp) = state.server_manage.meta_radmin_port.trim().parse::<u16>() {
                        map.insert("radmin_port".to_owned(), serde_json::json!(rp));
                    }
                    if !is_terraria {
                        if let Ok(mem) = state.server_manage.meta_memory_mb.trim().parse::<u32>() {
                            map.insert("memory_mb".to_owned(), serde_json::json!(mem));
                        }
                    }
                    state.busy_label = Some("Updating server metadata...".to_owned());
                    worker.send(server_update_meta_cmd(slug, serde_json::Value::Object(map)));
                }
            });
        });
    });
}

fn render_setup_tab(
    ui: &mut Ui,
    p: GttPalette,
    state: &mut DesktopUiState,
    worker: &BridgeWorker,
    slug: &str,
    profile: &str,
    is_tmod: bool,
) {
    section_card(ui, p, |ui| {
        card_header(
            ui,
            p,
            Icon::Download,
            &format!("Binary & World Setup ({profile})"),
            None,
            |ui| {
                if icon_secondary_button(
                    ui,
                    p,
                    Icon::Refresh,
                    "Scan Local Sources & Releases",
                    true,
                )
                .clicked()
                {
                    state.busy_label =
                        Some("Scanning local installs, worlds & releases...".to_owned());
                    fetch_setup_sources(worker, profile);
                }
            },
        );

        if profile == "minecraft-java" {
            let eula_changed = ui
                .checkbox(
                    &mut state.managed_draft.eula_accepted,
                    "I accept the official Minecraft EULA (https://aka.ms/MinecraftEULA)",
                )
                .changed();
            if eula_changed {
                worker.send(server_set_eula_cmd(slug, state.managed_draft.eula_accepted));
            }
            ui.add_space(8.0);
            inline_form_row(ui, |ui| {
                ui.label(RichText::new("Minecraft Version:").color(p.text));
                ui.add(
                    egui::TextEdit::singleline(&mut state.managed_draft.selected_mojang_version)
                        .hint_text("e.g. 1.21.4")
                        .desired_width(INPUT_SHORT_W),
                );
                if icon_primary_button(
                    ui,
                    p,
                    Icon::Download,
                    "Download & Verify (SHA-1)",
                    state.managed_draft.eula_accepted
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
                        worker.send(server_set_eula_cmd(slug, true));
                        worker.send(mojang_download_cmd(Some(slug), &ver, &url));
                    } else {
                        state.error_banner = Some(
                            "Click 'Scan Local Sources & Releases' first and pick an official Mojang version."
                                .to_owned(),
                        );
                    }
                }
            });
            if !state.managed_draft.mojang_versions.is_empty() {
                ui.add_space(10.0);
                sub_heading(ui, p, "Recent Official Mojang Releases");
                chip_row(ui, |ui| {
                    for v in state.managed_draft.mojang_versions.iter().take(16) {
                        let id = json_str(v, "id");
                        let url = json_str(v, "url");
                        let is_sel = state.managed_draft.selected_mojang_version == id;
                        if !id.is_empty() && chip_button(ui, p, id, is_sel).clicked() {
                            state.managed_draft.selected_mojang_version = id.to_owned();
                            state.managed_draft.selected_mojang_version_url = url.to_owned();
                        }
                    }
                });
            }
            return;
        }

        // Terraria or tModLoader setup
        if is_tmod {
            // System .NET 8+ status
            let req_major = state
                .tmodloader_sources
                .as_ref()
                .map(|s| json_u64(s, "required_dotnet_major"))
                .filter(|&m| m > 0)
                .unwrap_or(8);
            let sys_dotnet = state
                .tmodloader_sources
                .as_ref()
                .and_then(|s| s.get("system_dotnet"))
                .filter(|v| !v.is_null())
                .cloned();
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new(format!(".NET {req_major}+ Runtime:"))
                        .strong()
                        .color(p.text),
                );
                if let Some(dn) = sys_dotnet {
                    let major = json_u64(&dn, "major");
                    let path = json_str(&dn, "path");
                    status_badge(
                        ui,
                        p,
                        if major >= req_major {
                            StatusTone::Ok
                        } else {
                            StatusTone::Warn
                        },
                        &format!(".NET {major} ({path})"),
                    );
                } else {
                    status_badge(
                        ui,
                        p,
                        StatusTone::Neutral,
                        "Will use tModLoader bundled dotnet (or scan sources)",
                    );
                }
            });
            ui.add_space(8.0);

            // Auto-detected local tModLoader installs
            let installs = state
                .tmodloader_sources
                .as_ref()
                .and_then(|s| s.get("local_installs"))
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();
            if !installs.is_empty() {
                sub_heading(
                    ui,
                    p,
                    "Detected Local / Steam tModLoader Installs (Read-Only Link)",
                );
                for inst in installs {
                    let dir = json_str(&inst, "install_dir");
                    let src = json_str(&inst, "source_label");
                    let ver = inst
                        .get("tmodloader_version")
                        .and_then(|v| v.as_str())
                        .unwrap_or("unknown");
                    list_row_split(
                        ui,
                        p,
                        |ui| {
                            ui.label(
                                RichText::new(format!("[{src} · v{ver}] {dir}"))
                                    .monospace()
                                    .small()
                                    .color(p.text),
                            );
                        },
                        |ui| {
                            if icon_primary_button(ui, p, Icon::Link, "Link In-Place", true)
                                .clicked()
                            {
                                state.busy_label = Some("Linking local tModLoader...".to_owned());
                                worker.send(tmodloader_link_local_cmd(slug, dir));
                            }
                        },
                    );
                }
                ui.add_space(6.0);
            }

            // GitHub Release ZIP Download
            sub_panel(
                ui,
                p,
                format!("tmod_zip_{slug}"),
                "Option 2: Verified Official GitHub Release ZIP",
                false,
                |ui| {
                    let zip_wide_w = grid_input_width(ui, INPUT_WIDE_W);
                    form_grid(format!("tmod_zip_grid_{slug}")).show(ui, |ui| {
                        ui.label(RichText::new("Release Tag:").color(p.text));
                        ui.add(
                            egui::TextEdit::singleline(&mut state.server_manage.tmod_release_tag)
                                .hint_text("e.g. 2025.06.3.0")
                                .desired_width(INPUT_SHORT_W),
                        );
                        ui.end_row();
                        ui.label(RichText::new("Expected SHA-256:").color(p.text));
                        ui.add(
                            egui::TextEdit::singleline(&mut state.server_manage.tmod_zip_sha256)
                                .hint_text("64-char hex SHA-256 of tModLoader.zip")
                                .desired_width(zip_wide_w),
                        );
                        ui.end_row();
                    });
                    action_bar(ui, |ui| {
                        if icon_primary_button(
                            ui,
                            p,
                            Icon::Download,
                            "Download & Verify GitHub ZIP",
                            !state.server_manage.tmod_release_tag.trim().is_empty()
                                && state.server_manage.tmod_zip_sha256.trim().len() == 64,
                        )
                        .clicked()
                        {
                            let tag = state.server_manage.tmod_release_tag.trim().to_owned();
                            let sha = state.server_manage.tmod_zip_sha256.trim().to_owned();
                            state.busy_label = Some(format!("Downloading tModLoader v{tag}..."));
                            worker.send(tmodloader_install_zip_cmd(slug, &tag, &sha));
                        }
                    });
                },
            );
        } else {
            // Vanilla Terraria: auto-detected local Steam installs
            let installs = state
                .terraria_sources
                .as_ref()
                .and_then(|s| s.get("local_installs"))
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();
            if !installs.is_empty() {
                sub_heading(ui, p, "Detected Local / Steam TerrariaServer.exe");
                for inst in installs {
                    let path_str = inst.as_str().unwrap_or("");
                    if path_str.is_empty() {
                        continue;
                    }
                    list_row_split(
                        ui,
                        p,
                        |ui| {
                            ui.label(RichText::new(path_str).monospace().small().color(p.text));
                        },
                        |ui| {
                            if icon_primary_button(ui, p, Icon::Folder, "Import", true).clicked() {
                                state.busy_label =
                                    Some("Importing local TerrariaServer.exe...".to_owned());
                                worker.send(terraria_install_local_cmd(slug, path_str));
                            }
                        },
                    );
                }
                ui.add_space(6.0);
            }

            // Official terraria.org pinned ZIP downloads
            sub_heading(
                ui,
                p,
                "Official terraria.org Dedicated Server ZIP (SHA-256 Verified)",
            );
            let releases = state
                .terraria_sources
                .as_ref()
                .and_then(|s| s.get("releases"))
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();
            chip_row(ui, |ui| {
                if !releases.is_empty() {
                    for rel in &releases {
                        let label = json_str(rel, "version_label");
                        let digits = json_str(rel, "version_digits");
                        let selected = state.server_manage.terraria_zip_version == digits;
                        if chip_button(ui, p, &format!("v{label} ({digits})"), selected).clicked() {
                            state.server_manage.terraria_zip_version = digits.to_owned();
                            state.server_manage.terraria_zip_sha256.clear();
                        }
                    }
                } else {
                    for (lbl, dig) in [
                        ("v1.4.6.2 (1462)", "1462"),
                        ("v1.4.5.8 (1458)", "1458"),
                        ("v1.4.4.9 (1449)", "1449"),
                    ] {
                        let selected = state.server_manage.terraria_zip_version == dig;
                        if chip_button(ui, p, lbl, selected).clicked() {
                            state.server_manage.terraria_zip_version = dig.to_owned();
                            state.server_manage.terraria_zip_sha256.clear();
                        }
                    }
                }
            });
            ui.add_space(12.0);
            let zip_std_w = grid_input_width(ui, INPUT_STD_W);
            form_grid(format!("terraria_zip_grid_{slug}")).show(ui, |ui| {
                ui.label(RichText::new("Version Digits:").color(p.text));
                ui.add(
                    egui::TextEdit::singleline(&mut state.server_manage.terraria_zip_version)
                        .hint_text("e.g. 1462")
                        .desired_width(INPUT_PORT_W),
                );
                ui.end_row();
                ui.label(RichText::new("Custom SHA-256 (unpinned):").color(p.text));
                ui.add(
                    egui::TextEdit::singleline(&mut state.server_manage.terraria_zip_sha256)
                        .hint_text("Leave blank for pinned release")
                        .desired_width(zip_std_w),
                );
                ui.end_row();
            });
            action_bar(ui, |ui| {
                if icon_primary_button(
                    ui,
                    p,
                    Icon::Download,
                    "Download Official ZIP",
                    !state.server_manage.terraria_zip_version.trim().is_empty(),
                )
                .clicked()
                {
                    let digits = state.server_manage.terraria_zip_version.trim().to_owned();
                    let sha = state.server_manage.terraria_zip_sha256.trim().to_owned();
                    let sha_opt = if sha.is_empty() {
                        None
                    } else {
                        Some(sha.as_str())
                    };
                    state.busy_label = Some(format!("Downloading terraria-server-{digits}.zip..."));
                    worker.send(terraria_install_zip_cmd(slug, &digits, sha_opt));
                }
            });
        }

        // Manual binary / world path fallback
        card_divider_heading(ui, p, "Manual Local Binary or .wld World Import");
        let manual_w = grid_input_width(ui, INPUT_WIDE_W);
        form_grid(format!("manual_import_grid_{slug}")).show(ui, |ui| {
            ui.label(RichText::new("Local Path:").color(p.text));
            ui.add(
                egui::TextEdit::singleline(&mut state.import_path_input)
                    .hint_text(if is_tmod {
                        "Path to tModLoader install folder or .wld world file"
                    } else {
                        "Path to TerrariaServer.exe or .wld world file"
                    })
                    .desired_width(manual_w),
            );
            ui.end_row();
        });
        action_bar(ui, |ui| {
            if icon_secondary_button(
                ui,
                p,
                Icon::Folder,
                if is_tmod {
                    "Link Local Dir"
                } else {
                    "Import TerrariaServer.exe"
                },
                !state.import_path_input.trim().is_empty(),
            )
            .clicked()
            {
                let path_str = state.import_path_input.trim().to_owned();
                state.busy_label = Some("Importing server binary...".to_owned());
                if is_tmod {
                    worker.send(tmodloader_link_local_cmd(slug, &path_str));
                } else {
                    worker.send(terraria_install_local_cmd(slug, &path_str));
                }
            }
            if icon_secondary_button(
                ui,
                p,
                Icon::Link,
                "Import & Link .wld World",
                !state.import_path_input.trim().is_empty(),
            )
            .clicked()
            {
                let path_str = state.import_path_input.trim().to_owned();
                state.busy_label = Some("Importing world file...".to_owned());
                worker.send(terraria_import_world_cmd(slug, &path_str));
            }
        });

        // Auto-detected local worlds (.wld)
        let detected_worlds = if is_tmod {
            state.tmodloader_worlds.clone()
        } else {
            state.terraria_worlds.clone()
        };
        ui.add_space(10.0);
        sub_heading(
            ui,
            p,
            "Auto-Detected Local PC Worlds (.wld — 1-Click Import & Two-Way Sync)",
        );
        if detected_worlds.is_empty() {
            inline_empty_state(
                ui,
                p,
                Icon::Folder,
                "No local .wld worlds scanned yet. Click 'Scan Local Sources & Releases' above.",
            );
        } else {
            ScrollArea::vertical()
                .id_salt(format!("detected_worlds_{slug}"))
                .max_height(280.0)
                .auto_shrink([false, true])
                .show(ui, |ui| {
                    for w in &detected_worlds {
                        let wname = json_str(w, "world_name");
                        let wpath = json_str(w, "wld_path");
                        let src = json_str(w, "source_label");
                        let sz = format_bytes(json_u64(w, "size_bytes"));
                        list_row_split(
                            ui,
                            p,
                            |ui| {
                                ui.label(RichText::new(wname).strong().color(p.text));
                                ui.label(
                                    RichText::new(format!("{sz} · {src}"))
                                        .small()
                                        .color(p.text_muted),
                                );
                            },
                            |ui| {
                                if icon_secondary_button(
                                    ui,
                                    p,
                                    Icon::Link,
                                    "Import & Link",
                                    !wpath.is_empty(),
                                )
                                .clicked()
                                {
                                    state.busy_label = Some(format!("Importing {wname}..."));
                                    worker.send(terraria_import_world_cmd(slug, wpath));
                                }
                            },
                        );
                    }
                });
        }
    });
}

fn render_per_server_properties(
    ui: &mut Ui,
    p: GttPalette,
    state: &mut DesktopUiState,
    worker: &BridgeWorker,
    slug: &str,
    detail: &serde_json::Value,
    is_terraria: bool,
) {
    section_card(ui, p, |ui| {
        let heading = if is_terraria {
            "Terraria serverconfig.txt"
        } else {
            "Minecraft server.properties"
        };
        card_header(ui, p, Icon::Sliders, heading, None, |ui| {
            if icon_primary_button(ui, p, Icon::Save, "Save Settings", true).clicked() {
                let patch: serde_json::Map<String, serde_json::Value> = if is_terraria {
                    state
                        .terraria_properties
                        .iter()
                        .map(|(k, v)| (k.clone(), serde_json::Value::String(v.clone())))
                        .collect()
                } else {
                    state
                        .mc_properties
                        .iter()
                        .map(|(k, v)| (k.clone(), serde_json::Value::String(v.clone())))
                        .collect()
                };
                state.busy_label = Some("Saving server settings...".to_owned());
                worker.send(WorkerCommand::InvokeJson {
                    tag: format!("server_settings_save:{slug}"),
                    method: "POST",
                    path: format!("/api/engine/servers/{slug}/settings"),
                    body: Some(serde_json::Value::Object(patch)),
                });
            }
            if icon_secondary_button(ui, p, Icon::Refresh, "Reload Settings", true).clicked() {
                worker.send(WorkerCommand::InvokeJson {
                    tag: format!("server_settings:{slug}"),
                    method: "GET",
                    path: format!("/api/engine/servers/{slug}/settings"),
                    body: None,
                });
            }
            if is_terraria {
                status_badge(ui, p, StatusTone::Ok, "UPnP Disabled (upnp=0)");
            } else {
                status_badge(ui, p, StatusTone::Ok, "Loopback Only");
            }
        });

        let filter = state.global_filter.clone();
        if is_terraria {
            if state.terraria_properties.is_empty() {
                inline_empty_state(
                    ui,
                    p,
                    Icon::Sliders,
                    "Click 'Reload Settings' to load serverconfig.txt from disk.",
                );
            } else {
                render_terraria_properties_editor(
                    ui,
                    p,
                    &format!("srv_terraria_props_{slug}"),
                    &mut state.terraria_properties,
                    &filter,
                );
            }

            // Terraria Join Password (Encrypted Vault Only)
            ui.add_space(10.0);
            ui.separator();
            ui.add_space(8.0);
            let has_pw = json_bool(detail, "has_terraria_password");
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new(
                        "Join Password (Encrypted Vault Only · Never Stored in Plaintext):",
                    )
                    .strong()
                    .color(p.text),
                );
                status_badge(
                    ui,
                    p,
                    if has_pw {
                        StatusTone::Ok
                    } else {
                        StatusTone::Neutral
                    },
                    if has_pw {
                        "Password Set"
                    } else {
                        "No Password"
                    },
                );
            });
            ui.add_space(8.0);
            let pw_w = grid_input_width(ui, INPUT_STD_W);
            form_grid(format!("terraria_pw_grid_{slug}")).show(ui, |ui| {
                ui.label(RichText::new("New Join Password:").color(p.text));
                ui.add(
                    egui::TextEdit::singleline(&mut state.terraria_password_input)
                        .password(true)
                        .hint_text("Leave blank + Save to clear password")
                        .desired_width(pw_w),
                );
                ui.end_row();
            });
            action_bar(ui, |ui| {
                if icon_secondary_button(ui, p, Icon::Lock, "Save Password", true).clicked() {
                    let pw = state.terraria_password_input.clone();
                    state.terraria_password_input.clear();
                    state.server_manage.revealed_terraria_password = None;
                    worker.send(WorkerCommand::InvokeJson {
                        tag: format!("terraria_pw:{slug}"),
                        method: "POST",
                        path: format!("/api/engine/servers/{slug}/terraria/password"),
                        body: Some(serde_json::json!({ "password": pw })),
                    });
                }
                if icon_secondary_button(ui, p, Icon::Eye, "Reveal / Copy Password", has_pw)
                    .clicked()
                {
                    worker.send(terraria_copy_password_cmd(slug));
                }
            });
            if let Some(pw) = state.server_manage.revealed_terraria_password.clone() {
                ui.add_space(10.0);
                inline_form_row(ui, |ui| {
                    if copy_field(ui, p, "Vault Join Password:", &pw) {
                        state.push_toast("Copied Terraria join password", false);
                    }
                    if icon_secondary_button(ui, p, Icon::EyeOff, "Hide", true).clicked() {
                        state.server_manage.revealed_terraria_password = None;
                    }
                });
            }
        } else if state.mc_properties.is_empty() {
            inline_empty_state(
                ui,
                p,
                Icon::Sliders,
                "Click 'Reload Settings' to load server.properties from disk.",
            );
        } else {
            render_minecraft_properties_editor(
                ui,
                p,
                &format!("srv_mc_props_{slug}"),
                &mut state.mc_properties,
                &filter,
            );
        }
    });
}

fn render_per_server_console(
    ui: &mut Ui,
    p: GttPalette,
    state: &mut DesktopUiState,
    worker: &BridgeWorker,
    slug: &str,
    is_terraria: bool,
) {
    // Per-server Whitelist (Minecraft) OR Redacted Banlist (Terraria / tModLoader)
    if is_terraria {
        section_card(ui, p, |ui| {
            card_header(
                ui,
                p,
                Icon::ShieldUser,
                "Redacted Banlist (banlist.txt)",
                None,
                |ui| {
                    if icon_secondary_button(ui, p, Icon::Refresh, "Refresh Banlist", true)
                        .clicked()
                    {
                        worker.send(server_banlist_cmd(slug));
                    }
                },
            );
            if state.server_banlist.is_empty() {
                inline_empty_state(ui, p, Icon::ShieldUser, "No entries in banlist.txt.");
            } else {
                for entry in &state.server_banlist {
                    let lbl = json_str(entry, "label");
                    let red = json_str(entry, "redacted_entry");
                    list_row(ui, p, |ui| {
                        ui.label(
                            RichText::new(if lbl.is_empty() {
                                red.to_owned()
                            } else {
                                format!("{lbl} — {red}")
                            })
                            .monospace()
                            .small()
                            .color(p.text),
                        );
                    });
                }
            }
        });
    } else {
        section_card(ui, p, |ui| {
            card_header(
                ui,
                p,
                Icon::ShieldUser,
                "Server Whitelist (whitelist.json)",
                None,
                |ui| {
                    if icon_secondary_button(ui, p, Icon::Refresh, "Refresh Whitelist", true)
                        .clicked()
                    {
                        worker.send(WorkerCommand::RefreshServerLive {
                            slug: Some(slug.to_owned()),
                        });
                    }
                },
            );
            inline_form_row(ui, |ui| {
                ui.label(RichText::new("Username:").color(p.text));
                ui.add(
                    egui::TextEdit::singleline(&mut state.whitelist_username_input)
                        .hint_text("Minecraft username")
                        .desired_width(INPUT_STD_W),
                );
                if icon_primary_button(
                    ui,
                    p,
                    Icon::Plus,
                    "Add to Whitelist",
                    !state.whitelist_username_input.trim().is_empty(),
                )
                .clicked()
                {
                    let name = state.whitelist_username_input.trim().to_owned();
                    state.whitelist_username_input.clear();
                    worker.send(WorkerCommand::InvokeJson {
                        tag: format!("server_console:{slug}"),
                        method: "POST",
                        path: format!("/api/engine/servers/{slug}/console"),
                        body: Some(
                            serde_json::json!({ "command": format!("whitelist add {name}") }),
                        ),
                    });
                }
            });
            ui.add_space(8.0);
            if state.whitelist_entries.is_empty() {
                inline_empty_state(ui, p, Icon::ShieldUser, "No whitelisted players yet.");
            } else {
                for entry in state.whitelist_entries.clone() {
                    let name = entry
                        .get("name")
                        .and_then(|v| v.as_str())
                        .or_else(|| entry.as_str())
                        .unwrap_or("");
                    if name.is_empty() {
                        continue;
                    }
                    list_row_split(
                        ui,
                        p,
                        |ui| {
                            ui.label(RichText::new(name).monospace().strong().color(p.text));
                        },
                        |ui| {
                            if icon_danger_button(ui, p, Icon::Trash, "Remove", true).clicked() {
                                worker.send(WorkerCommand::InvokeJson {
                                    tag: format!("server_console:{slug}"),
                                    method: "POST",
                                    path: format!("/api/engine/servers/{slug}/console"),
                                    body: Some(serde_json::json!({
                                        "command": format!("whitelist remove {name}")
                                    })),
                                });
                            }
                        },
                    );
                }
            }
        });
    }

    ui.add_space(CARD_GAP);
    section_card(ui, p, |ui| {
        card_header(ui, p, Icon::Terminal, "Live Redacted Console", None, |ui| {
            if icon_secondary_button(ui, p, Icon::Refresh, "Refresh Logs", true).clicked() {
                worker.send(WorkerCommand::RefreshServerLive {
                    slug: Some(slug.to_owned()),
                });
            }
        });
        if is_terraria {
            chip_row(ui, |ui| {
                ui.label(RichText::new("Quick Commands:").small().color(p.text_muted));
                for cmd in ["playing", "save", "dawn", "noon", "dusk", "midnight"] {
                    if chip_button(ui, p, cmd, false).clicked() {
                        worker.send(WorkerCommand::InvokeJson {
                            tag: format!("server_console:{slug}"),
                            method: "POST",
                            path: format!("/api/engine/servers/{slug}/console"),
                            body: Some(serde_json::json!({ "command": cmd })),
                        });
                    }
                }
            });
            ui.add_space(8.0);
        }
        terminal_panel(
            ui,
            p,
            &format!("console_scroll_{slug}"),
            &state.console_logs,
            "No log lines captured yet. Start the server to view output.",
            260.0,
        );
        ui.add_space(12.0);
        let cmd_w = row_input_width(ui, 178.0, 560.0);
        inline_form_row(ui, |ui| {
            let hint = if is_terraria {
                "Type a Terraria command (e.g. playing, save, say hello, kick <player>)"
            } else {
                "Type a Minecraft command (e.g. list, say hello, save-all, op <player>)"
            };
            let input_resp = ui.add(
                egui::TextEdit::singleline(&mut state.console_command_input)
                    .hint_text(hint)
                    .desired_width(cmd_w),
            );
            let submit = icon_primary_button(
                ui,
                p,
                Icon::Play,
                "Send Command",
                !state.console_command_input.trim().is_empty(),
            )
            .clicked()
                || (input_resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)));
            if submit && !state.console_command_input.trim().is_empty() {
                let cmd = state.console_command_input.trim().to_owned();
                state.console_command_input.clear();
                worker.send(WorkerCommand::InvokeJson {
                    tag: format!("server_console:{slug}"),
                    method: "POST",
                    path: format!("/api/engine/servers/{slug}/console"),
                    body: Some(serde_json::json!({ "command": cmd })),
                });
            }
        });
    });
}

fn render_backups_tab(
    ui: &mut Ui,
    p: GttPalette,
    state: &mut DesktopUiState,
    worker: &BridgeWorker,
    slug: &str,
    detail: &serde_json::Value,
    is_running: bool,
) {
    // Daily Backup Policy card
    let last_daily = detail
        .get("last_daily_backup_date")
        .and_then(|v| v.as_str())
        .unwrap_or("Never");
    section_card(ui, p, |ui| {
        section_heading(ui, p, Icon::Backup, "Automatic Daily Backup Policy", None);
        form_grid(format!("daily_backup_grid_{slug}")).show(ui, |ui| {
            ui.label(RichText::new("Schedule:").color(p.text));
            ui.checkbox(
                &mut state.server_manage.daily_backup_enabled,
                "Enable automatic daily world backups",
            );
            ui.end_row();
            ui.label(RichText::new("Retention (1-30 snapshots):").color(p.text));
            ui.add(
                egui::TextEdit::singleline(&mut state.server_manage.daily_backup_retention)
                    .desired_width(INPUT_PORT_W),
            );
            ui.end_row();
        });
        action_bar(ui, |ui| {
            if icon_primary_button(ui, p, Icon::Save, "Save Policy", true).clicked() {
                let ret: u16 = state
                    .server_manage
                    .daily_backup_retention
                    .trim()
                    .parse()
                    .unwrap_or(7)
                    .clamp(1, 30);
                state.server_manage.daily_backup_retention = ret.to_string();
                state.busy_label = Some("Saving daily backup policy...".to_owned());
                worker.send(server_backup_policy_cmd(
                    slug,
                    state.server_manage.daily_backup_enabled,
                    ret,
                ));
            }
        });
        ui.add_space(8.0);
        ui.label(
            RichText::new(format!(
                "Last daily backup date: {last_daily} · Manual backups are never pruned by daily retention."
            ))
            .small()
            .color(p.text_muted),
        );
    });

    ui.add_space(CARD_GAP);
    section_card(ui, p, |ui| {
        section_heading(ui, p, Icon::Backup, "Manual & Saved Backups", None);
        let lbl_w = grid_input_width(ui, INPUT_STD_W);
        form_grid(format!("manual_backup_grid_{slug}")).show(ui, |ui| {
            ui.label(RichText::new("Backup Label:").color(p.text));
            ui.add(
                egui::TextEdit::singleline(&mut state.managed_draft.backup_label)
                    .hint_text("Optional backup label")
                    .desired_width(lbl_w),
            );
            ui.end_row();
        });
        action_bar(ui, |ui| {
            if icon_primary_button(ui, p, Icon::Backup, "Create Backup Now", true).clicked() {
                state.busy_label = Some("Creating world backup...".to_owned());
                worker.send(WorkerCommand::InvokeJson {
                    tag: format!("server_backup:{slug}"),
                    method: "POST",
                    path: format!("/api/engine/servers/{slug}/backups"),
                    body: Some(serde_json::json!({
                        "label": state.managed_draft.backup_label.trim()
                    })),
                });
            }
            if icon_secondary_button(ui, p, Icon::Sync, "Run Daily Backup Now", true).clicked() {
                state.busy_label = Some("Running daily backup...".to_owned());
                worker.send(WorkerCommand::InvokeJson {
                    tag: format!("server_daily_backup:{slug}"),
                    method: "POST",
                    path: format!("/api/engine/servers/{slug}/backups/run-daily"),
                    body: Some(serde_json::json!({ "force": true })),
                });
            }
        });
        ui.add_space(12.0);
        let backups = parse_backup_summaries(detail);
        if backups.is_empty() {
            inline_empty_state(ui, p, Icon::Backup, "No backups created yet.");
        } else {
            for b in backups {
                list_row_split(
                    ui,
                    p,
                    |ui| {
                        ui.label(
                            RichText::new(format!("{} ({})", b.id, format_bytes(b.size_bytes)))
                                .monospace()
                                .color(p.text),
                        );
                    },
                    |ui| {
                        if icon_secondary_button(ui, p, Icon::Upload, "Restore", !is_running)
                            .clicked()
                        {
                            state.busy_label = Some(format!("Restoring {}...", b.id));
                            worker.send(WorkerCommand::InvokeJson {
                                tag: format!("server_restore:{slug}"),
                                method: "POST",
                                path: format!("/api/engine/servers/{slug}/backups/restore"),
                                body: Some(serde_json::json!({ "backup_id": b.id })),
                            });
                        }
                    },
                );
            }
        }
    });
}

fn render_mods_tab(
    ui: &mut Ui,
    p: GttPalette,
    state: &mut DesktopUiState,
    worker: &BridgeWorker,
    slug: &str,
) {
    // 1. Installed Mods + Resync card
    section_card(ui, p, |ui| {
        card_header(
            ui,
            p,
            Icon::Puzzle,
            "Installed Server Mods (tModLoader)",
            None,
            |ui| {
                if icon_secondary_button(ui, p, Icon::Refresh, "Refresh Installed & Workshop", true)
                    .clicked()
                {
                    worker.send(tmodloader_list_mods_cmd(slug));
                    worker.send(WorkerCommand::InvokeJson {
                        tag: "tmodloader_sources".to_owned(),
                        method: "GET",
                        path: "/api/engine/tmodloader/sources".to_owned(),
                        body: None,
                    });
                }
            },
        );
        inline_form_row(ui, |ui| {
            ui.checkbox(
                &mut state.server_manage.resync_reenable_disabled,
                "Re-enable disabled mods on resync",
            );
            if icon_secondary_button(
                ui,
                p,
                Icon::Sync,
                "Resync Compatible Builds from Steam/Local",
                true,
            )
            .clicked()
            {
                state.busy_label = Some("Resyncing tModLoader mods...".to_owned());
                worker.send(tmodloader_resync_mods_cmd(
                    slug,
                    state.server_manage.resync_reenable_disabled,
                ));
            }
        });
        ui.add_space(8.0);
        if let Some(mods_val) = &state.server_mods {
            let (installed, missing) = parse_tmodloader_mods(mods_val);
            if installed.is_empty() {
                inline_empty_state(
                    ui,
                    p,
                    Icon::Puzzle,
                    "No mods staged in this server's confined mods/ folder yet.",
                );
            } else {
                ScrollArea::vertical()
                    .id_salt(format!("installed_mods_{slug}"))
                    .max_height(300.0)
                    .auto_shrink([false, true])
                    .show(ui, |ui| {
                        for m in installed {
                            list_row_split(
                                ui,
                                p,
                                |ui| {
                                    status_badge(
                                        ui,
                                        p,
                                        if m.enabled {
                                            StatusTone::Ok
                                        } else {
                                            StatusTone::Neutral
                                        },
                                        if m.enabled { "Enabled" } else { "Disabled" },
                                    );
                                    ui.label(
                                        RichText::new(&m.mod_name)
                                            .monospace()
                                            .strong()
                                            .color(p.text),
                                    );
                                    let ver_txt = m
                                        .mod_version
                                        .as_deref()
                                        .map(|v| format!("v{v} · "))
                                        .unwrap_or_default();
                                    ui.label(
                                        RichText::new(format!(
                                            "{ver_txt}{}",
                                            format_bytes(m.size_bytes)
                                        ))
                                        .small()
                                        .color(p.text_muted),
                                    );
                                },
                                |ui| {
                                    if icon_danger_button(ui, p, Icon::Trash, "Remove", true)
                                        .clicked()
                                    {
                                        worker.send(tmodloader_remove_mod_cmd(slug, &m.mod_name));
                                    }
                                    if icon_secondary_button(
                                        ui,
                                        p,
                                        if m.enabled { Icon::Stop } else { Icon::Check },
                                        if m.enabled { "Disable" } else { "Enable" },
                                        true,
                                    )
                                    .clicked()
                                    {
                                        worker.send(tmodloader_toggle_mod_cmd(
                                            slug,
                                            &m.mod_name,
                                            !m.enabled,
                                        ));
                                    }
                                },
                            );
                        }
                    });
            }
            if !missing.is_empty() {
                ui.add_space(6.0);
                info_callout(
                    ui,
                    p,
                    StatusTone::Warn,
                    Icon::Warning,
                    &format!("Missing enabled mods: {}", missing.join(", ")),
                );
            }
        }
    });

    // 2. Auto-Detected & Manual ModPacks
    ui.add_space(CARD_GAP);
    section_card(ui, p, |ui| {
        section_heading(ui, p, Icon::Folder, "Import Local tModLoader ModPack", None);
        let modpacks = state
            .tmodloader_sources
            .as_ref()
            .and_then(|s| s.get("modpacks"))
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        if !modpacks.is_empty() {
            for mp in &modpacks {
                let name = json_str(mp, "name");
                let dir = json_str(mp, "pack_dir");
                let mod_cnt = mp
                    .get("enabled_mods")
                    .and_then(|v| v.as_array())
                    .map(|a| a.len())
                    .unwrap_or(0);
                let has_cfg = json_bool(mp, "has_mod_configs");
                list_row_split(
                    ui,
                    p,
                    |ui| {
                        ui.label(RichText::new(name).strong().color(p.text));
                        ui.label(
                            RichText::new(format!(
                                "{mod_cnt} enabled mods{}",
                                if has_cfg { " · +ModConfigs" } else { "" }
                            ))
                            .small()
                            .color(p.text_muted),
                        );
                    },
                    |ui| {
                        if icon_primary_button(
                            ui,
                            p,
                            Icon::Download,
                            "Import ModPack",
                            !dir.is_empty(),
                        )
                        .clicked()
                        {
                            state.busy_label = Some(format!("Importing ModPack '{name}'..."));
                            worker.send(tmodloader_import_modpack_cmd(slug, dir));
                        }
                    },
                );
            }
            ui.add_space(6.0);
        }
        let mp_wide_w = grid_input_width(ui, INPUT_WIDE_W);
        form_grid(format!("modpack_import_grid_{slug}")).show(ui, |ui| {
            ui.label(RichText::new("Manual ModPack Dir:").color(p.text));
            ui.add(
                egui::TextEdit::singleline(&mut state.server_manage.modpack_path_input)
                    .hint_text("Documents\\My Games\\Terraria\\tModLoader\\ModPacks\\<Pack>")
                    .desired_width(mp_wide_w),
            );
            ui.end_row();
        });
        action_bar(ui, |ui| {
            if icon_secondary_button(
                ui,
                p,
                Icon::Folder,
                "Import Pack Path",
                !state.server_manage.modpack_path_input.trim().is_empty(),
            )
            .clicked()
            {
                let path_str = state.server_manage.modpack_path_input.trim().to_owned();
                state.busy_label = Some("Importing ModPack...".to_owned());
                worker.send(tmodloader_import_modpack_cmd(slug, &path_str));
            }
        });
    });

    // 3. Auto-Detected Steam Workshop & Local .tmod files + manual .tmod import
    ui.add_space(CARD_GAP);
    section_card(ui, p, |ui| {
        section_heading(
            ui,
            p,
            Icon::Download,
            "Available Steam Workshop & Local .tmod Files",
            None,
        );
        let tmod_std_w = grid_input_width(ui, INPUT_STD_W);
        form_grid(format!("tmod_import_grid_{slug}")).show(ui, |ui| {
            ui.label(RichText::new("Manual .tmod Path:").color(p.text));
            ui.add(
                egui::TextEdit::singleline(&mut state.import_path_input)
                    .hint_text("Path to a .tmod file")
                    .desired_width(tmod_std_w),
            );
            ui.end_row();
        });
        action_bar(ui, |ui| {
            if icon_primary_button(
                ui,
                p,
                Icon::Download,
                "Import .tmod",
                !state.import_path_input.trim().is_empty(),
            )
            .clicked()
            {
                let path_str = state.import_path_input.trim().to_owned();
                worker.send(tmodloader_import_mod_cmd(slug, &path_str));
            }
        });
        ui.add_space(12.0);
        inline_form_row(ui, |ui| {
            ui.label(RichText::new("Filter Workshop / Local Mods:").color(p.text_muted));
            ui.add(
                egui::TextEdit::singleline(&mut state.server_manage.available_mods_filter)
                    .hint_text("Search mod name...")
                    .desired_width(INPUT_STD_W),
            );
        });
        ui.add_space(8.0);
        let available = state
            .tmodloader_sources
            .as_ref()
            .and_then(|s| s.get("available_mods"))
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        let mod_filter = state
            .server_manage
            .available_mods_filter
            .trim()
            .to_ascii_lowercase();
        if available.is_empty() {
            inline_empty_state(
                ui,
                p,
                Icon::Puzzle,
                "No Steam Workshop or local .tmod files detected.",
            );
        } else {
            ScrollArea::vertical()
                .id_salt(format!("available_mods_{slug}"))
                .max_height(300.0)
                .auto_shrink([false, true])
                .show(ui, |ui| {
                    let mut shown = 0usize;
                    for m in &available {
                        let name = json_str(m, "mod_name");
                        let tmod_path = json_str(m, "tmod_path");
                        let src = json_str(m, "source_label");
                        let sz = format_bytes(json_u64(m, "size_bytes"));
                        let ver = m
                            .get("mod_version")
                            .and_then(|v| v.as_str())
                            .map(|v| format!("v{v} · "))
                            .unwrap_or_default();
                        if !mod_filter.is_empty()
                            && !name.to_ascii_lowercase().contains(&mod_filter)
                        {
                            continue;
                        }
                        shown += 1;
                        if shown > 100 {
                            ui.label(
                                RichText::new(
                                    "Showing first 100 matches — narrow the filter to see more.",
                                )
                                .small()
                                .color(p.text_muted),
                            );
                            break;
                        }
                        list_row_split(
                            ui,
                            p,
                            |ui| {
                                ui.label(RichText::new(name).monospace().strong().color(p.text));
                                ui.label(
                                    RichText::new(format!("{ver}{sz} · {src}"))
                                        .small()
                                        .color(p.text_muted),
                                );
                            },
                            |ui| {
                                if icon_secondary_button(
                                    ui,
                                    p,
                                    Icon::Plus,
                                    "Import & Enable",
                                    !tmod_path.is_empty(),
                                )
                                .clicked()
                                {
                                    state.busy_label = Some(format!("Importing {name}..."));
                                    worker.send(tmodloader_import_mod_cmd(slug, tmod_path));
                                }
                            },
                        );
                    }
                });
        }
    });
}
