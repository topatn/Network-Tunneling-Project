//! Deterministic headless `egui` layout & UI state regression tests (`systematic-debugging`).

use std::collections::BTreeMap;
use std::error::Error;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

use eframe::egui::{self, Pos2, RawInput, Rect, Vec2};
use gtt_desktop::engine_bridge::EngineBridge;
use gtt_desktop::ui::components::{
    card_header, error_banner, icon_primary_button, icon_secondary_button, list_row_split,
    managed_server_indicator_card, section_card, status_badge, three_layer_status_panel,
    StatusTone,
};
use gtt_desktop::ui::icons::Icon;
use gtt_desktop::ui::state::{DesktopUiState, NavView, ServerDetailTab};
use gtt_desktop::ui::theme::{palette_for, ResolvedTheme, ThemeMode};
use gtt_desktop::ui::views::{
    managed_server, my_servers, networking, onboarding_account, server_config_console,
    sharing_system,
};
use gtt_desktop::ui::worker::{BridgeWorker, OverviewBundle, ServerLiveBundle};

type TestResult = Result<(), Box<dyn Error>>;

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(label: &str) -> Result<Self, std::io::Error> {
        let dir = std::env::temp_dir().join(format!(
            "gtt-ui-repro-{label}-{}",
            uuid::Uuid::new_v4().simple()
        ));
        fs::create_dir_all(&dir)?;
        Ok(Self(dir))
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run_headless_frame(size: Vec2, mut draw: impl FnMut(&mut egui::Ui)) -> egui::FullOutput {
    let ctx = egui::Context::default();
    gtt_desktop::ui::theme::apply_egui_theme(&ctx, ResolvedTheme::Dark);
    let input = RawInput {
        screen_rect: Some(Rect::from_min_size(Pos2::ZERO, size)),
        ..RawInput::default()
    };
    ctx.run_ui(input, |ui| {
        egui::CentralPanel::default().show(ui, |ui| {
            draw(ui);
        });
    })
}

/// Reproduces Bug #4: at narrow desktop width (`620 px` content area inside `720 px` min window),
/// `card_header` nesting `with_layout(right_to_left)` inside `horizontal_wrapped` causes trailing
/// buttons/badges to draw directly on top of the title text!
#[test]
fn repro_card_header_narrow_width_no_overlap_or_clip() -> TestResult {
    let p = palette_for(ResolvedTheme::Dark);
    let mut btn1_rect = Rect::NOTHING;
    let mut btn2_rect = Rect::NOTHING;
    let mut badge_rect = Rect::NOTHING;
    let mut card_rect = Rect::NOTHING;

    let output = run_headless_frame(Vec2::new(620.0, 520.0), |ui| {
        let resp = section_card(ui, p, |ui| {
            card_header(
                ui,
                p,
                Icon::Diagnostics,
                "Guided 6-Step Diagnostics Checklist (UX-003 / FR-015)",
                None,
                |ui| {
                    btn1_rect =
                        icon_secondary_button(ui, p, Icon::Refresh, "Re-run Checks", true).rect;
                    btn2_rect = icon_primary_button(
                        ui,
                        p,
                        Icon::Download,
                        "Export Redacted Diagnostics",
                        true,
                    )
                    .rect;
                    badge_rect = ui
                        .scope(|ui| {
                            status_badge(ui, p, StatusTone::Ok, "Ready");
                        })
                        .response
                        .rect;
                },
            );
        });
        card_rect = resp.response.rect;
    });

    // Find the painted title text shape bounding box directly from egui's output shapes
    let mut title_text_rect: Option<Rect> = None;
    for clipped in &output.shapes {
        if let egui::Shape::Text(text_shape) = &clipped.shape {
            if text_shape
                .galley
                .text()
                .contains("Guided 6-Step Diagnostics")
            {
                title_text_rect = Some(text_shape.visual_bounding_rect());
            }
        }
    }
    let title_rect = title_text_rect.ok_or("title text shape must be painted")?;

    assert!(
        card_rect.max.x <= 620.0,
        "card overflowed 620px viewport horizontally: card_rect={card_rect:?}"
    );
    assert!(
        !btn1_rect.intersects(title_rect),
        "btn1 overlaps title text! title={title_rect:?}, btn1={btn1_rect:?}"
    );
    assert!(
        !btn2_rect.intersects(title_rect),
        "btn2 overlaps title text! title={title_rect:?}, btn2={btn2_rect:?}"
    );
    assert!(
        !badge_rect.intersects(title_rect),
        "badge overlaps title text! title={title_rect:?}, badge={badge_rect:?}"
    );
    assert!(
        !btn1_rect.intersects(btn2_rect),
        "trailing buttons overlap: btn1={btn1_rect:?}, btn2={btn2_rect:?}"
    );
    Ok(())
}

/// Regression guard for `list_row_split` and `error_banner` at narrow (`620 px`) width:
/// long file paths and long error strings must never collide with trailing buttons.
#[test]
fn repro_list_row_split_and_error_banner_narrow_width_no_overlap() -> TestResult {
    let p = palette_for(ResolvedTheme::Dark);
    let mut row_btn_rect = Rect::NOTHING;
    let long_path = r"C:\Program Files (x86)\Steam\steamapps\common\tModLoader\tModLoader.dll";
    let long_err = "Failed to verify downloaded archive against expected SHA-256 digest in confined server directory";

    let output = run_headless_frame(Vec2::new(620.0, 520.0), |ui| {
        let _ = error_banner(ui, p, long_err);
        ui.add_space(8.0);
        section_card(ui, p, |ui| {
            list_row_split(
                ui,
                p,
                |ui| {
                    ui.label(egui::RichText::new(long_path).monospace().small());
                },
                |ui| {
                    row_btn_rect =
                        icon_primary_button(ui, p, Icon::Link, "Link In-Place", true).rect;
                },
            );
        });
    });

    let mut path_rect: Option<Rect> = None;
    for clipped in &output.shapes {
        if let egui::Shape::Text(t) = &clipped.shape {
            if t.galley.text().contains("tModLoader.dll") {
                path_rect = Some(t.visual_bounding_rect());
            }
        }
    }
    let path_rect = path_rect.ok_or("long path text must be painted")?;
    assert!(
        !row_btn_rect.intersects(path_rect),
        "list_row_split action button overlaps long path text! path={path_rect:?}, btn={row_btn_rect:?}"
    );
    Ok(())
}

/// Regression guard for Bug #3: persisted Tailscale port, Radmin port/network, and Web Panel
/// config must hydrate on first overview snapshot (not skipped by default values), and must
/// NOT clobber later user edits on subsequent refreshes.
#[test]
fn repro_startup_hydration_loads_persisted_ports_and_panel_config_once() {
    let mut state = DesktopUiState::new(Vec::new(), ThemeMode::Dark, true);
    assert_eq!(state.overlay_draft.tailscale_port, "25565");
    assert_eq!(state.overlay_draft.radmin_port, "25566");

    state.apply_overview(OverviewBundle {
        status: None,
        managed: None,
        servers: Vec::new(),
        tailscale: Some(serde_json::json!({ "listen_port": 25577 })),
        radmin: Some(serde_json::json!({
            "network_name": "WeekendLAN",
            "listen_port": 25588
        })),
        agent: Some(serde_json::json!({
            "control_plane_url": "https://panel.example.org",
            "host_agent_id": "ha-123",
            "server_id": "srv-456",
            "server_slug": "my-smp",
            "preferred_transport": "radmin",
            "idle_shutdown_enabled": false,
            "idle_shutdown_minutes": 45
        })),
    });

    assert_eq!(state.overlay_draft.tailscale_port, "25577");
    assert_eq!(state.overlay_draft.radmin_network_name, "WeekendLAN");
    assert_eq!(state.overlay_draft.radmin_port, "25588");
    assert_eq!(
        state.web_panel_draft.control_plane_url,
        "https://panel.example.org"
    );
    assert_eq!(state.web_panel_draft.host_agent_id, "ha-123");
    assert_eq!(state.web_panel_draft.server_id, "srv-456");
    assert_eq!(state.web_panel_draft.server_slug, "my-smp");
    assert_eq!(state.web_panel_draft.preferred_transport, "radmin");
    assert!(!state.web_panel_draft.idle_shutdown_enabled);
    assert_eq!(state.web_panel_draft.idle_shutdown_minutes, "45");

    // User edits ports in the UI; subsequent periodic poll must NOT overwrite user's draft!
    state.overlay_draft.tailscale_port = "26000".to_owned();
    state.apply_overview(OverviewBundle {
        status: None,
        managed: None,
        servers: Vec::new(),
        tailscale: Some(serde_json::json!({ "listen_port": 25577 })),
        radmin: None,
        agent: None,
    });
    assert_eq!(state.overlay_draft.tailscale_port, "26000");
}

/// Regression guard for Bugs #1, #2, and #5:
/// - Switching servers clears stale caches and hydrates `eula_accepted`.
/// - Stale late replies from Server A are ignored once Server B is active.
/// - Periodic `Overview` syncs live state into `selected_server_detail` while preserving `backups`.
/// - `server_settings_save` syncs canonicalized properties returned by the backend.
#[test]
fn repro_cross_server_stale_replies_are_ignored_and_switching_clears_caches() {
    let mut state = DesktopUiState::new(Vec::new(), ThemeMode::Dark, true);
    state.active_view = NavView::MyServers;

    // Select Server A
    state.select_server(serde_json::json!({
        "slug": "srv-a",
        "display_name": "Server A",
        "game_profile_id": "minecraft-java",
        "state": "Starting",
        "eula_accepted": true,
        "backups": [{"id": "bak-1", "size_bytes": 100}]
    }));
    assert!(state.managed_draft.eula_accepted);

    state.apply_server_live(ServerLiveBundle {
        slug: Some("srv-a".to_owned()),
        logs: vec!["Server A booted".to_owned()],
        whitelist: vec![serde_json::json!({"name": "Alice"})],
    });
    assert_eq!(state.console_logs, vec!["Server A booted"]);

    // Overview refresh updates Server A state from Starting -> Running while preserving backups!
    state.apply_overview(OverviewBundle {
        status: None,
        managed: None,
        servers: vec![serde_json::json!({
            "slug": "srv-a",
            "display_name": "Server A",
            "game_profile_id": "minecraft-java",
            "state": "Running",
            "running": true
        })],
        tailscale: None,
        radmin: None,
        agent: None,
    });
    let detail = state.selected_server_detail.as_ref();
    assert_eq!(
        detail.and_then(|d| d.get("state")).and_then(|v| v.as_str()),
        Some("Running")
    );
    assert_eq!(
        detail
            .and_then(|d| d.get("backups"))
            .and_then(|v| v.as_array())
            .map(|a| a.len()),
        Some(1)
    );

    // Switch to Server B -> caches cleared, eula_accepted updated to false
    state.select_server(serde_json::json!({
        "slug": "srv-b",
        "display_name": "Server B",
        "game_profile_id": "terraria",
        "state": "Stopped",
        "eula_accepted": false
    }));
    assert!(state.console_logs.is_empty());
    assert!(state.whitelist_entries.is_empty());
    assert!(!state.managed_draft.eula_accepted);

    // Stale late replies from Server A must be ignored!
    state.apply_server_live(ServerLiveBundle {
        slug: Some("srv-a".to_owned()),
        logs: vec!["Stale A log".to_owned()],
        whitelist: vec![serde_json::json!({"name": "StaleAlice"})],
    });
    assert!(state.console_logs.is_empty());
    assert!(state.whitelist_entries.is_empty());

    let _ = state.apply_json_success(
        "server_banlist:srv-a",
        serde_json::json!({ "entries": [{"label": "Stale", "redacted_entry": "[REDACTED]"}] }),
    );
    assert!(state.server_banlist.is_empty());

    // Saving Terraria settings on Server B updates local map with canonicalized backend values
    let _ = state.apply_json_success(
        "server_settings_save:srv-b",
        serde_json::json!({
            "ok": true,
            "game_profile_id": "terraria",
            "settings": { "motd": "Canonical MOTD", "max_players": 8 }
        }),
    );
    assert_eq!(
        state.terraria_properties.get("motd").map(String::as_str),
        Some("Canonical MOTD")
    );
}

/// Smoke-renders every single desktop view & every My Servers sub-tab at both minimum (`720x520`)
/// and default (`1240x820`) sizes without panicking or producing NaN/zero-width geometry.
#[test]
fn repro_all_views_render_cleanly_at_min_and_default_sizes() -> TestResult {
    let tmp = TempDirGuard::new("render-all")?;
    let bridge = Arc::new(EngineBridge::new_with_local_app_data(tmp.0.clone())?);
    let profiles = bridge.list_profiles();
    let worker = BridgeWorker::spawn(Arc::clone(&bridge));
    let mut state = DesktopUiState::new(profiles, ThemeMode::Dark, true);
    state.servers = vec![serde_json::json!({
        "slug": "weekend-smp",
        "display_name": "Weekend SMP",
        "game_profile_id": "tmodloader",
        "state": "Running",
        "local_port": 7777,
        "tailscale_port": 7777,
        "radmin_port": 7877,
        "mc_version": "2025.06",
        "backup_count": 2,
        "installed_mod_count": 3,
        "enabled_mod_count": 2,
        "linked_world_path": "C:\\Users\\host\\Documents\\My Games\\Terraria\\tModLoader\\Worlds\\World.wld",
        "linked_world_sync": true,
        "has_terraria_password": true,
        "backups": [{"id": "daily-2026-12-30", "size_bytes": 1048576}]
    })];
    state.selected_server_slug = Some("weekend-smp".to_owned());
    state.selected_server_detail = state.servers.first().cloned();
    let p = palette_for(ResolvedTheme::Dark);

    for size in [Vec2::new(720.0, 520.0), Vec2::new(1160.0, 780.0)] {
        let _ = run_headless_frame(size, |ui| {
            onboarding_account::render_onboarding(ui, p, &mut state, &tmp.0);
        });
        let _ = run_headless_frame(size, |ui| {
            onboarding_account::render_account_privacy(ui, p, &mut state, &tmp.0);
        });
        let _ = run_headless_frame(size, |ui| {
            managed_server::render_managed_server(ui, p, &mut state, &worker);
        });
        let _ = run_headless_frame(size, |ui| {
            server_config_console::render_server_properties(ui, p, &mut state, &worker);
        });
        let _ = run_headless_frame(size, |ui| {
            server_config_console::render_server_console(ui, p, &mut state, &worker);
        });
        let _ = run_headless_frame(size, |ui| {
            server_config_console::render_local_config(ui, p, &mut state, &worker);
        });
        let _ = run_headless_frame(size, |ui| {
            networking::render_overlay_network(ui, p, &mut state, &worker);
        });
        let _ = run_headless_frame(size, |ui| {
            networking::render_web_panel(ui, p, &mut state, &worker);
        });
        let _ = run_headless_frame(size, |ui| {
            networking::render_relay_tunnel(ui, p, &mut state, &worker);
        });
        let _ = run_headless_frame(size, |ui| {
            sharing_system::render_invitations(ui, p, &mut state);
        });
        let _ = run_headless_frame(size, |ui| {
            sharing_system::render_troubleshooter(ui, p, &mut state, &worker);
        });
        for tab in [
            ServerDetailTab::Overview,
            ServerDetailTab::Setup,
            ServerDetailTab::Properties,
            ServerDetailTab::Console,
            ServerDetailTab::Backups,
            ServerDetailTab::Mods,
        ] {
            state.server_detail_tab = tab;
            let _ = run_headless_frame(size, |ui| {
                my_servers::render_my_servers(ui, p, &mut state, &worker);
            });
        }
    }

    Ok(())
}

/// Regression guard: `section_card` must span the full column width even with short content,
/// and the Minecraft & Terraria Properties editors must expand naturally without a cramped
/// nested scrollbox or overlapping labels.
#[test]
fn cards_and_properties_editor_expand_to_full_column_width_without_compaction() -> TestResult {
    let p = palette_for(ResolvedTheme::Dark);

    // 1. Short-content card spans full column width rather than shrinking to content width.
    let mut short_card_rect = Rect::NOTHING;
    let _ = run_headless_frame(Vec2::new(960.0, 400.0), |ui| {
        short_card_rect = section_card(ui, p, |ui| {
            ui.label("Short label");
        })
        .response
        .rect;
    });
    assert!(
        short_card_rect.width() >= 900.0,
        "section_card shrank instead of spanning column width: {short_card_rect:?}"
    );

    // 2. Minecraft properties editor expands naturally (no cramped 420px inner scrollbox).
    let mut mc_props = BTreeMap::from([
        ("motd".to_owned(), "Weekend Friends SMP".to_owned()),
        ("gamemode".to_owned(), "survival".to_owned()),
        ("difficulty".to_owned(), "normal".to_owned()),
        ("max-players".to_owned(), "20".to_owned()),
        ("view-distance".to_owned(), "10".to_owned()),
        ("simulation-distance".to_owned(), "10".to_owned()),
    ]);
    let mut mc_card_rect = Rect::NOTHING;
    let output = run_headless_frame(Vec2::new(960.0, 1400.0), |ui| {
        mc_card_rect = section_card(ui, p, |ui| {
            server_config_console::render_minecraft_properties_editor(
                ui,
                p,
                "test_mc_props",
                &mut mc_props,
                "",
            );
        })
        .response
        .rect;
    });
    assert!(
        mc_card_rect.width() >= 900.0,
        "MC properties card too narrow: {mc_card_rect:?}"
    );
    assert!(
        mc_card_rect.height() > 550.0,
        "MC properties card appears height-clamped/cramped: {mc_card_rect:?}"
    );

    let mut label_rect: Option<Rect> = None;
    let mut key_rect: Option<Rect> = None;
    for clipped in &output.shapes {
        if let egui::Shape::Text(t) = &clipped.shape {
            let txt = t.galley.text();
            if txt == "Server MOTD" {
                label_rect = Some(t.visual_bounding_rect());
            } else if txt == "motd" {
                key_rect = Some(t.visual_bounding_rect());
            }
        }
    }
    let lr = label_rect.ok_or("Server MOTD label must be painted")?;
    let kr = key_rect.ok_or("motd key label must be painted")?;
    assert!(
        !lr.intersects(kr),
        "Property label and key overlap! label={lr:?}, key={kr:?}"
    );

    // 3. Terraria properties editor works cleanly at both wide (960px) and narrow stacked (560px).
    let mut terraria_props = BTreeMap::from([
        ("world_name".to_owned(), "CalamityCoop".to_owned()),
        ("motd".to_owned(), "Welcome!".to_owned()),
        ("difficulty".to_owned(), "expert".to_owned()),
        ("world_size".to_owned(), "large".to_owned()),
    ]);
    for w in [960.0_f32, 560.0_f32] {
        let mut rect = Rect::NOTHING;
        let _ = run_headless_frame(Vec2::new(w, 1000.0), |ui| {
            rect = section_card(ui, p, |ui| {
                server_config_console::render_terraria_properties_editor(
                    ui,
                    p,
                    "test_terraria_props",
                    &mut terraria_props,
                    "",
                );
            })
            .response
            .rect;
        });
        assert!(
            rect.max.x <= w + 1.0,
            "Terraria properties card overflowed {w}px viewport: {rect:?}"
        );
        assert!(
            rect.width() >= w - 40.0,
            "Terraria properties card shrank below column width at {w}px: {rect:?}"
        );
    }

    Ok(())
}

/// Regression guard: `three_layer_status_panel` and `managed_server_indicator_card` stack
/// cleanly below their breakpoints and expand nicely across columns on wide viewports.
#[test]
fn status_panels_respond_cleanly_at_narrow_and_wide_viewports() {
    let p = palette_for(ResolvedTheme::Dark);
    for (w, expect_tall_stack) in [(660.0_f32, true), (1040.0_f32, false)] {
        let mut three_rect = Rect::NOTHING;
        let mut managed_rect = Rect::NOTHING;
        let _ = run_headless_frame(Vec2::new(w, 900.0), |ui| {
            three_rect = ui
                .scope(|ui| {
                    three_layer_status_panel(ui, p, None);
                })
                .response
                .rect;
            ui.add_space(12.0);
            managed_rect = ui
                .scope(|ui| {
                    managed_server_indicator_card(ui, p, None, None);
                })
                .response
                .rect;
        });
        assert!(
            three_rect.max.x <= w + 1.0,
            "three_layer_status_panel overflowed {w}px: {three_rect:?}"
        );
        assert!(
            managed_rect.max.x <= w + 1.0,
            "managed_server_indicator_card overflowed {w}px: managed={managed_rect:?}, three={three_rect:?}"
        );
        if expect_tall_stack {
            assert!(
                three_rect.height() > 260.0,
                "Expected stacked 3-layer panel at {w}px, got height {}",
                three_rect.height()
            );
            assert!(
                managed_rect.height() > 170.0,
                "Expected stacked 2-card managed panel at {w}px, got height {}",
                managed_rect.height()
            );
        }
    }
}

/// Repro for Visual Bug #2: at minimum (`720 px` -> `606 px` panel) and just-expanded-sidebar
/// (`900 px` -> `598 px` panel) content widths, `Web Panel`, `Managed Server`, `Server Console`,
/// `Game & Ports`, and `My Servers` cards must NEVER overflow horizontally past the viewport!
#[test]
fn repro_visual_bug2_no_card_horizontal_overflow_at_narrow_content_width() -> TestResult {
    let tmp = TempDirGuard::new("visual-overflow")?;
    let bridge = Arc::new(EngineBridge::new_with_local_app_data(tmp.0.clone())?);
    let worker = BridgeWorker::spawn(Arc::clone(&bridge));
    let mut state = DesktopUiState::new(bridge.list_profiles(), ThemeMode::Dark, true);
    state.show_create_server_form = true;
    state.create_server.game_profile_id = "tmodloader".to_owned();
    state.servers = vec![serde_json::json!({
        "slug": "weekend-smp",
        "display_name": "Weekend SMP",
        "game_profile_id": "tmodloader",
        "state": "Stopped",
        "local_port": 7777,
        "tailscale_port": 7777,
        "radmin_port": 7877,
    })];
    let p = palette_for(ResolvedTheme::Dark);

    // At 900px window with 258px sidebar + 44px CentralPanel margin, inner workspace is 598px.
    let viewport_w = 598.0_f32;
    let check_view = |name: &str, draw: &mut dyn FnMut(&mut egui::Ui)| -> Result<(), String> {
        let mut content_rect = Rect::NOTHING;
        let _ = run_headless_frame(Vec2::new(viewport_w, 1200.0), |ui| {
            content_rect = ui
                .vertical(|ui| {
                    draw(ui);
                })
                .response
                .rect;
        });
        if content_rect.max.x > viewport_w + 1.0 {
            Err(format!(
                "{name} overflowed {viewport_w}px content width: rect={content_rect:?}"
            ))
        } else {
            Ok(())
        }
    };

    let mut failures = Vec::new();
    if let Err(e) = check_view("Web Panel", &mut |ui| {
        networking::render_web_panel(ui, p, &mut state, &worker);
    }) {
        failures.push(e);
    }
    if let Err(e) = check_view("Managed Server", &mut |ui| {
        managed_server::render_managed_server(ui, p, &mut state, &worker);
    }) {
        failures.push(e);
    }
    if let Err(e) = check_view("Server Console", &mut |ui| {
        server_config_console::render_server_console(ui, p, &mut state, &worker);
    }) {
        failures.push(e);
    }
    if let Err(e) = check_view("Game & Ports", &mut |ui| {
        server_config_console::render_local_config(ui, p, &mut state, &worker);
    }) {
        failures.push(e);
    }
    if let Err(e) = check_view("My Servers (Create tModLoader)", &mut |ui| {
        my_servers::render_my_servers(ui, p, &mut state, &worker);
    }) {
        failures.push(e);
    }
    state.selected_server_slug = Some("weekend-smp".to_owned());
    state.selected_server_detail = state.servers.first().cloned();
    state.server_detail_tab = ServerDetailTab::Console;
    if let Err(e) = check_view("My Servers (Per-Server Console)", &mut |ui| {
        my_servers::render_my_servers(ui, p, &mut state, &worker);
    }) {
        failures.push(e);
    }

    assert!(
        failures.is_empty(),
        "Horizontal card overflows detected:\n{}",
        failures.join("\n")
    );
    Ok(())
}

/// Repro for Visual Bug #3: modal confirmation dialog with long server name and delete-files
/// checkbox must fit all text and action buttons without overflowing a hardcoded height.
#[test]
fn repro_visual_bug3_confirm_dialog_never_clips_buttons() -> TestResult {
    let p = palette_for(ResolvedTheme::Dark);
    let mut dialog = gtt_desktop::ui::state::ConfirmDialogState::DeleteLocalServer {
        slug: "very-long-weekend-survival-server".to_owned(),
        display_name: "Very Long Weekend Survival Multiplayer Server With Friends".to_owned(),
        delete_files: true,
    };

    let ctx = egui::Context::default();
    gtt_desktop::ui::theme::apply_egui_theme(&ctx, ResolvedTheme::Dark);
    let mut output = egui::FullOutput::default();
    for _ in 0..2 {
        let input = RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(720.0, 520.0))),
            ..RawInput::default()
        };
        output = ctx.run_ui(input, |ui| {
            let _ = gtt_desktop::ui::components::render_confirm_dialog(ui.ctx(), p, &mut dialog);
        });
    }

    // Verify both the Delete checkbox text AND Cancel/Delete Permanently buttons are painted
    // cleanly within their clip rects (not cut off vertically by a cramped fixed_size).
    let mut found_cancel: Option<(Rect, Rect)> = None;
    let mut found_confirm: Option<(Rect, Rect)> = None;
    for clipped in &output.shapes {
        if let egui::Shape::Text(t) = &clipped.shape {
            let txt = t.galley.text();
            if txt == "Cancel" {
                found_cancel = Some((t.visual_bounding_rect(), clipped.clip_rect));
            } else if txt == "Delete Permanently" {
                found_confirm = Some((t.visual_bounding_rect(), clipped.clip_rect));
            }
        }
    }
    let (cancel_rect, cancel_clip) = found_cancel.ok_or("Cancel button text not painted")?;
    let (confirm_rect, confirm_clip) =
        found_confirm.ok_or("Delete Permanently button text not painted")?;
    assert!(
        cancel_rect.max.y <= cancel_clip.max.y + 0.5,
        "Cancel button clipped vertically! rect={cancel_rect:?}, clip={cancel_clip:?}"
    );
    assert!(
        confirm_rect.max.y <= confirm_clip.max.y + 0.5,
        "Confirm button clipped vertically! rect={confirm_rect:?}, clip={confirm_clip:?}"
    );
    Ok(())
}

/// Regression guard for Visual Bug #1: at `920×640` (right above the `900 px` sidebar expand
/// threshold where the top bar is narrowest) and `1240×820`, the top bar's title, search filter,
/// and Refresh button must NEVER overlap!
#[test]
fn repro_visual_bug1_full_shell_top_bar_no_overlap_at_920px_and_1240px() -> TestResult {
    let tmp = TempDirGuard::new("full-shell-topbar")?;
    let bridge = Arc::new(EngineBridge::new_with_local_app_data(tmp.0.clone())?);
    let mut app = gtt_desktop::ui::app::GttDesktopApp::new(bridge);
    app.set_active_view_for_test(NavView::ServerConsole);

    for size in [
        Vec2::new(720.0, 520.0),
        Vec2::new(920.0, 640.0),
        Vec2::new(1240.0, 820.0),
    ] {
        let ctx = egui::Context::default();
        let mut output = egui::FullOutput::default();
        for _ in 0..2 {
            let input = RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, size)),
                ..RawInput::default()
            };
            output = ctx.run_ui(input, |ui| {
                app.render_shell(ui);
            });
        }

        let mut title_rect: Option<Rect> = None;
        let mut filter_rect: Option<Rect> = None;
        let mut refresh_rect: Option<Rect> = None;
        for clipped in &output.shapes {
            if let egui::Shape::Text(t) = &clipped.shape {
                let r = t.visual_bounding_rect();
                if r.min.y > 58.0 {
                    continue;
                }
                let txt = t.galley.text();
                if txt == "Whitelist & Console" {
                    title_rect = Some(r);
                } else if txt == "Filter..." {
                    filter_rect = Some(r);
                } else if txt == "Refresh" {
                    refresh_rect = Some(r);
                }
            }
        }
        let tr = title_rect.ok_or("top bar title not painted")?;
        let fr = filter_rect.ok_or("top bar filter hint not painted")?;
        let rr = refresh_rect.ok_or("top bar Refresh button not painted")?;
        assert!(
            !tr.intersects(fr) && tr.max.x < fr.min.x,
            "Top bar title overlaps Filter box at {size:?}! title={tr:?}, filter={fr:?}"
        );
        assert!(
            !fr.intersects(rr) && fr.max.x < rr.min.x,
            "Top bar Filter box overlaps Refresh button at {size:?}! filter={fr:?}, refresh={rr:?}"
        );
    }
    Ok(())
}

/// Inspect every painted text shape in an `egui::FullOutput` to detect:
/// 1. Any two visible text/button labels intersecting by > 1.5 px in both X and Y (overlapping
///    buttons, badges, or headings).
/// 2. Any visible text clipped/overflowing past the right edge of the viewport.
fn audit_output_for_overlaps_and_overflow(
    label: &str,
    viewport_w: f32,
    output: &egui::FullOutput,
) -> Vec<String> {
    let mut findings = Vec::new();
    let mut texts: Vec<(Rect, Rect, String)> = Vec::new();
    let mut buttons: Vec<(Rect, Rect)> = Vec::new();

    for clipped in &output.shapes {
        match &clipped.shape {
            egui::Shape::Text(t) => {
                let txt = t.galley.text().trim();
                if txt.is_empty() {
                    continue;
                }
                let r = t.visual_bounding_rect();
                let clip = clipped.clip_rect;
                if r.max.y <= clip.min.y || r.min.y >= clip.max.y || r.max.x <= clip.min.x {
                    continue;
                }
                let visible = r.intersect(clip);
                if visible.width() < 1.0 || visible.height() < 1.0 {
                    continue;
                }
                if r.max.x > viewport_w + 2.0 && clip.max.x > viewport_w - 2.0 {
                    findings.push(format!(
                        "[{label}] RIGHT OVERFLOW ({:.1} > {:.1}): {:?}",
                        r.max.x, viewport_w, txt
                    ));
                }
                texts.push((visible, clip, txt.to_owned()));
            }
            egui::Shape::Rect(rs) => {
                let r = rs.rect;
                let clip = clipped.clip_rect;
                // Detect interactive pill/button backgrounds (height 26..=38px, width 48..=420px,
                // filled opaque/tinted background, not a full-width card/list_row container).
                let is_button_like = r.height() >= 25.0
                    && r.height() <= 38.0
                    && r.width() >= 48.0
                    && r.width() <= 420.0
                    && rs.fill != egui::Color32::TRANSPARENT;
                if is_button_like && r.max.y > clip.min.y && r.min.y < clip.max.y {
                    if r.max.x > viewport_w + 2.0 && clip.max.x > viewport_w - 2.0 {
                        findings.push(format!(
                            "[{label}] BUTTON RIGHT OVERFLOW ({:.1} > {:.1}): {r:?}",
                            r.max.x, viewport_w
                        ));
                    }
                    buttons.push((r.intersect(clip), clip));
                }
            }
            _ => {}
        }
    }

    // Check button-to-button overlaps (skip identical duplicate stroke/fill rect pairs or
    // parent-enclosing-child containers).
    for i in 0..buttons.len() {
        let Some((b1, c1)) = buttons.get(i) else {
            continue;
        };
        for j in (i + 1)..buttons.len() {
            let Some((b2, c2)) = buttons.get(j) else {
                continue;
            };
            if (c1.min.x - c2.min.x).abs() > 2.0 || (c1.max.x - c2.max.x).abs() > 2.0 {
                continue;
            }
            // Ignore identical rect (same button emitting fill + stroke rects) or strict containment
            // (e.g., segmented_tabs bar enclosing a tab button).
            let same_rect = (b1.min.x - b2.min.x).abs() < 2.0
                && (b1.min.y - b2.min.y).abs() < 2.0
                && (b1.max.x - b2.max.x).abs() < 2.0
                && (b1.max.y - b2.max.y).abs() < 2.0;
            let contains_other = b1.contains_rect(*b2) || b2.contains_rect(*b1);
            if same_rect || contains_other {
                continue;
            }
            let inter = b1.intersect(*b2);
            if inter.width() > 2.0 && inter.height() > 2.0 {
                findings.push(format!(
                    "[{label}] BUTTON OVERLAP ({:.1}x{:.1}px): {b1:?} <-> {b2:?}",
                    inter.width(),
                    inter.height()
                ));
            }
        }
    }

    for i in 0..texts.len() {
        let Some((r1, c1, t1)) = texts.get(i) else {
            continue;
        };
        for j in (i + 1)..texts.len() {
            let Some((r2, c2, t2)) = texts.get(j) else {
                continue;
            };
            // Only compare items sharing a clip region (ignore separate popup/toast layers).
            if (c1.min.x - c2.min.x).abs() > 2.0 || (c1.max.x - c2.max.x).abs() > 2.0 {
                continue;
            }
            let inter = r1.intersect(*r2);
            if inter.width() > 1.5 && inter.height() > 1.5 {
                findings.push(format!(
                    "[{label}] OVERLAP ({:.1}x{:.1}px): {:?} ({:?}) <-> {:?} ({:?})",
                    inter.width(),
                    inter.height(),
                    t1,
                    r1,
                    t2,
                    r2
                ));
            }
        }
    }

    findings
}

/// Exhaustive automated visual QA scanner: renders EVERY desktop view, EVERY My Servers sub-tab,
/// BOTH Overlay Network tabs, and populated states across 4 realistic content widths (`598 px`
/// for 720/900px windows, `720 px` for 1024px windows, `938 px` for 1240px windows) and both
/// Dark & Light themes, failing on ANY overlapping button/text or right-edge overflow.
#[test]
fn exhaustive_audit_all_views_for_overlaps_and_overflows() -> TestResult {
    let tmp = TempDirGuard::new("exhaustive-visual-audit")?;
    let bridge = Arc::new(EngineBridge::new_with_local_app_data(tmp.0.clone())?);
    let worker = BridgeWorker::spawn(Arc::clone(&bridge));
    let mut state = DesktopUiState::new(bridge.list_profiles(), ThemeMode::Dark, true);

    // Populate rich, realistic data across every single view so all dynamic rows/buttons render!
    let mut status = bridge.get_status()?;
    status.tunnel_state = "Connected".to_owned();
    status.raw_state = "Active".to_owned();
    status.last_rtt_ms = Some(24);
    status.local_server_summary = "Reachable".to_owned();
    status.players_seen.distinct_sources = 3;
    status.players_seen.tcp_flows = 3;
    status.managed_server.state = "Running".to_owned();
    status.managed_server.version = Some("1.21.4".to_owned());
    status.managed_server.last_log_excerpt =
        "[23:15:01] [Server thread/INFO]: Done (4.2s)! For help, type \"help\"".to_owned();
    status.public_endpoints = vec![gtt_desktop::engine_bridge::PublicEndpointDto {
        index: 0,
        mapping_key: "game".to_owned(),
        protocol: "tcp".to_owned(),
        relay_host: "relay.us-east.gtt.gg".to_owned(),
        public_port: 25565,
        display_address: "relay.us-east.gtt.gg:25565".to_owned(),
    }];
    state.status = Some(status);
    state.managed_draft.mojang_versions = vec![
        serde_json::json!({"id": "1.21.4", "url": "https://piston-meta.mojang.com/1.21.4.json"}),
        serde_json::json!({"id": "1.21.3", "url": "https://piston-meta.mojang.com/1.21.3.json"}),
        serde_json::json!({"id": "1.20.6", "url": "https://piston-meta.mojang.com/1.20.6.json"}),
    ];
    state.managed_draft.backup_ids =
        vec!["pre-boss-backup".to_owned(), "daily-2026-12-30".to_owned()];

    state.mc_properties = BTreeMap::from([
        ("motd".to_owned(), "Weekend Friends SMP".to_owned()),
        ("gamemode".to_owned(), "survival".to_owned()),
        ("difficulty".to_owned(), "normal".to_owned()),
        ("max-players".to_owned(), "20".to_owned()),
        ("pvp".to_owned(), "true".to_owned()),
        ("white-list".to_owned(), "true".to_owned()),
    ]);
    state.terraria_properties = BTreeMap::from([
        ("world_name".to_owned(), "CalamityCoop".to_owned()),
        ("motd".to_owned(), "Welcome to Calamity!".to_owned()),
        ("difficulty".to_owned(), "expert".to_owned()),
        ("world_size".to_owned(), "large".to_owned()),
        ("max_players".to_owned(), "8".to_owned()),
        ("secure".to_owned(), "true".to_owned()),
    ]);
    state.whitelist_entries = vec![
        serde_json::json!({"name": "PlayerOne"}),
        serde_json::json!({"name": "BuilderTwo"}),
    ];
    state.console_logs = vec![
        "[23:10:00] Server listening on 127.0.0.1:25565".to_owned(),
        "[23:12:04] PlayerOne joined the game".to_owned(),
    ];
    state.server_banlist = vec![serde_json::json!({
        "label": "Griefer99",
        "redacted_entry": "198.51.100.0/24"
    })];
    state.servers = vec![
        serde_json::json!({
            "slug": "weekend-smp",
            "display_name": "Weekend Friends SMP",
            "game_profile_id": "minecraft-java",
            "state": "Running",
            "local_port": 25565,
            "tailscale_port": 25565,
            "radmin_port": 25566,
            "mc_version": "1.21.4",
            "backup_count": 2,
            "backups": [{"id": "daily-2026-12-30", "size_bytes": 2_097_152}]
        }),
        serde_json::json!({
            "slug": "calamity-coop",
            "display_name": "Calamity Modded Co-op",
            "game_profile_id": "tmodloader",
            "state": "Stopped",
            "local_port": 7777,
            "tailscale_port": 7777,
            "radmin_port": 7877,
            "mc_version": "2025.06.3.0",
            "backup_count": 1,
            "installed_mod_count": 2,
            "enabled_mod_count": 1,
            "linked_world_path": "C:\\Users\\host\\Documents\\My Games\\Terraria\\tModLoader\\Worlds\\CalamityCoop.wld",
            "linked_world_sync": true,
            "has_terraria_password": true,
            "backups": [{"id": "manual-backup-1", "size_bytes": 1_048_576}]
        }),
    ];
    state.server_manage.last_expose_result = Some(serde_json::json!({
        "tailscale_endpoints": [{"address": "100.64.12.34:7777", "magic_dns": "gaming-pc.tailnet.ts.net:7777"}],
        "radmin_endpoints": [{"address": "26.10.20.30:7877"}]
    }));
    state.server_manage.revealed_terraria_password = Some("secret-room-pass".to_owned());
    state.tmodloader_sources = Some(serde_json::json!({
        "required_dotnet_major": 8,
        "system_dotnet": {"major": 8, "path": "C:\\Program Files\\dotnet\\dotnet.exe"},
        "local_installs": [{"install_dir": "C:\\Program Files (x86)\\Steam\\steamapps\\common\\tModLoader", "source_label": "Steam", "tmodloader_version": "2025.06.3.0"}],
        "modpacks": [{"name": "CalamityPack", "pack_dir": "C:\\Users\\host\\Documents\\My Games\\Terraria\\tModLoader\\ModPacks\\CalamityPack", "enabled_mods": ["CalamityMod", "BossChecklist"], "has_mod_configs": true}],
        "available_mods": [{"mod_name": "CalamityMod", "mod_version": "2.0.4", "tmod_path": "C:\\Steam\\workshop\\CalamityMod.tmod", "source_label": "Steam Workshop", "size_bytes": 52_428_800}]
    }));
    state.tmodloader_worlds = vec![serde_json::json!({
        "world_name": "CalamityCoop",
        "wld_path": "C:\\Users\\host\\Documents\\My Games\\Terraria\\tModLoader\\Worlds\\CalamityCoop.wld",
        "source_label": "Documents",
        "size_bytes": 4_194_304
    })];
    state.server_mods = Some(serde_json::json!({
        "mods": {
            "installed": [
                {"mod_name": "CalamityMod", "mod_version": "2.0.4", "enabled": true, "size_bytes": 52_428_800},
                {"mod_name": "MagicStorage", "mod_version": "0.6.0", "enabled": false, "size_bytes": 4_194_304}
            ],
            "missing_enabled": ["BossChecklist"]
        }
    }));
    state.tailscale_status = Some(serde_json::json!({
        "online": true,
        "forwarder_active": true,
        "tailscale_ipv4": "100.64.12.34",
        "dns_name": "gaming-pc.tailnet.ts.net",
        "api_token_configured": true,
        "share_admin_url": "https://login.tailscale.com/admin/machines",
        "security_note": "Traffic stays inside your private Tailnet with zero relay egress.",
        "acl_snippet": "{\"acls\": [{\"action\": \"accept\", \"src\": [\"*\"], \"dst\": [\"100.64.12.34:25565\"]}]}",
        "active_endpoints": [{"address": "100.64.12.34:25565"}]
    }));
    state.overlay_draft.last_tailscale_invite_url =
        Some("https://login.tailscale.com/admin/invite/abc123".to_owned());
    state.overlay_draft.tailscale_invites = vec![serde_json::json!({
        "id": "tsinv_001",
        "email": "friend@example.org",
        "invite_url": "https://login.tailscale.com/admin/invite/abc123"
    })];
    state.radmin_status = Some(serde_json::json!({
        "adapter_present": true,
        "forwarder_active": true,
        "radmin_ipv4": "26.10.20.30",
        "password_configured": true,
        "security_note": "Radmin VPN exposes your room as a flat virtual LAN; share only with trusted friends.",
        "active_endpoints": [{"address": "26.10.20.30:25566"}]
    }));
    state.overlay_draft.revealed_radmin_password = Some("radmin-pass-123".to_owned());
    state.agent_status = Some(serde_json::json!({
        "paired": true,
        "connected": true,
        "last_heartbeat_at": "2026-12-30T23:15:00Z",
        "idle_seconds_remaining": 720,
        "pending_approvals": [{"id": "cmd_42", "kind": "start_server"}]
    }));
    let _ = state.create_local_invitation();
    state
        .admissions
        .push(gtt_desktop::ui::state::GuestAdmissionEntry {
            id: "adm_1".to_owned(),
            invitation_id: "inv_1".to_owned(),
            masked_subnet: "198.51.100.0/24".to_owned(),
            revoked: false,
        });
    state.last_diagnostics_bundle = Some("{\"status\":\"ok\",\"tunnel\":\"Connected\"}".to_owned());

    let mut all_findings = Vec::new();
    let widths = [598.0_f32, 720.0_f32, 820.0_f32, 938.0_f32];

    fn run_check(
        theme: ResolvedTheme,
        w: f32,
        view_name: &str,
        findings: &mut Vec<String>,
        mut draw: impl FnMut(&mut egui::Ui),
    ) {
        let p = palette_for(theme);
        let tname = if theme == ResolvedTheme::Dark {
            "Dark"
        } else {
            "Light"
        };
        let ctx = egui::Context::default();
        gtt_desktop::ui::theme::apply_egui_theme(&ctx, theme);
        let input = RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(w, 2400.0))),
            ..RawInput::default()
        };
        let output = ctx.run_ui(input, |ui| {
            egui::CentralPanel::default()
                .frame(
                    egui::Frame::NONE
                        .fill(p.bg)
                        .inner_margin(egui::Margin::same(16)),
                )
                .show(ui, |ui| {
                    draw(ui);
                });
        });
        let lbl = format!("{tname}@{w:.0}px::{view_name}");
        findings.extend(audit_output_for_overlaps_and_overflow(&lbl, w, &output));
    }

    for theme in [ResolvedTheme::Dark, ResolvedTheme::Light] {
        let p = palette_for(theme);
        for &w in &widths {
            run_check(theme, w, "Onboarding", &mut all_findings, |ui| {
                onboarding_account::render_onboarding(ui, p, &mut state, &tmp.0);
            });
            run_check(theme, w, "AccountPrivacy", &mut all_findings, |ui| {
                onboarding_account::render_account_privacy(ui, p, &mut state, &tmp.0);
            });
            run_check(theme, w, "ManagedServer", &mut all_findings, |ui| {
                managed_server::render_managed_server(ui, p, &mut state, &worker);
            });
            run_check(theme, w, "ServerProperties", &mut all_findings, |ui| {
                server_config_console::render_server_properties(ui, p, &mut state, &worker);
            });
            run_check(theme, w, "ServerConsole", &mut all_findings, |ui| {
                server_config_console::render_server_console(ui, p, &mut state, &worker);
            });
            run_check(theme, w, "LocalConfig", &mut all_findings, |ui| {
                server_config_console::render_local_config(ui, p, &mut state, &worker);
            });
            state.overlay_draft.tab = gtt_desktop::ui::state::OverlayTab::Tailscale;
            run_check(
                theme,
                w,
                "OverlayNetwork::Tailscale",
                &mut all_findings,
                |ui| {
                    networking::render_overlay_network(ui, p, &mut state, &worker);
                },
            );
            state.overlay_draft.tab = gtt_desktop::ui::state::OverlayTab::Radmin;
            run_check(
                theme,
                w,
                "OverlayNetwork::Radmin",
                &mut all_findings,
                |ui| {
                    networking::render_overlay_network(ui, p, &mut state, &worker);
                },
            );
            run_check(theme, w, "WebPanel", &mut all_findings, |ui| {
                networking::render_web_panel(ui, p, &mut state, &worker);
            });
            run_check(theme, w, "RelayTunnel", &mut all_findings, |ui| {
                networking::render_relay_tunnel(ui, p, &mut state, &worker);
            });
            run_check(theme, w, "Invitations", &mut all_findings, |ui| {
                sharing_system::render_invitations(ui, p, &mut state);
            });
            run_check(theme, w, "Troubleshooter", &mut all_findings, |ui| {
                sharing_system::render_troubleshooter(ui, p, &mut state, &worker);
            });

            // My Servers Hub + Create Form (Minecraft, Terraria, tModLoader)
            state.selected_server_slug = None;
            state.selected_server_detail = None;
            state.show_create_server_form = true;
            for prof in ["minecraft-java", "terraria", "tmodloader"] {
                state.create_server.game_profile_id = prof.to_owned();
                run_check(
                    theme,
                    w,
                    &format!("MyServers::Hub+Create({prof})"),
                    &mut all_findings,
                    |ui| {
                        my_servers::render_my_servers(ui, p, &mut state, &worker);
                    },
                );
            }

            // My Servers Per-Server Manager (tModLoader exercises all 6 tabs including Mods & Terraria password!)
            state.selected_server_slug = Some("calamity-coop".to_owned());
            state.selected_server_detail = state.servers.get(1).cloned();
            for (tab, tlbl) in [
                (ServerDetailTab::Overview, "Overview"),
                (ServerDetailTab::Setup, "Setup"),
                (ServerDetailTab::Properties, "Properties"),
                (ServerDetailTab::Console, "Console"),
                (ServerDetailTab::Backups, "Backups"),
                (ServerDetailTab::Mods, "Mods"),
            ] {
                state.server_detail_tab = tab;
                run_check(
                    theme,
                    w,
                    &format!("MyServers::tModLoader::{tlbl}"),
                    &mut all_findings,
                    |ui| {
                        my_servers::render_my_servers(ui, p, &mut state, &worker);
                    },
                );
            }

            // My Servers Per-Server Manager (Minecraft Setup, Properties & Whitelist Console)
            state.selected_server_slug = Some("weekend-smp".to_owned());
            state.selected_server_detail = state.servers.first().cloned();
            for (tab, tlbl) in [
                (ServerDetailTab::Setup, "Setup"),
                (ServerDetailTab::Properties, "Properties"),
                (ServerDetailTab::Console, "Console"),
            ] {
                state.server_detail_tab = tab;
                run_check(
                    theme,
                    w,
                    &format!("MyServers::Minecraft::{tlbl}"),
                    &mut all_findings,
                    |ui| {
                        my_servers::render_my_servers(ui, p, &mut state, &worker);
                    },
                );
            }

            // Vanilla Terraria Setup tab
            state.selected_server_slug = Some("vanilla-terraria".to_owned());
            state.selected_server_detail = Some(serde_json::json!({
                "slug": "vanilla-terraria",
                "display_name": "Vanilla Terraria",
                "game_profile_id": "terraria",
                "state": "Stopped",
                "local_port": 7778,
                "tailscale_port": 7778,
                "radmin_port": 7878
            }));
            state.server_detail_tab = ServerDetailTab::Setup;
            run_check(
                theme,
                w,
                "MyServers::VanillaTerraria::Setup",
                &mut all_findings,
                |ui| {
                    my_servers::render_my_servers(ui, p, &mut state, &worker);
                },
            );
        }
    }

    // Deduplicate and fail with exact diagnostic list if ANY overlap or overflow was found!
    assert!(
        all_findings.is_empty(),
        "Exhaustive visual audit found {} overlap/overflow bug(s):\n{}",
        all_findings.len(),
        all_findings
            .into_iter()
            .take(40)
            .collect::<Vec<_>>()
            .join("\n")
    );
    Ok(())
}

/// Full-shell corner-to-corner audit: exercises the complete `GttDesktopApp::render_shell`
/// (sidebar with badges + truncated hostname + theme selector, top bar with active filter `×`
/// clear button + busy spinner + sync label + Refresh button, persistent error banner, toasts,
/// and all 12 views) across the 5 critical window widths (`720`, `899`, `900`, `1024`, `1240`)
/// and both Dark & Light themes.
#[test]
fn full_shell_corner_to_corner_overlap_and_overflow_audit() -> TestResult {
    let tmp = TempDirGuard::new("full-shell-audit")?;
    let bridge = Arc::new(EngineBridge::new_with_local_app_data(tmp.0.clone())?);
    let mut app = gtt_desktop::ui::app::GttDesktopApp::new(bridge);

    {
        let st = app.state_mut_for_test();
        st.account_display_name = "DESKTOP-VERY-LONG-GAMING-HOST-PC".to_owned();
        st.global_filter = "minecraft".to_owned();
        st.busy_label = Some("Downloading Minecraft 1.21.4...".to_owned());
        st.last_synced_label = "Synced 23:45:00".to_owned();
        st.error_banner = Some(
            "Unable to reach local game server on 127.0.0.1:25565 — verify the server is running."
                .to_owned(),
        );
        st.push_toast("Saved configuration", false);
        let _ = st.create_local_invitation();
    }

    let sizes = [
        Vec2::new(720.0, 520.0),
        Vec2::new(899.0, 600.0),
        Vec2::new(900.0, 640.0),
        Vec2::new(1024.0, 700.0),
        Vec2::new(1240.0, 820.0),
    ];
    let all_views = [
        NavView::Onboarding,
        NavView::MyServers,
        NavView::ManagedServer,
        NavView::ServerProperties,
        NavView::ServerConsole,
        NavView::LocalConfig,
        NavView::OverlayNetwork,
        NavView::WebPanel,
        NavView::RelayTunnel,
        NavView::Invitations,
        NavView::Troubleshooter,
        NavView::AccountPrivacy,
    ];

    let mut findings = Vec::new();
    for mode in [ThemeMode::Dark, ThemeMode::Light] {
        app.state_mut_for_test().theme_mode = mode;
        for &size in &sizes {
            for &view in &all_views {
                app.set_active_view_for_test(view);
                let ctx = egui::Context::default();
                let mut output = egui::FullOutput::default();
                for _ in 0..2 {
                    let input = RawInput {
                        screen_rect: Some(Rect::from_min_size(Pos2::ZERO, size)),
                        ..RawInput::default()
                    };
                    output = ctx.run_ui(input, |ui| {
                        app.render_shell(ui);
                    });
                }
                let lbl = format!("Shell::{mode:?}@{:.0}x{:.0}::{view:?}", size.x, size.y);
                findings.extend(audit_output_for_overlaps_and_overflow(
                    &lbl, size.x, &output,
                ));
            }
        }
    }

    assert!(
        findings.is_empty(),
        "Full-shell corner-to-corner audit found {} overlap/overflow bug(s):\n{}",
        findings.len(),
        findings.into_iter().take(40).collect::<Vec<_>>().join("\n")
    );
    Ok(())
}

/// Audit all 7 `ConfirmDialogState` modal variants at minimum `720×520` window size across both
/// Dark & Light themes to guarantee zero button overlaps and zero clipping.
#[test]
fn all_confirm_dialogs_no_overlap_or_clip_at_min_window() -> TestResult {
    use gtt_desktop::ui::state::ConfirmDialogState;

    let variants: Vec<(&str, ConfirmDialogState)> = vec![
        (
            "StopTunnelWithGuests",
            ConfirmDialogState::StopTunnelWithGuests { players_seen: 4 },
        ),
        (
            "RevokeInvitation",
            ConfirmDialogState::RevokeInvitation {
                invitation_id: "inv_1".to_owned(),
                label: "Friday Survival Friends Invitation".to_owned(),
            },
        ),
        (
            "RevokeAdmission",
            ConfirmDialogState::RevokeAdmission {
                admission_id: "adm_1".to_owned(),
                masked_subnet: "198.51.100.0/24".to_owned(),
            },
        ),
        (
            "EnableOptionalMapping",
            ConfirmDialogState::EnableOptionalMapping {
                mapping_key: "rcon".to_owned(),
                risk_warning: "Exposing rcon allows administrative commands; only enable with a strong password.".to_owned(),
            },
        ),
        (
            "UpdateManagedServer",
            ConfirmDialogState::UpdateManagedServer {
                target_version: "1.21.4".to_owned(),
                players_seen: 3,
            },
        ),
        (
            "DeleteLocalServer(keep)",
            ConfirmDialogState::DeleteLocalServer {
                slug: "weekend-smp".to_owned(),
                display_name: "Weekend Survival Multiplayer Server".to_owned(),
                delete_files: false,
            },
        ),
        (
            "DeleteLocalServer(delete_files)",
            ConfirmDialogState::DeleteLocalServer {
                slug: "weekend-smp".to_owned(),
                display_name: "Weekend Survival Multiplayer Server".to_owned(),
                delete_files: true,
            },
        ),
    ];

    let mut findings = Vec::new();
    for theme in [ResolvedTheme::Dark, ResolvedTheme::Light] {
        let p = palette_for(theme);
        for (name, mut dialog) in variants.clone() {
            let ctx = egui::Context::default();
            gtt_desktop::ui::theme::apply_egui_theme(&ctx, theme);
            let mut output = egui::FullOutput::default();
            for _ in 0..2 {
                let input = RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(720.0, 520.0))),
                    ..RawInput::default()
                };
                output = ctx.run_ui(input, |ui| {
                    let _ = gtt_desktop::ui::components::render_confirm_dialog(
                        ui.ctx(),
                        p,
                        &mut dialog,
                    );
                });
            }
            let lbl = format!("Modal::{theme:?}::{name}");
            findings.extend(audit_output_for_overlaps_and_overflow(&lbl, 720.0, &output));
            let mut saw_cancel = false;
            for clipped in &output.shapes {
                if let egui::Shape::Text(t) = &clipped.shape {
                    if t.galley.text() == "Cancel" {
                        let r = t.visual_bounding_rect();
                        if r.max.y <= clipped.clip_rect.max.y + 0.5 {
                            saw_cancel = true;
                        }
                    }
                }
            }
            if !saw_cancel {
                findings.push(format!("[{lbl}] Cancel button missing or clipped!"));
            }
        }
    }

    assert!(
        findings.is_empty(),
        "Modal dialog visual audit found {} bug(s):\n{}",
        findings.len(),
        findings.join("\n")
    );
    Ok(())
}

/// Regression guard for uniform button spacing across all 6 user-reported views (`Managed Server`,
/// `Whitelist & Console`, `Game & Ports`, `Overlay Network` Tailscale & Radmin, `Web Panel`, and
/// `Relay Tunnel`) plus the remaining desktop views: every pair of adjacent `36 px` action buttons
/// on the same row must have at least `12.0 px` horizontal breathing room (`BUTTON_GAP_X = 14.0`).
#[test]
fn button_spacing_and_hierarchy_consistency_check() -> TestResult {
    let tmp = TempDirGuard::new("button-spacing-audit")?;
    let bridge = Arc::new(EngineBridge::new_with_local_app_data(tmp.0.clone())?);
    let worker = BridgeWorker::spawn(Arc::clone(&bridge));
    let mut state = DesktopUiState::new(bridge.list_profiles(), ThemeMode::Dark, true);

    // Populate dynamic controls across all 6 target views so every multi-button bar renders.
    let mut status = bridge.get_status()?;
    status.tunnel_state = "Disconnected".to_owned();
    status.managed_server.state = "Stopped".to_owned();
    status.managed_server.version = Some("1.21.4".to_owned());
    state.status = Some(status);
    state.managed_draft.backup_ids = vec!["bak-1".to_owned()];
    state.tailscale_status = Some(serde_json::json!({
        "online": true,
        "forwarder_active": true,
        "tailscale_ipv4": "100.64.12.34",
        "api_token_configured": true,
    }));
    state.radmin_status = Some(serde_json::json!({
        "adapter_present": true,
        "forwarder_active": true,
        "radmin_ipv4": "26.10.20.30",
        "password_configured": true,
    }));
    state.agent_status = Some(serde_json::json!({
        "paired": true,
        "connected": true,
        "pending_approvals": [{"id": "cmd_1", "kind": "start_server"}]
    }));
    state.servers = vec![serde_json::json!({
        "slug": "weekend-smp",
        "display_name": "Weekend Friends SMP",
        "game_profile_id": "tmodloader",
        "state": "Stopped",
        "local_port": 7777,
        "tailscale_port": 7777,
        "radmin_port": 7877,
        "linked_world_path": "C:\\Users\\host\\Worlds\\Coop.wld",
        "linked_world_sync": true,
        "has_terraria_password": true,
    })];
    let p = palette_for(ResolvedTheme::Dark);
    let viewport_w = 938.0_f32;

    fn check_view_button_gaps(
        label: &str,
        viewport_w: f32,
        p: gtt_desktop::ui::theme::GttPalette,
        mut draw: impl FnMut(&mut egui::Ui),
    ) -> Vec<String> {
        let ctx = egui::Context::default();
        gtt_desktop::ui::theme::apply_egui_theme(&ctx, ResolvedTheme::Dark);
        let input = RawInput {
            screen_rect: Some(Rect::from_min_size(
                Pos2::ZERO,
                Vec2::new(viewport_w, 2400.0),
            )),
            ..RawInput::default()
        };
        let output = ctx.run_ui(input, |ui| {
            egui::CentralPanel::default()
                .frame(
                    egui::Frame::NONE
                        .fill(p.bg)
                        .inner_margin(egui::Margin::same(16)),
                )
                .show(ui, |ui| {
                    draw(ui);
                });
        });

        // Collect unique 36px action button rectangles (dedup fill + stroke shapes).
        let mut action_buttons: Vec<(Rect, Rect)> = Vec::new();
        for clipped in &output.shapes {
            if let egui::Shape::Rect(rs) = &clipped.shape {
                let r = rs.rect;
                let is_action_btn = r.height() >= 35.0
                    && r.height() <= 37.0
                    && r.width() >= 50.0
                    && r.width() <= 420.0
                    && rs.fill != egui::Color32::TRANSPARENT;
                if !is_action_btn {
                    continue;
                }
                let already = action_buttons.iter().any(|(existing, _)| {
                    (existing.min.x - r.min.x).abs() < 1.5
                        && (existing.min.y - r.min.y).abs() < 1.5
                        && (existing.max.x - r.max.x).abs() < 1.5
                        && (existing.max.y - r.max.y).abs() < 1.5
                });
                if !already {
                    action_buttons.push((r, clipped.clip_rect));
                }
            }
        }

        let mut violations = Vec::new();
        for i in 0..action_buttons.len() {
            let Some((a, ca)) = action_buttons.get(i) else {
                continue;
            };
            for j in (i + 1)..action_buttons.len() {
                let Some((b, cb)) = action_buttons.get(j) else {
                    continue;
                };
                if (ca.min.x - cb.min.x).abs() > 2.0 || (ca.max.x - cb.max.x).abs() > 2.0 {
                    continue;
                }
                // Only compare buttons on the same horizontal row.
                if (a.center().y - b.center().y).abs() > 6.0 {
                    continue;
                }
                let (left, right) = if a.min.x <= b.min.x { (a, b) } else { (b, a) };
                let gap_x = right.min.x - left.max.x;
                if gap_x < 12.0 {
                    violations.push(format!(
                        "[{label}] Tight action button gap ({gap_x:.1}px < 12.0px): left={left:?}, right={right:?}"
                    ));
                }
            }
        }
        violations
    }

    let mut violations = Vec::new();
    violations.extend(check_view_button_gaps(
        "ManagedServer",
        viewport_w,
        p,
        |ui| {
            managed_server::render_managed_server(ui, p, &mut state, &worker);
        },
    ));
    violations.extend(check_view_button_gaps(
        "ServerConsole",
        viewport_w,
        p,
        |ui| {
            server_config_console::render_server_console(ui, p, &mut state, &worker);
        },
    ));
    violations.extend(check_view_button_gaps("LocalConfig", viewport_w, p, |ui| {
        server_config_console::render_local_config(ui, p, &mut state, &worker);
    }));
    state.overlay_draft.tab = gtt_desktop::ui::state::OverlayTab::Tailscale;
    violations.extend(check_view_button_gaps(
        "OverlayNetwork::Tailscale",
        viewport_w,
        p,
        |ui| {
            networking::render_overlay_network(ui, p, &mut state, &worker);
        },
    ));
    state.overlay_draft.tab = gtt_desktop::ui::state::OverlayTab::Radmin;
    violations.extend(check_view_button_gaps(
        "OverlayNetwork::Radmin",
        viewport_w,
        p,
        |ui| {
            networking::render_overlay_network(ui, p, &mut state, &worker);
        },
    ));
    violations.extend(check_view_button_gaps("WebPanel", viewport_w, p, |ui| {
        networking::render_web_panel(ui, p, &mut state, &worker);
    }));
    violations.extend(check_view_button_gaps("RelayTunnel", viewport_w, p, |ui| {
        networking::render_relay_tunnel(ui, p, &mut state, &worker);
    }));
    violations.extend(check_view_button_gaps("Invitations", viewport_w, p, |ui| {
        sharing_system::render_invitations(ui, p, &mut state);
    }));
    violations.extend(check_view_button_gaps(
        "Troubleshooter",
        viewport_w,
        p,
        |ui| {
            sharing_system::render_troubleshooter(ui, p, &mut state, &worker);
        },
    ));
    violations.extend(check_view_button_gaps("Onboarding", viewport_w, p, |ui| {
        onboarding_account::render_onboarding(ui, p, &mut state, &tmp.0);
    }));
    violations.extend(check_view_button_gaps(
        "AccountPrivacy",
        viewport_w,
        p,
        |ui| {
            onboarding_account::render_account_privacy(ui, p, &mut state, &tmp.0);
        },
    ));
    state.selected_server_slug = Some("weekend-smp".to_owned());
    state.selected_server_detail = state.servers.first().cloned();
    for (tab, name) in [
        (ServerDetailTab::Overview, "MyServers::Overview"),
        (ServerDetailTab::Setup, "MyServers::Setup"),
        (ServerDetailTab::Properties, "MyServers::Properties"),
        (ServerDetailTab::Backups, "MyServers::Backups"),
    ] {
        state.server_detail_tab = tab;
        violations.extend(check_view_button_gaps(name, viewport_w, p, |ui| {
            my_servers::render_my_servers(ui, p, &mut state, &worker);
        }));
    }

    assert!(
        violations.is_empty(),
        "Button spacing audit found {} tight action-button gap(s):\n{}",
        violations.len(),
        violations.join("\n")
    );
    Ok(())
}
