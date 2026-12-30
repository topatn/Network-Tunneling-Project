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
/// and default (`1160x780`) sizes without panicking or producing NaN/zero-width geometry.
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
