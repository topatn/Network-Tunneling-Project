//! Native `eframe`/`egui` desktop UI integration and requirements test suite
//! (`T-080`–`T-088`, `T-134`, `UX-001`–`UX-007`, `FR-002`, `FR-010`, `FR-013`, `GAME-008`,
//! `PRIV-002`, `PRIV-005`, `SEC-006`, `SEC-011`, `SRV-006`, `SRV-015`).

use std::error::Error;
use std::fs;
use std::path::PathBuf;

use gtt_desktop::engine_bridge::{load_bundled_profiles, EngineBridge, EngineStatusSnapshotDto};
use gtt_desktop::ui::components::{
    local_server_tone, managed_server_tone, tunnel_tone, StatusTone,
};
use gtt_desktop::ui::state::{
    lookup_error_guidance, validate_mapping_row, ConfirmDialogState, DesktopUiState,
    GuestAdmissionEntry, MappingEditRow, NavView, ONBOARDING_ENCRYPTION_DISCLOSURE,
    REQUIRED_CONTRACT_ERROR_CODES, REQUIRED_ENGINE_FAILURE_CLASSES, RETENTION_POLICY_SUMMARY,
    SHARING_PRIVACY_NOTE,
};
use gtt_desktop::ui::theme::{
    contrast_ratio, palette_for, resolve_theme, verify_design_contrast_pairs, ResolvedTheme,
    ThemeMode, UiPrefs, DARK_PALETTE, LIGHT_PALETTE,
};

type TestResult = Result<(), Box<dyn Error>>;

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(label: &str) -> Result<Self, std::io::Error> {
        let dir = std::env::temp_dir().join(format!(
            "gtt-native-ui-{label}-{}",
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

fn load_profiles_vec() -> Vec<gtt_profiles::Profile> {
    let reg = load_bundled_profiles();
    reg.ids().filter_map(|id| reg.get(id).cloned()).collect()
}

#[test]
fn t080_wcag_aa_contrast_and_theme_persistence() -> TestResult {
    verify_design_contrast_pairs().map_err(|e| format!("contrast check failed: {e}"))?;

    // Verify reference high contrast and exact light/dark resolution (`UX-005`, `UX-007`)
    assert!(contrast_ratio(LIGHT_PALETTE.text, LIGHT_PALETTE.bg) >= 16.0);
    assert!(contrast_ratio(DARK_PALETTE.text, DARK_PALETTE.bg) >= 15.0);
    assert_eq!(resolve_theme(ThemeMode::Light, true), ResolvedTheme::Light);
    assert_eq!(resolve_theme(ThemeMode::Dark, false), ResolvedTheme::Dark);
    assert_eq!(resolve_theme(ThemeMode::System, true), ResolvedTheme::Dark);
    assert_eq!(
        resolve_theme(ThemeMode::System, false),
        ResolvedTheme::Light
    );
    assert_eq!(palette_for(ResolvedTheme::Dark), DARK_PALETTE);
    assert_eq!(palette_for(ResolvedTheme::Light), LIGHT_PALETTE);

    // Non-secret UI preferences round-trip cleanly without touching secrets
    let tmp = TempDirGuard::new("prefs")?;
    let prefs = UiPrefs {
        theme: ThemeMode::Dark,
        onboarding_completed: true,
    };
    prefs.save(&tmp.0)?;
    let loaded = UiPrefs::load(&tmp.0);
    assert_eq!(loaded, prefs);
    Ok(())
}

#[test]
fn t081_onboarding_and_verbatim_privacy_disclosure() {
    let state = DesktopUiState::new(load_profiles_vec(), ThemeMode::System, false);
    assert_eq!(state.active_view, NavView::Onboarding);
    assert!(!state.onboarding_completed);

    // Verbatim privacy/encryption disclosures (`PRIV-005`, `SEC-011`)
    assert!(ONBOARDING_ENCRYPTION_DISCLOSURE.contains("not end-to-end encrypted"));
    assert!(ONBOARDING_ENCRYPTION_DISCLOSURE.contains("TLS 1.3"));
    assert!(ONBOARDING_ENCRYPTION_DISCLOSURE.contains("never see or store your local IP address"));
    assert!(SHARING_PRIVACY_NOTE.contains("public relay address"));
    assert!(RETENTION_POLICY_SUMMARY.contains("24 hours"));
    assert!(RETENTION_POLICY_SUMMARY.contains("30 days"));
}

#[test]
fn t082_game_profile_selection_and_local_target_policy() {
    let profiles = load_profiles_vec();
    assert!(!profiles.is_empty());
    let mut state = DesktopUiState::new(profiles, ThemeMode::Dark, true);

    // Optional mappings (Query / RCON) must stay off by default (`GAME-008`)
    for prof_id in ["minecraft-java", "minecraft-bedrock", "terraria", "l4d2"] {
        state.select_profile(prof_id);
        for row in &state.mapping_rows {
            if row.optional {
                assert!(
                    !row.enabled,
                    "optional mapping {} on {} must default off (GAME-008)",
                    row.mapping_key, prof_id
                );
            }
            assert_eq!(row.local_host, "127.0.0.1");
        }
    }

    // Invalid ports, sensitive ports, and unconfirmed non-loopback rejected (`SEC-006`)
    let sensitive_row = MappingEditRow {
        mapping_key: "game".to_owned(),
        protocol: "TCP".to_owned(),
        optional: false,
        enabled: true,
        local_host: "127.0.0.1".to_owned(),
        local_port_text: "22".to_owned(),
        confirm_non_loopback: false,
        validation_error: None,
    };
    assert!(validate_mapping_row(&sensitive_row).is_err());

    let unconfirmed_lan = MappingEditRow {
        mapping_key: "game".to_owned(),
        protocol: "TCP".to_owned(),
        optional: false,
        enabled: true,
        local_host: "192.168.1.50".to_owned(),
        local_port_text: "25565".to_owned(),
        confirm_non_loopback: false,
        validation_error: None,
    };
    assert!(validate_mapping_row(&unconfirmed_lan).is_err());

    let mut confirmed_lan = unconfirmed_lan;
    confirmed_lan.confirm_non_loopback = true;
    assert_eq!(validate_mapping_row(&confirmed_lan), Ok(25565));

    let zero_port = MappingEditRow {
        mapping_key: "game".to_owned(),
        protocol: "TCP".to_owned(),
        optional: false,
        enabled: true,
        local_host: "127.0.0.1".to_owned(),
        local_port_text: "0".to_owned(),
        confirm_non_loopback: false,
        validation_error: None,
    };
    assert!(validate_mapping_row(&zero_port).is_err());
}

#[test]
fn t083_three_layer_status_and_stop_confirmation_with_active_guests() -> TestResult {
    let tmp = TempDirGuard::new("t083")?;
    let bridge = EngineBridge::new_with_local_app_data(tmp.0.clone())?;
    let mut snapshot: EngineStatusSnapshotDto = bridge.get_status()?;

    // Verify independent status tones and non-color-only symbols (`DESIGN.md` §6)
    assert_eq!(tunnel_tone("Connected"), StatusTone::Ok);
    assert_eq!(tunnel_tone("Failed"), StatusTone::Error);
    assert_eq!(local_server_tone("Reachable"), StatusTone::Ok);
    assert_eq!(local_server_tone("Not reachable"), StatusTone::Error);
    assert_eq!(managed_server_tone("Running"), StatusTone::Ok);
    assert_eq!(managed_server_tone("Crashed"), StatusTone::Error);
    for tone in [
        StatusTone::Ok,
        StatusTone::Warn,
        StatusTone::Error,
        StatusTone::Info,
        StatusTone::Neutral,
    ] {
        assert!(!tone.symbol().is_empty());
    }

    // 0 players -> stop proceeds immediately without blocking dialog
    let mut state = DesktopUiState::new(load_profiles_vec(), ThemeMode::Dark, true);
    snapshot.tunnel_state = "Connected".to_owned();
    snapshot.players_seen.distinct_sources = 0;
    state.status = Some(snapshot.clone());
    assert!(state.request_stop_tunnel());
    assert!(state.confirm_dialog.is_none());

    // Active guests > 0 -> stop MUST open confirmation modal (`UX-006`)
    snapshot.players_seen.distinct_sources = 3;
    state.status = Some(snapshot);
    assert!(!state.request_stop_tunnel());
    assert_eq!(
        state.confirm_dialog,
        Some(ConfirmDialogState::StopTunnelWithGuests { players_seen: 3 })
    );

    // Escape dismissal clears modal (`UX-004`)
    state.dismiss_dialog();
    assert!(state.confirm_dialog.is_none());
    Ok(())
}

#[test]
fn t084_invitations_one_time_secret_and_revocation() -> TestResult {
    let mut state = DesktopUiState::new(load_profiles_vec(), ThemeMode::Light, true);

    // Reject invalid TTL
    state.new_invite_ttl_minutes = "1".to_owned();
    assert!(state.create_local_invitation().is_err());

    // Create valid scoped invitation
    state.new_invite_ttl_minutes = "60".to_owned();
    state.new_invite_max_claims = "4".to_owned();
    let secret = state.create_local_invitation()?;
    assert!(secret.starts_with("gtt_inv_"));
    assert_eq!(
        state.one_time_invitation_secret.as_deref(),
        Some(secret.as_str())
    );
    assert_eq!(state.invitations.len(), 1);

    // Dismiss one-time secret clears it permanently
    state.dismiss_one_time_secret();
    assert!(state.one_time_invitation_secret.is_none());

    // Revoke invitation and admission
    let inv_id = state
        .invitations
        .first()
        .map(|i| i.id.clone())
        .ok_or("missing created invitation")?;
    assert!(state.revoke_invitation(&inv_id));
    assert!(state
        .invitations
        .first()
        .map(|i| i.revoked)
        .unwrap_or(false));

    state.admissions.push(GuestAdmissionEntry {
        id: "adm_1".to_owned(),
        invitation_id: inv_id,
        masked_subnet: "198.51.100.0/24".to_owned(),
        revoked: false,
    });
    assert!(state.revoke_admission("adm_1"));
    assert!(state.admissions.first().map(|a| a.revoked).unwrap_or(false));
    Ok(())
}

#[test]
fn t085_error_catalog_covers_all_required_codes_and_troubleshooter_runs() -> TestResult {
    for &code in REQUIRED_CONTRACT_ERROR_CODES {
        let g = lookup_error_guidance(code);
        assert_eq!(g.code, code);
        assert!(!g.title.is_empty());
        assert!(!g.cause.is_empty());
        assert!(!g.action.is_empty());
    }
    for &code in REQUIRED_ENGINE_FAILURE_CLASSES {
        let g = lookup_error_guidance(code);
        assert_eq!(g.code, code);
        assert!(!g.title.is_empty());
        assert!(!g.cause.is_empty());
        assert!(!g.action.is_empty());
    }

    // Unknown error falls back cleanly to `"internal"` without panicking
    assert_eq!(
        lookup_error_guidance("totally_unknown_code").code,
        "internal"
    );

    // Guided 6-step troubleshooter returns 6 checks
    let state = DesktopUiState::new(load_profiles_vec(), ThemeMode::Dark, true);
    let checks = state.evaluate_troubleshooter_checks();
    assert_eq!(checks.len(), 6);

    // Redacted diagnostics export works in-process via EngineBridge (`FR-013`, `PRIV-002`)
    let tmp = TempDirGuard::new("t085")?;
    let bridge = EngineBridge::new_with_local_app_data(tmp.0.clone())?;
    let diag = bridge.export_diagnostics()?;
    assert!(!diag.is_empty());
    Ok(())
}

#[test]
fn t086_t088_t134_navigation_eula_gate_update_confirm_and_in_process_bridge() -> TestResult {
    // Sidebar navigation order exposes all 11 primary views
    assert_eq!(NavView::SIDEBAR_ORDER.len(), 11);
    for &view in NavView::SIDEBAR_ORDER {
        assert!(!view.title().is_empty());
        assert!(!view.short_icon().is_empty());
    }

    // Managed server EULA cannot be bypassed (`SRV-015`)
    let mut state = DesktopUiState::new(load_profiles_vec(), ThemeMode::Dark, true);
    assert!(!state.can_provision_managed_server());
    state.managed_draft.eula_accepted = true;
    assert!(state.can_provision_managed_server());

    // Update while tunnel active requires confirmation (`DESIGN.md` §7)
    let tmp = TempDirGuard::new("t088")?;
    let bridge = EngineBridge::new_with_local_app_data(tmp.0.clone())?;
    let mut snap = bridge.get_status()?;
    snap.tunnel_state = "Connected".to_owned();
    snap.players_seen.distinct_sources = 2;
    state.status = Some(snap);
    assert!(!state.request_managed_server_update("1.21.5".to_owned()));
    assert_eq!(
        state.confirm_dialog,
        Some(ConfirmDialogState::UpdateManagedServer {
            target_version: "1.21.5".to_owned(),
            players_seen: 2,
        })
    );

    // In-process JSON bridge calls work directly with zero HTTP server (`ADR-024`, `ADR-025`)
    let servers = bridge.invoke_json("GET", "/api/engine/servers", None)?;
    assert_eq!(servers.get("ok").and_then(|v| v.as_bool()), Some(true));
    let ts = bridge.invoke_json("GET", "/api/engine/tailscale/status", None)?;
    assert!(ts.get("backend_state").is_some());
    assert!(ts.get("forwarder_active").is_some());
    let rad = bridge.invoke_json("GET", "/api/engine/radmin/status", None)?;
    assert!(rad.get("adapter_present").is_some());
    assert!(rad.get("forwarder_active").is_some());
    let ag = bridge.invoke_json("GET", "/api/engine/agent/status", None)?;
    assert!(ag.get("paired").is_some());

    Ok(())
}

#[test]
fn app_icon_and_vector_icon_mapping_are_valid() {
    let icon = gtt_desktop::ui::build_app_icon();
    assert_eq!(icon.width, 64);
    assert_eq!(icon.height, 64);
    assert_eq!(icon.rgba.len(), 64 * 64 * 4);
    // Corner pixel (0, 0) must be transparent outside the rounded tile
    assert_eq!(icon.rgba.get(3).copied(), Some(0));
    // Center emblem area must contain opaque pixels
    let center_idx = (32 * 64 + 32) * 4 + 3;
    assert_eq!(icon.rgba.get(center_idx).copied(), Some(255));

    // Every navigation view maps to a distinct semantic vector icon
    let mut mapped = std::collections::HashSet::new();
    for &view in NavView::SIDEBAR_ORDER {
        assert!(mapped.insert(gtt_desktop::ui::icons::Icon::for_nav(view)));
    }
    assert!(mapped.insert(gtt_desktop::ui::icons::Icon::for_nav(NavView::Onboarding)));
    assert_eq!(mapped.len(), NavView::SIDEBAR_ORDER.len() + 1);
}
