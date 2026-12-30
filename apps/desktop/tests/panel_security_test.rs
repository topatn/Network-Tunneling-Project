//! Security and boundary tests for the desktop host-agent, loopback CSRF/Origin guards,
//! encrypted vault secret isolation, and safe server settings (`T-134`, `PNL-005`, `PNL-008`).

use std::error::Error;
use std::fs;
use std::io::Cursor;
use std::path::PathBuf;

use gtt_desktop::engine_bridge::EngineBridge;
use gtt_desktop::host_agent::{validate_control_plane_url, AGENT_CONFIG_FILE};
use gtt_desktop::http_server::{
    generate_session_token, is_allowed_loopback_origin, is_headless_session_request_allowed,
    read_http_request, verify_session_token, UI_SESSION_TOKEN_PREFIX,
};

type TestResult = Result<(), Box<dyn Error>>;

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(label: &str) -> Result<Self, std::io::Error> {
        let dir = std::env::temp_dir().join(format!(
            "gtt-desktop-{label}-{}",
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

#[test]
fn loopback_origin_guard_accepts_exact_port_and_rejects_foreign_origins() {
    assert!(is_allowed_loopback_origin(None, 5173));
    assert!(is_allowed_loopback_origin(
        Some("http://127.0.0.1:5173"),
        5173
    ));
    assert!(is_allowed_loopback_origin(
        Some("http://localhost:5173"),
        5173
    ));
    assert!(is_allowed_loopback_origin(Some("http://[::1]:5173"), 5173));

    assert!(!is_allowed_loopback_origin(
        Some("http://127.0.0.1:5174"),
        5173
    ));
    assert!(!is_allowed_loopback_origin(
        Some("https://127.0.0.1:5173"),
        5173
    ));
    assert!(!is_allowed_loopback_origin(
        Some("https://evil.example"),
        5173
    ));
    assert!(!is_allowed_loopback_origin(
        Some("http://localhost.evil.example:5173"),
        5173
    ));
    assert!(!is_allowed_loopback_origin(Some("null"), 5173));
}

#[test]
fn session_token_generation_verification_and_headless_origin_guard() {
    let tok_a = generate_session_token();
    let tok_b = generate_session_token();
    assert!(tok_a.starts_with(UI_SESSION_TOKEN_PREFIX));
    assert_ne!(tok_a, tok_b);
    assert!(tok_a.len() > 40);

    assert!(verify_session_token(Some(&tok_a), &tok_a));
    assert!(!verify_session_token(None, &tok_a));
    assert!(!verify_session_token(Some(""), &tok_a));
    assert!(!verify_session_token(Some(&tok_b), &tok_a));
    assert!(!verify_session_token(tok_a.get(..16), &tok_a));

    assert!(is_headless_session_request_allowed(None));
    assert!(!is_headless_session_request_allowed(Some(
        "http://127.0.0.1:5173"
    )));
    assert!(!is_headless_session_request_allowed(Some(
        "https://evil.example"
    )));
}

#[test]
fn read_http_request_parses_origin_and_session_header() -> TestResult {
    let raw = b"POST /api/engine/agent/status HTTP/1.1\r\nHost: 127.0.0.1:5173\r\nOrigin: http://127.0.0.1:5173\r\nX-GTT-Session: gtt_ui_sample123\r\nContent-Length: 2\r\n\r\n{}";
    let mut cursor = Cursor::new(raw.to_vec());
    let req = read_http_request(&mut cursor)?;
    assert_eq!(req.origin.as_deref(), Some("http://127.0.0.1:5173"));
    assert_eq!(req.session_token.as_deref(), Some("gtt_ui_sample123"));
    assert_eq!(req.body, b"{}");
    Ok(())
}

#[test]
fn control_plane_url_validation_requires_https_outside_loopback_dev() {
    assert_eq!(
        validate_control_plane_url("https://panel.example.com/")
            .ok()
            .as_deref(),
        Some("https://panel.example.com")
    );
    assert!(validate_control_plane_url("http://panel.example.com").is_err());
    assert!(validate_control_plane_url("javascript:alert(1)").is_err());
    assert!(validate_control_plane_url("https://panel.example.com/a b").is_err());
    assert!(validate_control_plane_url("").is_err());
    // Loopback HTTP is permitted under `#[cfg(any(debug_assertions, test))]`.
    assert!(validate_control_plane_url("http://127.0.0.1:8080").is_ok());
}

#[test]
fn bridge_keeps_all_secrets_out_of_plaintext_panel_config_and_blocks_protected_keys() -> TestResult
{
    let tmp = TempDirGuard::new("vault-isolation")?;
    let bridge = EngineBridge::new_with_local_app_data(tmp.0.clone())
        .map_err(|e| format!("failed to init bridge: {e}"))?;

    let agent_secret = "gtt_ha_unit_test_secret_token_do_not_persist_plain";
    let ts_secret = "tskey-api-unit-test-secret-do-not-persist-plain";
    let radmin_secret = "RadminRoomPassword_NotForPlaintext_99";

    let pair_body = serde_json::to_vec(&serde_json::json!({
        "control_plane_url": "https://panel.example.test",
        "agent_token": agent_secret,
        "server_id": "11111111-1111-4111-8111-111111111111"
    }))?;
    let (status, _, _) = bridge.handle_http_request("POST", "/api/engine/agent/pair", &pair_body);
    assert_eq!(status, 200);

    let ts_body = serde_json::to_vec(&serde_json::json!({ "api_token": ts_secret }))?;
    let (status, _, _) =
        bridge.handle_http_request("POST", "/api/engine/tailscale/token", &ts_body);
    assert_eq!(status, 200);

    let rad_body = serde_json::to_vec(&serde_json::json!({
        "network_name": "friends-mc-room",
        "password": radmin_secret
    }))?;
    let (status, _, _) = bridge.handle_http_request("POST", "/api/engine/radmin/config", &rad_body);
    assert_eq!(status, 200);

    // Non-secret config file exists and contains ZERO of the three secrets.
    let data_root = tmp.0.join("GTT");
    let config_text = fs::read_to_string(data_root.join(AGENT_CONFIG_FILE))?;
    assert!(config_text.contains("friends-mc-room"));
    assert!(!config_text.contains(agent_secret));
    assert!(!config_text.contains(ts_secret));
    assert!(!config_text.contains(radmin_secret));

    // Encrypted vault file exists on disk and does not store plaintext secrets.
    let vault_bytes = fs::read(data_root.join("vault").join("credentials.enc"))?;
    let vault_lossy = String::from_utf8_lossy(&vault_bytes);
    assert!(!vault_lossy.contains(agent_secret));
    assert!(!vault_lossy.contains(ts_secret));
    assert!(!vault_lossy.contains(radmin_secret));

    // Status endpoints never echo tokens or passwords.
    let (status, _, agent_status_bytes) =
        bridge.handle_http_request("GET", "/api/engine/agent/status", b"");
    assert_eq!(status, 200);
    let agent_status_str = String::from_utf8(agent_status_bytes)?;
    assert!(!agent_status_str.contains(agent_secret));

    // Radmin explicit copy-password route returns the vault-stored password for the local host.
    let (status, _, pw_bytes) =
        bridge.handle_http_request("POST", "/api/engine/radmin/copy-password", b"");
    assert_eq!(status, 200);
    let pw_json: serde_json::Value = serde_json::from_slice(&pw_bytes)?;
    assert_eq!(
        pw_json.get("password").and_then(|v| v.as_str()),
        Some(radmin_secret)
    );

    // Protected `server.properties` keys (`server-ip`, `enable-rcon`) are rejected.
    for (k, v) in [("server-ip", "0.0.0.0"), ("enable-rcon", "true")] {
        let patch = serde_json::to_vec(&serde_json::json!({ k: v }))?;
        let (st, _, _) = bridge.handle_http_request("POST", "/api/engine/server/settings", &patch);
        assert_eq!(st, 400, "expected protected key {k} to be rejected");
    }

    // Safe allow-listed setting writes cleanly and is readable.
    let ok_patch = serde_json::to_vec(&serde_json::json!({
        "motd": "Friends SMP",
        "max-players": "8"
    }))?;
    let (st, _, _) = bridge.handle_http_request("POST", "/api/engine/server/settings", &ok_patch);
    assert_eq!(st, 200);

    // Multi-line console commands are rejected.
    let bad_cmd = serde_json::to_vec(&serde_json::json!({ "command": "list\nstop" }))?;
    let (st, _, _) = bridge.handle_http_request("POST", "/api/engine/server/console", &bad_cmd);
    assert_eq!(st, 400);

    Ok(())
}

#[test]
fn separate_tailscale_and_radmin_ports_persist_and_reject_privileged_ports() -> TestResult {
    let tmp = TempDirGuard::new("overlay-ports")?;
    let bridge = EngineBridge::new_with_local_app_data(tmp.0.clone())
        .map_err(|e| format!("failed to init bridge: {e}"))?;

    // Privileged ports (< 1024) are rejected on both overlay configs.
    for bad_port in [0u16, 80, 1023] {
        let body = serde_json::to_vec(&serde_json::json!({ "port": bad_port }))?;
        let (st_ts, _, _) =
            bridge.handle_http_request("POST", "/api/engine/tailscale/config", &body);
        assert_eq!(st_ts, 400, "tailscale must reject port {bad_port}");
        let (st_rad, _, _) = bridge.handle_http_request("POST", "/api/engine/radmin/config", &body);
        assert_eq!(st_rad, 400, "radmin must reject port {bad_port}");
    }

    // Distinct non-privileged ports save independently and read back via status endpoints.
    let ts_cfg = serde_json::to_vec(&serde_json::json!({ "port": 25570 }))?;
    let (st, _, _) = bridge.handle_http_request("POST", "/api/engine/tailscale/config", &ts_cfg);
    assert_eq!(st, 200);

    let rad_cfg = serde_json::to_vec(&serde_json::json!({
        "network_name": "dual-port-room",
        "port": 25571
    }))?;
    let (st, _, _) = bridge.handle_http_request("POST", "/api/engine/radmin/config", &rad_cfg);
    assert_eq!(st, 200);

    let (st, _, ts_status_bytes) =
        bridge.handle_http_request("GET", "/api/engine/tailscale/status", b"");
    assert_eq!(st, 200);
    let ts_status: serde_json::Value = serde_json::from_slice(&ts_status_bytes)?;
    assert_eq!(
        ts_status.get("listen_port").and_then(|v| v.as_u64()),
        Some(25570)
    );

    let (st, _, rad_status_bytes) =
        bridge.handle_http_request("GET", "/api/engine/radmin/status", b"");
    assert_eq!(st, 200);
    let rad_status: serde_json::Value = serde_json::from_slice(&rad_status_bytes)?;
    assert_eq!(
        rad_status.get("listen_port").and_then(|v| v.as_u64()),
        Some(25571)
    );

    // Host agent accepts "both" simultaneous transport preference.
    let both_cfg = serde_json::to_vec(&serde_json::json!({ "preferred_transport": "both" }))?;
    let (st, _, _) = bridge.handle_http_request("POST", "/api/engine/agent/config", &both_cfg);
    assert_eq!(st, 200);

    // Individual stop endpoints return ok cleanly even when idle.
    let (st, _, _) = bridge.handle_http_request("POST", "/api/engine/tailscale/stop", b"{}");
    assert_eq!(st, 200);
    let (st, _, _) = bridge.handle_http_request("POST", "/api/engine/radmin/stop", b"{}");
    assert_eq!(st, 200);

    Ok(())
}

#[test]
fn multi_server_manager_creates_isolates_and_manages_separate_minecraft_servers() -> TestResult {
    let tmp = TempDirGuard::new("multi-server-mgr")?;
    let bridge = EngineBridge::new_with_local_app_data(tmp.0.clone())
        .map_err(|e| format!("failed to init bridge: {e}"))?;

    // 1. Create two separate Minecraft servers with auto-assigned unique local ports.
    let s1_req = serde_json::to_vec(&serde_json::json!({
        "display_name": "Friday Survival SMP",
        "preset": "smp",
        "memory_mb": 2048
    }))?;
    let (st, _, s1_bytes) = bridge.handle_http_request("POST", "/api/engine/servers", &s1_req);
    assert_eq!(st, 200);
    let s1: serde_json::Value = serde_json::from_slice(&s1_bytes)?;
    let s1_srv = s1.get("server").ok_or("missing server")?;
    assert_eq!(
        s1_srv.get("slug").and_then(|v| v.as_str()),
        Some("friday-survival-smp")
    );
    assert_eq!(
        s1_srv.get("local_port").and_then(|v| v.as_u64()),
        Some(25565)
    );
    assert_eq!(
        s1_srv.get("eula_accepted").and_then(|v| v.as_bool()),
        Some(false)
    );

    let s2_req = serde_json::to_vec(&serde_json::json!({
        "display_name": "Creative Sandbox",
        "slug": "creative-box",
        "preset": "creative",
        "memory_mb": 4096
    }))?;
    let (st, _, s2_bytes) = bridge.handle_http_request("POST", "/api/engine/servers", &s2_req);
    assert_eq!(st, 200);
    let s2: serde_json::Value = serde_json::from_slice(&s2_bytes)?;
    let s2_srv = s2.get("server").ok_or("missing server")?;
    assert_eq!(
        s2_srv.get("slug").and_then(|v| v.as_str()),
        Some("creative-box")
    );
    assert_eq!(
        s2_srv.get("local_port").and_then(|v| v.as_u64()),
        Some(25566)
    );
    assert_eq!(
        s2_srv.get("eula_accepted").and_then(|v| v.as_bool()),
        Some(false)
    );

    // 2. Reject duplicate slug, duplicate local port, and traversal slugs.
    let dup_port = serde_json::to_vec(&serde_json::json!({
        "display_name": "Port Clash",
        "local_port": 25565
    }))?;
    let (st, _, _) = bridge.handle_http_request("POST", "/api/engine/servers", &dup_port);
    assert_eq!(st, 400);

    let bad_slug = serde_json::to_vec(&serde_json::json!({
        "display_name": "Bad Slug",
        "slug": "../escape"
    }))?;
    let (st, _, _) = bridge.handle_http_request("POST", "/api/engine/servers", &bad_slug);
    assert_eq!(st, 400);

    // 3. Per-server EULA and 27-property settings stay completely isolated.
    let accept = serde_json::to_vec(&serde_json::json!({ "accepted": true }))?;
    let (st, _, _) = bridge.handle_http_request(
        "POST",
        "/api/engine/servers/friday-survival-smp/eula",
        &accept,
    );
    assert_eq!(st, 200);

    let (st, _, s2_check_bytes) =
        bridge.handle_http_request("GET", "/api/engine/servers/creative-box", b"");
    assert_eq!(st, 200);
    let s2_check: serde_json::Value = serde_json::from_slice(&s2_check_bytes)?;
    assert_eq!(
        s2_check
            .get("server")
            .and_then(|v| v.get("eula_accepted"))
            .and_then(|v| v.as_bool()),
        Some(false),
        "accepting EULA on server 1 must not accept EULA on server 2"
    );

    let patch_s1 = serde_json::to_vec(&serde_json::json!({
        "motd": "SMP Only MOTD",
        "view-distance": "12"
    }))?;
    let (st, _, _) = bridge.handle_http_request(
        "POST",
        "/api/engine/servers/friday-survival-smp/settings",
        &patch_s1,
    );
    assert_eq!(st, 200);

    // Protected keys remain locked per server.
    let bad_patch = serde_json::to_vec(&serde_json::json!({ "enable-rcon": "true" }))?;
    let (st, _, _) = bridge.handle_http_request(
        "POST",
        "/api/engine/servers/creative-box/settings",
        &bad_patch,
    );
    assert_eq!(st, 400);

    let (st, _, s1_cfg_bytes) = bridge.handle_http_request(
        "GET",
        "/api/engine/servers/friday-survival-smp/settings",
        b"",
    );
    assert_eq!(st, 200);
    let s1_cfg: serde_json::Value = serde_json::from_slice(&s1_cfg_bytes)?;
    let s1_set = s1_cfg.get("settings").ok_or("missing settings")?;
    assert_eq!(
        s1_set.get("motd").and_then(|v| v.as_str()),
        Some("SMP Only MOTD")
    );
    assert_eq!(
        s1_set.get("view_distance").and_then(|v| v.as_u64()),
        Some(12)
    );

    let (st, _, s2_cfg_bytes) =
        bridge.handle_http_request("GET", "/api/engine/servers/creative-box/settings", b"");
    assert_eq!(st, 200);
    let s2_cfg: serde_json::Value = serde_json::from_slice(&s2_cfg_bytes)?;
    let s2_set = s2_cfg.get("settings").ok_or("missing settings")?;
    assert_eq!(
        s2_set.get("gamemode").and_then(|v| v.as_str()),
        Some("creative"),
        "creative preset must stay isolated on creative-box"
    );
    assert_ne!(
        s2_set.get("motd").and_then(|v| v.as_str()),
        Some("SMP Only MOTD")
    );

    // 4. Per-server world backup and restore.
    let bkp_req = serde_json::to_vec(&serde_json::json!({ "label": "pre-dragon" }))?;
    let (st, _, bkp_bytes) = bridge.handle_http_request(
        "POST",
        "/api/engine/servers/friday-survival-smp/backups",
        &bkp_req,
    );
    assert_eq!(st, 200);
    let bkp: serde_json::Value = serde_json::from_slice(&bkp_bytes)?;
    let bkp_id = bkp
        .get("backup_id")
        .and_then(|v| v.as_str())
        .ok_or("missing backup_id")?;

    let restore_req = serde_json::to_vec(&serde_json::json!({ "backup_id": bkp_id }))?;
    let (st, _, _) = bridge.handle_http_request(
        "POST",
        "/api/engine/servers/friday-survival-smp/backups/restore",
        &restore_req,
    );
    assert_eq!(st, 200);

    // 5. Update metadata (RAM & ports) and delete only creative-box.
    let meta_req = serde_json::to_vec(&serde_json::json!({
        "display_name": "Creative Mega Build",
        "memory_mb": 6144,
        "local_port": 25575,
        "tailscale_port": 25575,
        "radmin_port": 25675
    }))?;
    let (st, _, meta_bytes) =
        bridge.handle_http_request("POST", "/api/engine/servers/creative-box/meta", &meta_req);
    assert_eq!(st, 200);
    let meta: serde_json::Value = serde_json::from_slice(&meta_bytes)?;
    let meta_srv = meta.get("server").ok_or("missing server")?;
    assert_eq!(
        meta_srv.get("local_port").and_then(|v| v.as_u64()),
        Some(25575)
    );
    assert_eq!(
        meta_srv.get("memory_mb").and_then(|v| v.as_u64()),
        Some(6144)
    );

    let del_req = serde_json::to_vec(&serde_json::json!({ "delete_files": true }))?;
    let (st, _, _) =
        bridge.handle_http_request("DELETE", "/api/engine/servers/creative-box", &del_req);
    assert_eq!(st, 200);

    let (st, _, list_bytes) = bridge.handle_http_request("GET", "/api/engine/servers", b"");
    assert_eq!(st, 200);
    let list: serde_json::Value = serde_json::from_slice(&list_bytes)?;
    let arr = list
        .get("servers")
        .and_then(|v| v.as_array())
        .ok_or("servers must be array")?;
    assert_eq!(arr.len(), 1);
    assert_eq!(
        arr.first()
            .and_then(|v| v.get("slug"))
            .and_then(|v| v.as_str()),
        Some("friday-survival-smp")
    );

    Ok(())
}

#[test]
fn terraria_server_creation_vault_password_settings_import_and_banlist_enforce_adr025() -> TestResult
{
    let tmp = TempDirGuard::new("terraria-bridge")?;
    let bridge = EngineBridge::new_with_local_app_data(tmp.0.clone())
        .map_err(|e| format!("failed to init bridge: {e}"))?;

    // 1. Pinned official Terraria sources endpoint.
    let (st, _, src_bytes) = bridge.handle_http_request("GET", "/api/engine/terraria/sources", b"");
    assert_eq!(st, 200);
    let src_json: serde_json::Value = serde_json::from_slice(&src_bytes)?;
    let releases = src_json
        .get("releases")
        .and_then(|v| v.as_array())
        .ok_or("releases must be array")?;
    assert!(releases.len() >= 3);
    assert!(releases
        .iter()
        .any(|r| r.get("version_digits").and_then(|v| v.as_str()) == Some("1462")));

    // 2. Create a Vanilla Terraria server: defaults to port 7777, no EULA gate.
    let create_req = serde_json::to_vec(&serde_json::json!({
        "display_name": "Boss Rush Co-op",
        "game_profile_id": "terraria",
        "preset": "expert-coop",
        "world_name": "MoonLordRun",
        "world_size": "medium",
        "max_players": 6
    }))?;
    let (st, _, create_bytes) =
        bridge.handle_http_request("POST", "/api/engine/servers", &create_req);
    assert_eq!(st, 200);
    let created: serde_json::Value = serde_json::from_slice(&create_bytes)?;
    let srv = created.get("server").ok_or("missing server")?;
    assert_eq!(
        srv.get("slug").and_then(|v| v.as_str()),
        Some("boss-rush-co-op")
    );
    assert_eq!(
        srv.get("game_profile_id").and_then(|v| v.as_str()),
        Some("terraria")
    );
    assert_eq!(srv.get("local_port").and_then(|v| v.as_u64()), Some(7777));
    assert_eq!(
        srv.get("eula_required").and_then(|v| v.as_bool()),
        Some(false)
    );
    assert_eq!(srv.get("has_binary").and_then(|v| v.as_bool()), Some(false));
    assert_eq!(
        srv.get("has_terraria_password").and_then(|v| v.as_bool()),
        Some(false)
    );

    // EULA route is rejected for Terraria servers.
    let (st, _, _) = bridge.handle_http_request(
        "POST",
        "/api/engine/servers/boss-rush-co-op/eula",
        b"{\"accepted\":true}",
    );
    assert_eq!(st, 400);

    // 3. Vault-only join password: zero plaintext in registry, agent config, serverconfig.txt, or GET response.
    let secret_pw = "TerrariaVaultOnlySecret_8842";
    let pw_req = serde_json::to_vec(&serde_json::json!({ "password": secret_pw }))?;
    let (st, _, pw_resp_bytes) = bridge.handle_http_request(
        "POST",
        "/api/engine/servers/boss-rush-co-op/terraria/password",
        &pw_req,
    );
    assert_eq!(st, 200);
    let pw_resp: serde_json::Value = serde_json::from_slice(&pw_resp_bytes)?;
    assert_eq!(
        pw_resp
            .get("has_terraria_password")
            .and_then(|v| v.as_bool()),
        Some(true)
    );

    let (st, _, detail_bytes) =
        bridge.handle_http_request("GET", "/api/engine/servers/boss-rush-co-op", b"");
    assert_eq!(st, 200);
    let detail_str = String::from_utf8(detail_bytes)?;
    assert!(!detail_str.contains(secret_pw));
    assert!(detail_str.contains("\"has_terraria_password\":true"));

    let data_root = tmp.0.join("GTT");
    let srv_dir = data_root.join("servers").join("boss-rush-co-op");
    let reg_text = fs::read_to_string(data_root.join("servers-registry.json"))?;
    let cfg_text = fs::read_to_string(srv_dir.join("serverconfig.txt"))?;
    assert!(!reg_text.contains(secret_pw));
    assert!(!cfg_text.contains(secret_pw));
    assert!(cfg_text.contains("ip=127.0.0.1"));
    assert!(cfg_text.contains("port=7777"));
    assert!(cfg_text.contains("upnp=0"));

    // Explicit host clipboard copy route retrieves vault password.
    let (st, _, copy_bytes) = bridge.handle_http_request(
        "POST",
        "/api/engine/servers/boss-rush-co-op/terraria/copy-password",
        b"",
    );
    assert_eq!(st, 200);
    let copy_json: serde_json::Value = serde_json::from_slice(&copy_bytes)?;
    assert_eq!(
        copy_json.get("password").and_then(|v| v.as_str()),
        Some(secret_pw)
    );

    // 4. Protected Terraria keys (`upnp`, `ip`, `password`, `worldpath`) are refused.
    for (k, v) in [
        ("upnp", "1"),
        ("ip", "0.0.0.0"),
        ("password", "leak"),
        ("worldpath", "C:\\Windows"),
    ] {
        let bad = serde_json::to_vec(&serde_json::json!({ k: v }))?;
        let (st, _, _) = bridge.handle_http_request(
            "POST",
            "/api/engine/servers/boss-rush-co-op/settings",
            &bad,
        );
        assert_eq!(
            st, 400,
            "expected protected Terraria key {k} to be rejected"
        );
    }

    // Safe allow-listed settings patch & operator read/patch helpers work cleanly.
    let ok_patch = serde_json::to_vec(&serde_json::json!({
        "motd": "Hardmode Prep",
        "difficulty": "master",
        "maxplayers": "10"
    }))?;
    let (st, _, _) = bridge.handle_http_request(
        "POST",
        "/api/engine/servers/boss-rush-co-op/settings",
        &ok_patch,
    );
    assert_eq!(st, 200);

    let op_read = bridge
        .read_terraria_settings_for_operator("boss-rush-co-op")
        .map_err(|e| format!("read_terraria_settings_for_operator failed: {e}"))?;
    assert_eq!(op_read.motd.as_deref(), Some("Hardmode Prep"));
    assert_eq!(op_read.difficulty.as_deref(), Some("master"));
    assert_eq!(op_read.max_players, Some(10));

    // 5. Local Steam-style TerrariaServer.exe import updates binary status.
    let steam_dir = tmp.0.join("FakeSteamTerraria");
    fs::create_dir_all(&steam_dir)?;
    let fake_exe = steam_dir.join("TerrariaServer.exe");
    fs::write(&fake_exe, b"MZ-fake-terraria-server-binary")?;
    let install_req = serde_json::to_vec(&serde_json::json!({
        "mode": "local",
        "local_path": fake_exe.to_string_lossy()
    }))?;
    let (st, _, inst_bytes) = bridge.handle_http_request(
        "POST",
        "/api/engine/servers/boss-rush-co-op/terraria/install",
        &install_req,
    );
    assert_eq!(st, 200);
    let inst_json: serde_json::Value = serde_json::from_slice(&inst_bytes)?;
    assert_eq!(inst_json.get("ok").and_then(|v| v.as_bool()), Some(true));

    // 6. Banlist redacts raw guest IPs (`PRIV-002`).
    fs::write(srv_dir.join("banlist.txt"), "//Griefer\n203.0.113.45\n")?;
    let (st, _, ban_bytes) =
        bridge.handle_http_request("GET", "/api/engine/servers/boss-rush-co-op/banlist", b"");
    assert_eq!(st, 200);
    let ban_str = String::from_utf8(ban_bytes)?;
    assert!(ban_str.contains("Griefer"));
    assert!(!ban_str.contains("203.0.113.45"));

    // 7. World backup & restore targets `worlds/`.
    fs::write(srv_dir.join("worlds").join("MoonLordRun.wld"), b"wld-v1")?;
    let (st, _, bkp_bytes) = bridge.handle_http_request(
        "POST",
        "/api/engine/servers/boss-rush-co-op/backups",
        b"{\"label\":\"pre-wall\"}",
    );
    assert_eq!(st, 200);
    let bkp_json: serde_json::Value = serde_json::from_slice(&bkp_bytes)?;
    let bkp_id = bkp_json
        .get("backup_id")
        .and_then(|v| v.as_str())
        .ok_or("missing backup_id")?;
    fs::write(srv_dir.join("worlds").join("MoonLordRun.wld"), b"wld-v2")?;
    let restore_req = serde_json::to_vec(&serde_json::json!({ "backup_id": bkp_id }))?;
    let (st, _, _) = bridge.handle_http_request(
        "POST",
        "/api/engine/servers/boss-rush-co-op/backups/restore",
        &restore_req,
    );
    assert_eq!(st, 200);
    assert_eq!(
        fs::read(srv_dir.join("worlds").join("MoonLordRun.wld"))?,
        b"wld-v1"
    );

    // 8. Deleting server also purges its vault password.
    let (st, _, _) = bridge.handle_http_request(
        "DELETE",
        "/api/engine/servers/boss-rush-co-op",
        b"{\"delete_files\":true}",
    );
    assert_eq!(st, 200);
    let (st, _, _) = bridge.handle_http_request(
        "POST",
        "/api/engine/servers/boss-rush-co-op/terraria/copy-password",
        b"",
    );
    assert_eq!(st, 400);

    Ok(())
}

#[test]
fn terraria_world_import_linked_two_way_sync_and_daily_backup_retention() -> TestResult {
    let tmp = TempDirGuard::new("terraria-world-daily")?;
    let bridge = EngineBridge::new_with_local_app_data(tmp.0.clone())
        .map_err(|e| format!("failed to init bridge: {e}"))?;

    // 1. Local worlds discovery route responds 200.
    let (st, _, worlds_bytes) =
        bridge.handle_http_request("GET", "/api/engine/terraria/worlds", b"");
    assert_eq!(st, 200);
    let worlds_json: serde_json::Value = serde_json::from_slice(&worlds_bytes)?;
    assert!(worlds_json
        .get("worlds")
        .and_then(|v| v.as_array())
        .is_some());

    // 2. Create Terraria server.
    let create_req = serde_json::to_vec(&serde_json::json!({
        "display_name": "Linked Save Co-op",
        "slug": "linked-coop",
        "game_profile_id": "terraria"
    }))?;
    let (st, _, _) = bridge.handle_http_request("POST", "/api/engine/servers", &create_req);
    assert_eq!(st, 200);

    // 3. Import an existing external `.wld` file with two-way sync linked.
    let external_dir = tmp.0.join("SinglePlayerWorlds");
    fs::create_dir_all(&external_dir)?;
    let external_wld = external_dir.join("MyMainWorld.wld");
    fs::write(&external_wld, b"wld-singleplayer-v1")?;

    let imp_req = serde_json::to_vec(&serde_json::json!({
        "source_path": external_wld.to_string_lossy(),
        "link_sync": true
    }))?;
    let (st, _, imp_bytes) = bridge.handle_http_request(
        "POST",
        "/api/engine/servers/linked-coop/terraria/world/import",
        &imp_req,
    );
    assert_eq!(st, 200);
    let imp_json: serde_json::Value = serde_json::from_slice(&imp_bytes)?;
    assert_eq!(
        imp_json
            .get("imported")
            .and_then(|v| v.get("world_name"))
            .and_then(|v| v.as_str()),
        Some("MyMainWorld")
    );

    let confined_wld = tmp
        .0
        .join("GTT")
        .join("servers")
        .join("linked-coop")
        .join("worlds")
        .join("MyMainWorld.wld");
    assert_eq!(fs::read(&confined_wld)?, b"wld-singleplayer-v1");

    // 4. Simulate server progress and sync back to original `.wld` via /terraria/world/sync.
    fs::write(&confined_wld, b"wld-multiplayer-v2")?;
    let sync_req = serde_json::to_vec(&serde_json::json!({ "direction": "push" }))?;
    let (st, _, sync_bytes) = bridge.handle_http_request(
        "POST",
        "/api/engine/servers/linked-coop/terraria/world/sync",
        &sync_req,
    );
    assert_eq!(st, 200);
    let sync_json: serde_json::Value = serde_json::from_slice(&sync_bytes)?;
    assert_eq!(
        sync_json
            .get("sync")
            .and_then(|v| v.get("outcome"))
            .and_then(|v| v.as_str()),
        Some("pushed_to_source")
    );
    assert_eq!(fs::read(&external_wld)?, b"wld-multiplayer-v2");

    // 5. Create a manual backup, set daily retention to 2, and run 3 daily backups on consecutive dates.
    let (st, _, man_bytes) = bridge.handle_http_request(
        "POST",
        "/api/engine/servers/linked-coop/backups",
        b"{\"label\":\"manual-keep\"}",
    );
    assert_eq!(st, 200);
    let man_id = serde_json::from_slice::<serde_json::Value>(&man_bytes)?
        .get("backup_id")
        .and_then(|v| v.as_str())
        .ok_or("missing manual backup_id")?
        .to_owned();

    let pol_req = serde_json::to_vec(&serde_json::json!({
        "daily_backup_enabled": true,
        "daily_backup_retention": 2
    }))?;
    let (st, _, _) = bridge.handle_http_request(
        "POST",
        "/api/engine/servers/linked-coop/backups/policy",
        &pol_req,
    );
    assert_eq!(st, 200);

    // Day 1 runs once, second call on Day 1 is a no-op (idempotent once-per-day).
    let day1_first = bridge.run_due_daily_backups("2026-12-21");
    assert_eq!(day1_first.len(), 1);
    let day1_second = bridge.run_due_daily_backups("2026-12-21");
    assert!(day1_second.is_empty());

    // Day 2 & Day 3 create new daily backups, push latest confined `.wld`, and prune Day 1 while preserving manual backup!
    fs::write(&confined_wld, b"wld-multiplayer-v3-day3")?;
    assert_eq!(bridge.run_due_daily_backups("2026-12-22").len(), 1);
    assert_eq!(bridge.run_due_daily_backups("2026-12-23").len(), 1);
    assert_eq!(fs::read(&external_wld)?, b"wld-multiplayer-v3-day3");

    let backups_dir = tmp
        .0
        .join("GTT")
        .join("servers")
        .join("linked-coop")
        .join("backups");
    assert!(
        backups_dir.join(&man_id).is_dir(),
        "manual backup must never be pruned"
    );
    assert!(backups_dir.join("daily-2026-12-23").is_dir());
    assert!(backups_dir.join("daily-2026-12-22").is_dir());
    assert!(
        !backups_dir.join("daily-2026-12-21").exists(),
        "oldest daily backup must be pruned beyond retention"
    );

    // 6. Unlink clears link metadata without deleting GTT's confined `.wld`.
    let (st, _, un_bytes) = bridge.handle_http_request(
        "POST",
        "/api/engine/servers/linked-coop/terraria/world/unlink",
        b"{}",
    );
    assert_eq!(st, 200);
    let un_json: serde_json::Value = serde_json::from_slice(&un_bytes)?;
    assert_eq!(
        un_json
            .get("server")
            .and_then(|v| v.get("linked_world_sync"))
            .and_then(|v| v.as_bool()),
        Some(false)
    );
    assert!(confined_wld.is_file());

    Ok(())
}

#[test]
fn repro_world_sync_guards_worldname_change_and_avoids_redundant_io() -> TestResult {
    let tmp = TempDirGuard::new("terraria-repro-guards")?;
    let bridge = EngineBridge::new_with_local_app_data(tmp.0.clone())
        .map_err(|e| format!("failed to init bridge: {e}"))?;

    let create_req = serde_json::to_vec(&serde_json::json!({
        "display_name": "Guard Co-op",
        "slug": "guard-coop",
        "game_profile_id": "terraria"
    }))?;
    let (st, _, _) = bridge.handle_http_request("POST", "/api/engine/servers", &create_req);
    assert_eq!(st, 200);

    let external_dir = tmp.0.join("SinglePlayer");
    fs::create_dir_all(&external_dir)?;
    let external_wld = external_dir.join("OriginalWorld.wld");
    fs::write(&external_wld, b"original-singleplayer-save")?;

    let imp_req = serde_json::to_vec(&serde_json::json!({
        "source_path": external_wld.to_string_lossy(),
        "link_sync": true
    }))?;
    let (st, _, _) = bridge.handle_http_request(
        "POST",
        "/api/engine/servers/guard-coop/terraria/world/import",
        &imp_req,
    );
    assert_eq!(st, 200);

    // 1. Pre-existing `backups/daily-2026-12-25` on disk (e.g. crash before registry save)
    //    must be recognized and NOT overwritten by `run_due_daily_backups`.
    let backups_dir = tmp
        .0
        .join("GTT")
        .join("servers")
        .join("guard-coop")
        .join("backups");
    let pre_existing_daily = backups_dir.join("daily-2026-12-25");
    fs::create_dir_all(&pre_existing_daily)?;
    fs::write(
        pre_existing_daily.join("OriginalWorld.wld"),
        b"existing-daily-snapshot",
    )?;
    let _ = bridge.run_due_daily_backups("2026-12-25");
    assert_eq!(
        fs::read(pre_existing_daily.join("OriginalWorld.wld"))?,
        b"existing-daily-snapshot",
        "existing daily-YYYY-MM-DD directory must not be re-copied on non-forced daily tick"
    );

    // 2. Changing `worldname` after linking must refuse pushing a different world over `OriginalWorld.wld`.
    let patch_req = serde_json::to_vec(&serde_json::json!({ "world_name": "OtherWorld" }))?;
    let (st, _, _) = bridge.handle_http_request(
        "POST",
        "/api/engine/servers/guard-coop/settings",
        &patch_req,
    );
    assert_eq!(st, 200);
    let other_wld = tmp
        .0
        .join("GTT")
        .join("servers")
        .join("guard-coop")
        .join("worlds")
        .join("OtherWorld.wld");
    fs::write(&other_wld, b"totally-different-world")?;

    let sync_req = serde_json::to_vec(&serde_json::json!({ "direction": "push" }))?;
    let (st, _, _) = bridge.handle_http_request(
        "POST",
        "/api/engine/servers/guard-coop/terraria/world/sync",
        &sync_req,
    );
    assert_eq!(
        st, 400,
        "sync must refuse overwriting linked external .wld after worldname changed"
    );
    assert_eq!(
        fs::read(&external_wld)?,
        b"original-singleplayer-save",
        "linked external world must remain untouched when worldname changed"
    );

    Ok(())
}

#[test]
fn repro_failed_daily_backup_backs_off_instead_of_retrying_every_tick() -> TestResult {
    let tmp = TempDirGuard::new("daily-backoff-repro")?;
    let bridge = EngineBridge::new_with_local_app_data(tmp.0.clone())
        .map_err(|e| format!("failed to init bridge: {e}"))?;

    let create_req = serde_json::to_vec(&serde_json::json!({
        "display_name": "Backoff Test",
        "slug": "backoff-srv",
        "game_profile_id": "terraria"
    }))?;
    let (st, _, _) = bridge.handle_http_request("POST", "/api/engine/servers", &create_req);
    assert_eq!(st, 200);

    let srv_dir = tmp.0.join("GTT").join("servers").join("backoff-srv");
    fs::write(srv_dir.join("worlds").join("GTT_World.wld"), b"world-data")?;

    // Replace `backups` directory with a regular file to force daily backup failure.
    let backups_path = srv_dir.join("backups");
    fs::remove_dir_all(&backups_path)?;
    fs::write(&backups_path, b"blocker-file")?;

    // First due check fails and must engage per-server failure backoff.
    let first = bridge.run_due_daily_backups("2026-12-26");
    assert!(first.is_empty());

    // Immediately restore `backups` as a valid directory; the next immediate due check
    // must still skip due to failure backoff (instead of hammering disk every 60s).
    fs::remove_file(&backups_path)?;
    fs::create_dir_all(&backups_path)?;
    let second = bridge.run_due_daily_backups("2026-12-26");
    assert!(
        second.is_empty(),
        "failed daily backup must back off instead of retrying immediately on next tick"
    );

    // Explicit manual `force: true` run bypasses failure backoff and succeeds.
    let force_req = serde_json::to_vec(&serde_json::json!({
        "date": "2026-12-26",
        "force": true
    }))?;
    let (st, _, _) = bridge.handle_http_request(
        "POST",
        "/api/engine/servers/backoff-srv/backups/run-daily",
        &force_req,
    );
    assert_eq!(st, 200);
    assert!(backups_path.join("daily-2026-12-26").is_dir());

    Ok(())
}

#[test]
fn repro_sidebar_console_logs_route_reaches_server_registry_servers() -> TestResult {
    let tmp = TempDirGuard::new("console-registry-repro")?;
    let bridge = EngineBridge::new_with_local_app_data(tmp.0.clone())
        .map_err(|e| format!("failed to init bridge: {e}"))?;

    // Create a server in ServerRegistry (not in legacy inner.lifecycle).
    let create_req = serde_json::to_vec(&serde_json::json!({
        "display_name": "Console Registry Test",
        "slug": "con-srv",
        "game_profile_id": "terraria"
    }))?;
    let (st, _, _) = bridge.handle_http_request("POST", "/api/engine/servers", &create_req);
    assert_eq!(st, 200);

    let srv_dir = tmp.0.join("GTT").join("servers").join("con-srv");
    fs::create_dir_all(srv_dir.join("bin"))?;
    fs::write(srv_dir.join("bin").join("TerrariaServer.exe"), b"MZ-fake")?;
    fs::write(
        srv_dir.join("server.log"),
        "Terraria Server v1.4.6.2\n: Server started\n: password HiddenJoinSecret99\n",
    )?;

    // Reload bridge so ServerRegistry recovers `con-srv` logs from disk.
    let bridge2 = EngineBridge::new_with_local_app_data(tmp.0.clone())
        .map_err(|e| format!("failed to reload bridge: {e}"))?;

    // Sidebar Whitelist & Console calls GET /api/engine/server/logs; it must resolve the registered
    // server from ServerRegistry instead of returning empty logs from the unused legacy supervisor.
    let (st, _, logs_bytes) = bridge2.handle_http_request("GET", "/api/engine/server/logs", b"");
    assert_eq!(st, 200);
    let logs_json: serde_json::Value = serde_json::from_slice(&logs_bytes)?;
    let lines = logs_json
        .get("lines")
        .and_then(|v| v.as_array())
        .ok_or("missing lines array")?;
    assert!(
        lines
            .iter()
            .any(|l| l.as_str().is_some_and(|s| s.contains("Server started"))),
        "sidebar /api/engine/server/logs must return logs from ServerRegistry, got {lines:?}"
    );
    let joined = format!("{lines:?}");
    assert!(
        !joined.contains("HiddenJoinSecret99"),
        "echoed Terraria password command must be redacted from logs"
    );

    Ok(())
}

#[test]
fn tmodloader_create_link_runtime_mods_and_hardening_end_to_end() -> TestResult {
    let tmp = TempDirGuard::new("tmodloader-e2e")?;
    let bridge = EngineBridge::new_with_local_app_data(tmp.0.clone())
        .map_err(|e| format!("failed to init bridge: {e}"))?;

    // 1. Sources and worlds endpoints succeed.
    let (st, _, src_bytes) =
        bridge.handle_http_request("GET", "/api/engine/tmodloader/sources", b"");
    assert_eq!(st, 200);
    let src_json: serde_json::Value = serde_json::from_slice(&src_bytes)?;
    assert_eq!(
        src_json
            .get("required_dotnet_major")
            .and_then(|v| v.as_u64()),
        Some(8)
    );
    let (st, _, w_bytes) = bridge.handle_http_request("GET", "/api/engine/tmodloader/worlds", b"");
    assert_eq!(st, 200);
    let w_json: serde_json::Value = serde_json::from_slice(&w_bytes)?;
    assert!(w_json.get("worlds").and_then(|v| v.as_array()).is_some());

    // 2. Create a modded tModLoader server.
    let create_req = serde_json::to_vec(&serde_json::json!({
        "display_name": "Calamity Co-op",
        "game_profile_id": "tmodloader",
        "preset": "expert-coop",
        "world_name": "CalamityWorld",
        "world_size": "large"
    }))?;
    let (st, _, create_bytes) =
        bridge.handle_http_request("POST", "/api/engine/servers", &create_req);
    assert_eq!(st, 200);
    let created: serde_json::Value = serde_json::from_slice(&create_bytes)?;
    let srv = created.get("server").ok_or("missing server")?;
    assert_eq!(
        srv.get("game_profile_id").and_then(|v| v.as_str()),
        Some("tmodloader")
    );
    assert_eq!(
        srv.get("slug").and_then(|v| v.as_str()),
        Some("calamity-co-op")
    );
    assert_eq!(srv.get("local_port").and_then(|v| v.as_u64()), Some(7777));
    assert_eq!(
        srv.get("eula_required").and_then(|v| v.as_bool()),
        Some(false)
    );
    assert_eq!(srv.get("has_binary").and_then(|v| v.as_bool()), Some(false));

    // Verify hardened serverconfig.txt locks ip, upnp, and modpath.
    let srv_dir = tmp.0.join("GTT").join("servers").join("calamity-co-op");
    let cfg_raw = fs::read_to_string(srv_dir.join("serverconfig.txt"))?;
    assert!(cfg_raw.contains("ip=127.0.0.1"));
    assert!(cfg_raw.contains("upnp=0"));
    assert!(cfg_raw.contains("modpath="));

    // Protected key `modpath` cannot be modified via settings API.
    let bad_modpath = serde_json::to_vec(&serde_json::json!({ "modpath": "C:\\Evil" }))?;
    let (st, _, _) = bridge.handle_http_request(
        "POST",
        "/api/engine/servers/calamity-co-op/settings",
        &bad_modpath,
    );
    assert_eq!(st, 400);

    // 3. Link a fake local Steam tModLoader install (read-only) with bundled dotnet/8.0.0.
    let fake_steam_tml = tmp.0.join("FakeSteamTml");
    fs::create_dir_all(fake_steam_tml.join("dotnet").join("8.0.0"))?;
    fs::write(fake_steam_tml.join("tModLoader.dll"), b"fake-tml-dll")?;
    let dotnet_exe_name = if cfg!(windows) {
        "dotnet.exe"
    } else {
        "dotnet"
    };
    fs::write(
        fake_steam_tml
            .join("dotnet")
            .join("8.0.0")
            .join(dotnet_exe_name),
        b"fake-dotnet",
    )?;
    let link_req = serde_json::to_vec(&serde_json::json!({
        "mode": "local_link",
        "install_dir": fake_steam_tml.display().to_string()
    }))?;
    let (st, _, link_bytes) = bridge.handle_http_request(
        "POST",
        "/api/engine/servers/calamity-co-op/tmodloader/install",
        &link_req,
    );
    assert_eq!(st, 200);
    let link_json: serde_json::Value = serde_json::from_slice(&link_bytes)?;
    assert_eq!(
        link_json.get("dotnet_major").and_then(|v| v.as_u64()),
        Some(8)
    );

    // 4. Import a .tmod file, verify list, toggle off, and remove.
    let fake_mod = tmp.0.join("CalamityMod.tmod");
    fs::write(&fake_mod, b"TMOD-fake-bytes")?;
    let imp_req = serde_json::to_vec(&serde_json::json!({
        "source_path": fake_mod.display().to_string(),
        "enable": true
    }))?;
    let (st, _, _) = bridge.handle_http_request(
        "POST",
        "/api/engine/servers/calamity-co-op/tmodloader/mods/import",
        &imp_req,
    );
    assert_eq!(st, 200);

    let (st, _, mods_bytes) = bridge.handle_http_request(
        "GET",
        "/api/engine/servers/calamity-co-op/tmodloader/mods",
        b"",
    );
    assert_eq!(st, 200);
    let mods_json: serde_json::Value = serde_json::from_slice(&mods_bytes)?;
    let installed = mods_json
        .get("mods")
        .and_then(|m| m.get("installed"))
        .and_then(|a| a.as_array())
        .ok_or("missing mods.installed")?;
    assert_eq!(installed.len(), 1);
    assert_eq!(
        installed
            .first()
            .and_then(|m| m.get("mod_name"))
            .and_then(|v| v.as_str()),
        Some("CalamityMod")
    );
    assert_eq!(
        installed
            .first()
            .and_then(|m| m.get("enabled"))
            .and_then(|v| v.as_bool()),
        Some(true)
    );

    // Server detail now reports has_binary=true, installed_mod_count=1, enabled_mod_count=1.
    let (st, _, det_bytes) =
        bridge.handle_http_request("GET", "/api/engine/servers/calamity-co-op", b"");
    assert_eq!(st, 200);
    let det_json: serde_json::Value = serde_json::from_slice(&det_bytes)?;
    let det_srv = det_json.get("server").ok_or("missing detail server")?;
    assert_eq!(
        det_srv.get("has_binary").and_then(|v| v.as_bool()),
        Some(true)
    );
    assert_eq!(
        det_srv.get("installed_mod_count").and_then(|v| v.as_u64()),
        Some(1)
    );
    assert_eq!(
        det_srv.get("enabled_mod_count").and_then(|v| v.as_u64()),
        Some(1)
    );

    let tog_req = serde_json::to_vec(&serde_json::json!({
        "mod_name": "CalamityMod",
        "enabled": false
    }))?;
    let (st, _, _) = bridge.handle_http_request(
        "POST",
        "/api/engine/servers/calamity-co-op/tmodloader/mods/toggle",
        &tog_req,
    );
    assert_eq!(st, 200);

    let del_req = serde_json::to_vec(&serde_json::json!({ "mod_name": "CalamityMod" }))?;
    let (st, _, del_bytes) = bridge.handle_http_request(
        "DELETE",
        "/api/engine/servers/calamity-co-op/tmodloader/mods",
        &del_req,
    );
    assert_eq!(st, 200);
    let del_json: serde_json::Value = serde_json::from_slice(&del_bytes)?;
    let remaining = del_json
        .get("mods")
        .and_then(|m| m.get("installed"))
        .and_then(|a| a.as_array())
        .ok_or("missing remaining mods")?;
    assert!(remaining.is_empty());

    Ok(())
}
