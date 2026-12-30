//! Permanent regression tests verifying every UI <-> EngineBridge route, payload schema, and
//! response parser (`apps/desktop/src/ui/commands.rs`) against a real in-process `EngineBridge`.

use std::error::Error;
use std::fs;
use std::path::PathBuf;

use gtt_desktop::engine_bridge::EngineBridge;
use gtt_desktop::ui::commands::{
    delete_server_cmd, delete_tailscale_invite_cmd, extract_settings_map, managed_backup_cmd,
    managed_provision_cmd, mojang_download_cmd, parse_backup_summaries, parse_tmodloader_mods,
    resolve_mojang_version_url, save_tailscale_port_cmd, save_tailscale_token_cmd,
    server_backup_policy_cmd, server_banlist_cmd, server_set_eula_cmd, server_update_meta_cmd,
    terraria_copy_password_cmd, terraria_import_world_cmd, terraria_install_local_cmd,
    terraria_install_zip_cmd, terraria_world_sync_cmd, terraria_world_unlink_cmd,
    tmodloader_import_mod_cmd, tmodloader_import_modpack_cmd, tmodloader_install_zip_cmd,
    tmodloader_link_local_cmd, tmodloader_list_mods_cmd, tmodloader_remove_mod_cmd,
    tmodloader_resync_mods_cmd, tmodloader_toggle_mod_cmd,
};
use gtt_desktop::ui::worker::WorkerCommand;

type TestResult = Result<(), Box<dyn Error>>;

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(label: &str) -> Result<Self, std::io::Error> {
        let dir = std::env::temp_dir().join(format!(
            "gtt-contract-verify-{label}-{}",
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

fn run_cmd(bridge: &EngineBridge, cmd: WorkerCommand) -> Result<serde_json::Value, String> {
    match cmd {
        WorkerCommand::InvokeJson {
            method, path, body, ..
        } => bridge.invoke_json(method, &path, body.as_ref()),
        other => Err(format!("unexpected non-JSON command: {other:?}")),
    }
}

#[test]
fn settings_roundtrip_works_for_minecraft_and_terraria() -> TestResult {
    let tmp = TempDirGuard::new("settings-rt")?;
    let bridge = EngineBridge::new_with_local_app_data(tmp.0.clone())?;

    // 1. Minecraft server settings GET -> extract_settings_map(is_terraria=false) -> POST
    let mc = bridge.invoke_json(
        "POST",
        "/api/engine/servers",
        Some(&serde_json::json!({
            "display_name": "Contract MC",
            "game_profile_id": "minecraft-java"
        })),
    )?;
    let mc_slug = mc
        .get("server")
        .and_then(|s| s.get("slug"))
        .and_then(|s| s.as_str())
        .ok_or("missing mc slug")?
        .to_owned();

    let mc_get = bridge.invoke_json(
        "GET",
        &format!("/api/engine/servers/{mc_slug}/settings"),
        None,
    )?;
    let mut mc_map = extract_settings_map(&mc_get, false);
    assert!(mc_map.contains_key("max-players"));
    assert!(mc_map.contains_key("allow-flight"));
    mc_map.insert("motd".to_owned(), "Native App Verified".to_owned());
    let mc_save = bridge.invoke_json(
        "POST",
        &format!("/api/engine/servers/{mc_slug}/settings"),
        Some(&serde_json::to_value(&mc_map)?),
    )?;
    assert_eq!(mc_save.get("ok").and_then(|v| v.as_bool()), Some(true));

    // 2. Legacy /api/engine/server/settings GET -> extract -> POST
    let leg_get = bridge.invoke_json("GET", "/api/engine/server/settings", None)?;
    let leg_map = extract_settings_map(&leg_get, false);
    let leg_save = bridge.invoke_json(
        "POST",
        "/api/engine/server/settings",
        Some(&serde_json::to_value(&leg_map)?),
    )?;
    assert_eq!(leg_save.get("ok").and_then(|v| v.as_bool()), Some(true));

    // 3. Terraria server settings GET -> extract_settings_map(is_terraria=true) -> POST
    let ter = bridge.invoke_json(
        "POST",
        "/api/engine/servers",
        Some(&serde_json::json!({
            "display_name": "Contract Terraria",
            "game_profile_id": "terraria"
        })),
    )?;
    let ter_slug = ter
        .get("server")
        .and_then(|s| s.get("slug"))
        .and_then(|s| s.as_str())
        .ok_or("missing ter slug")?
        .to_owned();

    let ter_get = bridge.invoke_json(
        "GET",
        &format!("/api/engine/servers/{ter_slug}/settings"),
        None,
    )?;
    let mut ter_map = extract_settings_map(&ter_get, true);
    ter_map.insert("motd".to_owned(), "Terraria Native Verified".to_owned());
    let ter_save = bridge.invoke_json(
        "POST",
        &format!("/api/engine/servers/{ter_slug}/settings"),
        Some(&serde_json::to_value(&ter_map)?),
    )?;
    assert_eq!(ter_save.get("ok").and_then(|v| v.as_bool()), Some(true));

    Ok(())
}

#[test]
fn tailscale_token_terraria_tmodloader_eula_backups_and_delete_contracts() -> TestResult {
    let tmp = TempDirGuard::new("full-contracts")?;
    let bridge = EngineBridge::new_with_local_app_data(tmp.0.clone())?;

    // Bug #9: Tailscale API token save uses `api_token`
    let ts_saved = run_cmd(&bridge, save_tailscale_token_cmd("tskey-api-contract-test"))?;
    assert_eq!(
        ts_saved
            .get("api_token_configured")
            .and_then(|v| v.as_bool()),
        Some(true)
    );

    // Create Terraria & tModLoader & Minecraft servers
    let ter = bridge.invoke_json(
        "POST",
        "/api/engine/servers",
        Some(&serde_json::json!({
            "display_name": "Terraria Box",
            "game_profile_id": "terraria"
        })),
    )?;
    let ter_slug = ter
        .get("server")
        .and_then(|s| s.get("slug"))
        .and_then(|s| s.as_str())
        .ok_or("missing ter slug")?
        .to_owned();

    let tml = bridge.invoke_json(
        "POST",
        "/api/engine/servers",
        Some(&serde_json::json!({
            "display_name": "tMod Box",
            "game_profile_id": "tmodloader"
        })),
    )?;
    let tml_slug = tml
        .get("server")
        .and_then(|s| s.get("slug"))
        .and_then(|s| s.as_str())
        .ok_or("missing tml slug")?
        .to_owned();

    let mc = bridge.invoke_json(
        "POST",
        "/api/engine/servers",
        Some(&serde_json::json!({
            "display_name": "MC Box",
            "game_profile_id": "minecraft-java"
        })),
    )?;
    let mc_slug = mc
        .get("server")
        .and_then(|s| s.get("slug"))
        .and_then(|s| s.as_str())
        .ok_or("missing mc slug")?
        .to_owned();

    // Bug #1 & #2: Routes exist (return validation error for missing file, NEVER `not_found`)
    let ter_inst = run_cmd(
        &bridge,
        terraria_install_local_cmd(&ter_slug, "C:\\does-not-exist\\TerrariaServer.exe"),
    );
    assert_ne!(
        ter_inst.as_ref().err().map(String::as_str),
        Some("not_found")
    );

    let tml_link = run_cmd(
        &bridge,
        tmodloader_link_local_cmd(&tml_slug, "C:\\does-not-exist\\tModLoader"),
    );
    assert_ne!(
        tml_link.as_ref().err().map(String::as_str),
        Some("not_found")
    );

    let ter_world = run_cmd(
        &bridge,
        terraria_import_world_cmd(&ter_slug, "C:\\does-not-exist\\Test.wld"),
    );
    assert_ne!(
        ter_world.as_ref().err().map(String::as_str),
        Some("not_found")
    );

    // Bug #3 & #10: tModLoader mods list/import/toggle routes & response parser
    let mods_resp = run_cmd(&bridge, tmodloader_list_mods_cmd(&tml_slug))?;
    assert_eq!(mods_resp.get("ok").and_then(|v| v.as_bool()), Some(true));
    let (installed, missing) = parse_tmodloader_mods(&mods_resp);
    assert!(installed.is_empty());
    assert!(missing.is_empty());

    let mod_imp = run_cmd(
        &bridge,
        tmodloader_import_mod_cmd(&tml_slug, "C:\\does-not-exist\\Example.tmod"),
    );
    assert_ne!(
        mod_imp.as_ref().err().map(String::as_str),
        Some("not_found")
    );

    let mod_tog = run_cmd(
        &bridge,
        tmodloader_toggle_mod_cmd(&tml_slug, "ExampleMod", true),
    );
    assert_ne!(
        mod_tog.as_ref().err().map(String::as_str),
        Some("not_found")
    );

    // Bug #4: Mojang version URL resolution + EULA persistence + download schema validation
    let manifest_entries = vec![serde_json::json!({
        "id": "1.21.4",
        "url": "https://piston-meta.mojang.com/v1/packages/example/1.21.4.json"
    })];
    let resolved_url = resolve_mojang_version_url(&manifest_entries, "1.21.4", "")
        .ok_or("expected resolved Mojang URL")?;
    assert!(resolved_url.starts_with("https://piston-meta.mojang.com/"));

    let eula_resp = run_cmd(&bridge, server_set_eula_cmd(&mc_slug, true))?;
    assert_eq!(eula_resp.get("ok").and_then(|v| v.as_bool()), Some(true));

    // Reject non-Mojang URL (proving route accepted `version_id` + `version_url` schema!)
    let bad_dl = run_cmd(
        &bridge,
        mojang_download_cmd(Some(&mc_slug), "1.21.4", "https://evil.example/fake.json"),
    );
    assert!(bad_dl
        .as_ref()
        .err()
        .map(|e| e.contains("allow-listed") || e.contains("Mojang"))
        .unwrap_or(false));

    // Bug #5 & #7: Managed provision (`jar_path`, `expected_sha256`) & backup (`backup_id`) payloads
    let prov = run_cmd(
        &bridge,
        managed_provision_cmd(
            "minecraft-java",
            Some("C:\\nonexistent\\server.jar"),
            None,
            true,
        ),
    );
    // Must fail because the specified `jar_path` doesn't exist (proving `jar_path` was honored!)
    assert!(prov.is_err());

    let bak = run_cmd(
        &bridge,
        managed_backup_cmd("minecraft-java", Some("manual-test-backup")),
    );
    assert_ne!(bak.as_ref().err().map(String::as_str), Some("not_found"));

    // Bug #8: Backups parser handles `LocalBackupSummary` objects (`id`, `size_bytes`)
    let mc_world_dir = tmp
        .0
        .join("GTT")
        .join("servers")
        .join(&mc_slug)
        .join("world");
    fs::create_dir_all(&mc_world_dir)?;
    fs::write(mc_world_dir.join("level.dat"), b"test-world-bytes")?;

    let created_bak = bridge.invoke_json(
        "POST",
        &format!("/api/engine/servers/{mc_slug}/backups"),
        Some(&serde_json::json!({ "label": "smoke" })),
    )?;
    assert_eq!(created_bak.get("ok").and_then(|v| v.as_bool()), Some(true));

    let detail_resp = bridge.invoke_json("GET", &format!("/api/engine/servers/{mc_slug}"), None)?;
    let detail = detail_resp.get("server").ok_or("missing server detail")?;
    let parsed_backups = parse_backup_summaries(detail);
    assert_eq!(parsed_backups.len(), 1);
    assert!(parsed_backups
        .first()
        .map(|b| !b.id.is_empty() && b.size_bytes > 0)
        .unwrap_or(false));

    // Bug #6: DELETE server with `delete_files: true` removes server directory from disk
    let srv_dir = tmp.0.join("GTT").join("servers").join(&mc_slug);
    assert!(srv_dir.exists());
    let del_resp = run_cmd(&bridge, delete_server_cmd(&mc_slug, true))?;
    assert_eq!(del_resp.get("ok").and_then(|v| v.as_bool()), Some(true));
    assert!(!srv_dir.exists(), "delete_files=true must remove directory");

    Ok(())
}

#[test]
fn all_windows_background_commands_suppress_console_window() -> TestResult {
    // Regression guard: `gtt-desktop.exe` uses `windows_subsystem = "windows"`, so ANY
    // `std::process::Command::new(...)` spawned without `CREATE_NO_WINDOW` (`0x0800_0000`)
    // flashes a visible terminal window on Windows. Every production file spawning child
    // processes must route through a `no_window_command` / `CREATE_NO_WINDOW` helper instead
    // of calling `Command::new` directly.
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .ok_or("could not resolve workspace root")?
        .to_path_buf();

    let checked_files = [
        "apps/desktop/src/packaging.rs",
        "crates/engine/src/tailscale.rs",
        "crates/engine/src/radmin.rs",
        "crates/engine/src/https_transport.rs",
        "crates/server-manager/src/supervisor.rs",
        "crates/server-manager/src/terraria.rs",
        "crates/server-manager/src/tmodloader.rs",
    ];

    let mut offenders = Vec::new();
    for rel in checked_files {
        let full = repo_root.join(rel);
        let src = fs::read_to_string(&full)?;
        for (idx, line) in src.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.starts_with("//") {
                continue;
            }
            if trimmed.contains("Command::new(") {
                offenders.push(format!("{rel}:{}: {trimmed}", idx + 1));
            }
        }
    }

    assert!(
        offenders.is_empty(),
        "Found unmasked Command::new calls that will spam terminal windows in Windows GUI mode:\n{}",
        offenders.join("\n")
    );
    Ok(())
}

#[test]
fn restored_legacy_parity_commands_roundtrip() -> TestResult {
    let tmp = TempDirGuard::new("legacy-parity")?;
    let bridge = EngineBridge::new_with_local_app_data(tmp.0.clone())?;

    // 1. Tailscale port save & delete-invite schema
    let ts_port = run_cmd(&bridge, save_tailscale_port_cmd(25577))?;
    assert_eq!(ts_port.get("ok").and_then(|v| v.as_bool()), Some(true));
    assert_eq!(
        ts_port.get("listen_port").and_then(|v| v.as_u64()),
        Some(25577)
    );
    let ts_del = run_cmd(&bridge, delete_tailscale_invite_cmd("inv-fake-123"));
    assert_ne!(ts_del.as_ref().err().map(String::as_str), Some("not_found"));

    // 2. Create Terraria & tModLoader servers
    let ter = bridge.invoke_json(
        "POST",
        "/api/engine/servers",
        Some(&serde_json::json!({
            "display_name": "Parity Terraria",
            "game_profile_id": "terraria",
            "preset": "expert-coop",
            "max_players": 12
        })),
    )?;
    let ter_slug = ter
        .get("server")
        .and_then(|s| s.get("slug"))
        .and_then(|s| s.as_str())
        .ok_or("missing ter slug")?
        .to_owned();

    let tml = bridge.invoke_json(
        "POST",
        "/api/engine/servers",
        Some(&serde_json::json!({
            "display_name": "Parity tModLoader",
            "game_profile_id": "tmodloader",
            "preset": "classic-coop"
        })),
    )?;
    let tml_slug = tml
        .get("server")
        .and_then(|s| s.get("slug"))
        .and_then(|s| s.as_str())
        .ok_or("missing tml slug")?
        .to_owned();

    // 3. Update server metadata (`POST /meta`)
    let meta = run_cmd(
        &bridge,
        server_update_meta_cmd(
            &ter_slug,
            serde_json::json!({
                "display_name": "Renamed Terraria",
                "tailscale_port": 7788,
                "radmin_port": 7789
            }),
        ),
    )?;
    assert_eq!(meta.get("ok").and_then(|v| v.as_bool()), Some(true));
    assert_eq!(
        meta.get("server")
            .and_then(|s| s.get("display_name"))
            .and_then(|v| v.as_str()),
        Some("Renamed Terraria")
    );
    assert_eq!(
        meta.get("server")
            .and_then(|s| s.get("tailscale_port"))
            .and_then(|v| v.as_u64()),
        Some(7788)
    );

    // 4. Daily backup policy (`POST /backups/policy`)
    let pol = run_cmd(&bridge, server_backup_policy_cmd(&ter_slug, false, 14))?;
    assert_eq!(pol.get("ok").and_then(|v| v.as_bool()), Some(true));
    assert_eq!(
        pol.get("server")
            .and_then(|s| s.get("daily_backup_enabled"))
            .and_then(|v| v.as_bool()),
        Some(false)
    );
    assert_eq!(
        pol.get("server")
            .and_then(|s| s.get("daily_backup_retention"))
            .and_then(|v| v.as_u64()),
        Some(14)
    );

    // 5. Terraria banlist + vault password save/reveal
    let ban = run_cmd(&bridge, server_banlist_cmd(&ter_slug))?;
    assert_eq!(ban.get("ok").and_then(|v| v.as_bool()), Some(true));
    assert!(ban.get("entries").and_then(|v| v.as_array()).is_some());

    let pw_set = bridge.invoke_json(
        "POST",
        &format!("/api/engine/servers/{ter_slug}/terraria/password"),
        Some(&serde_json::json!({ "password": "secret-coop-pass" })),
    )?;
    assert_eq!(pw_set.get("ok").and_then(|v| v.as_bool()), Some(true));
    let pw_get = run_cmd(&bridge, terraria_copy_password_cmd(&ter_slug))?;
    assert_eq!(
        pw_get.get("password").and_then(|v| v.as_str()),
        Some("secret-coop-pass")
    );

    // 6. World sync / unlink + ZIP install routes (never `not_found`)
    let sync_res = run_cmd(&bridge, terraria_world_sync_cmd(&ter_slug, "auto"));
    assert_ne!(
        sync_res.as_ref().err().map(String::as_str),
        Some("not_found")
    );
    let unlink_res = run_cmd(&bridge, terraria_world_unlink_cmd(&ter_slug))?;
    assert_eq!(unlink_res.get("ok").and_then(|v| v.as_bool()), Some(true));

    let bad_ter_zip = run_cmd(
        &bridge,
        terraria_install_zip_cmd(&ter_slug, "notdigits", Some("badsha")),
    );
    assert_ne!(
        bad_ter_zip.as_ref().err().map(String::as_str),
        Some("not_found")
    );

    let bad_tml_zip = run_cmd(
        &bridge,
        tmodloader_install_zip_cmd(&tml_slug, "2025.06.3.0", "short-sha"),
    );
    assert_ne!(
        bad_tml_zip.as_ref().err().map(String::as_str),
        Some("not_found")
    );

    // 7. tModLoader ModPack import, resync, and mod removal routes
    let mp_res = run_cmd(
        &bridge,
        tmodloader_import_modpack_cmd(&tml_slug, "C:\\nonexistent\\ModPack"),
    );
    assert_ne!(mp_res.as_ref().err().map(String::as_str), Some("not_found"));

    let resync_res = run_cmd(&bridge, tmodloader_resync_mods_cmd(&tml_slug, false))?;
    assert_eq!(resync_res.get("ok").and_then(|v| v.as_bool()), Some(true));

    let rem_res = run_cmd(
        &bridge,
        tmodloader_remove_mod_cmd(&tml_slug, "NonExistentMod"),
    );
    assert_ne!(
        rem_res.as_ref().err().map(String::as_str),
        Some("not_found")
    );

    // 8. Delete with `delete_files: false` removes from registry while KEEPING files on disk
    let ter_dir = tmp.0.join("GTT").join("servers").join(&ter_slug);
    assert!(ter_dir.exists());
    let keep_del = run_cmd(&bridge, delete_server_cmd(&ter_slug, false))?;
    assert_eq!(keep_del.get("ok").and_then(|v| v.as_bool()), Some(true));
    assert!(
        ter_dir.exists(),
        "delete_files=false must keep world files on disk"
    );

    Ok(())
}

/// Repro for Bug #1: standalone `gtt-desktop.exe` launched outside the repository directory
/// (where `profiles/` is not on disk) must still load all 6 embedded game profiles.
#[test]
fn repro_bug1_standalone_profiles_load_without_repo_cwd() -> TestResult {
    let exe = env!("CARGO_BIN_EXE_gtt-desktop");
    let isolated_dir = TempDirGuard::new("standalone-cwd")?;
    let out = std::process::Command::new(exe)
        .arg("--self-check")
        .current_dir(&isolated_dir.0)
        .output()?;
    assert!(
        out.status.success(),
        "--self-check failed outside repo: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed: serde_json::Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(
        parsed.get("profiles").and_then(|v| v.as_u64()),
        Some(6),
        "standalone exe outside repo must load all 6 embedded profiles, got: {parsed}"
    );
    Ok(())
}

/// Repro for Bug #2: `POST /api/engine/agent/pair` must persist `server_slug` and
/// `preferred_transport`, and `POST /api/engine/agent/config` must tolerate an empty `server_slug`
/// without returning HTTP 400.
#[test]
fn repro_bug2_agent_pair_and_empty_slug_config_roundtrip() -> TestResult {
    let tmp = TempDirGuard::new("agent-pair")?;
    let bridge = EngineBridge::new_with_local_app_data(tmp.0.clone())?;

    let pair_resp = bridge.invoke_json(
        "POST",
        "/api/engine/agent/pair",
        Some(&serde_json::json!({
            "control_plane_url": "https://panel.example.org",
            "agent_token": "gtt_ha_repro_token_123456",
            "server_slug": "weekend-smp",
            "preferred_transport": "radmin"
        })),
    )?;
    assert_eq!(pair_resp.get("ok").and_then(|v| v.as_bool()), Some(true));

    let status = bridge.invoke_json("GET", "/api/engine/agent/status", None)?;
    assert_eq!(
        status.get("server_slug").and_then(|v| v.as_str()),
        Some("weekend-smp"),
        "pair must persist server_slug: {status}"
    );
    assert_eq!(
        status.get("preferred_transport").and_then(|v| v.as_str()),
        Some("radmin"),
        "pair must persist preferred_transport: {status}"
    );

    // Saving agent config when user leaves server_slug blank must succeed and update other fields.
    let cfg_resp = bridge.invoke_json(
        "POST",
        "/api/engine/agent/config",
        Some(&serde_json::json!({
            "server_slug": "",
            "preferred_transport": "tailscale",
            "idle_shutdown_enabled": false,
            "idle_shutdown_minutes": 30
        })),
    )?;
    assert_eq!(cfg_resp.get("ok").and_then(|v| v.as_bool()), Some(true));

    let status2 = bridge.invoke_json("GET", "/api/engine/agent/status", None)?;
    assert_eq!(
        status2
            .get("idle_shutdown_minutes")
            .and_then(|v| v.as_u64()),
        Some(30)
    );
    Ok(())
}

/// Repro for Bug #3: `POST /api/engine/server/backup` must return `backup_id` so the UI's
/// Restore Backup list populates immediately after creating a backup.
#[test]
fn repro_bug3_managed_backup_returns_backup_id_for_ui_restore_list() -> TestResult {
    let tmp = TempDirGuard::new("managed-backup-id")?;
    let bridge = EngineBridge::new_with_local_app_data(tmp.0.clone())?;

    // Seed a managed server world file so backup succeeds deterministically.
    let world_dir = tmp
        .0
        .join("GTT")
        .join("servers")
        .join("minecraft-java")
        .join("world");
    fs::create_dir_all(&world_dir)?;
    fs::write(world_dir.join("level.dat"), b"repro-managed-world")?;

    let payload = run_cmd(
        &bridge,
        managed_backup_cmd("minecraft-java", Some("repro-bkp-1")),
    )?;
    assert_eq!(
        payload.get("backup_id").and_then(|v| v.as_str()),
        Some("repro-bkp-1"),
        "managed backup response must include backup_id: {payload}"
    );

    let mut ui_state = gtt_desktop::ui::state::DesktopUiState::new(
        bridge.list_profiles(),
        gtt_desktop::ui::theme::ThemeMode::Dark,
        true,
    );
    let _ = ui_state.apply_json_success("managed_backup", payload);
    assert!(
        ui_state
            .managed_draft
            .backup_ids
            .iter()
            .any(|id| id == "repro-bkp-1"),
        "UI managed_draft.backup_ids must contain newly created backup_id"
    );
    Ok(())
}

/// Repro for Bug #4: `provision_server` must never contain a hardcoded developer username path
/// and must honor an explicit user-supplied `expected_sha256` when verifying a local `server.jar`.
#[test]
fn repro_bug4_managed_provision_honors_expected_sha256_and_no_dev_path() -> TestResult {
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .ok_or("could not resolve workspace root")?
        .to_path_buf();
    let bridge_src = fs::read_to_string(repo_root.join("apps/desktop/src/engine_bridge.rs"))?;
    assert!(
        !bridge_src.contains(r"C:\Users\chris"),
        "production engine_bridge.rs must not contain hardcoded developer path C:\\Users\\chris"
    );

    let tmp = TempDirGuard::new("managed-sha256")?;
    let bridge = EngineBridge::new_with_local_app_data(tmp.0.clone())?;
    let jar_path = tmp.0.join("custom-server.jar");
    let jar_bytes = b"deterministic-custom-minecraft-server-jar-bytes";
    fs::write(&jar_path, jar_bytes)?;

    // Compute exact SHA-256 of `jar_bytes` using sha2.
    let expected_hex = {
        use sha2::{Digest as _, Sha256};
        let digest = Sha256::digest(jar_bytes);
        let mut hex = String::with_capacity(64);
        for b in digest {
            hex.push_str(&format!("{b:02x}"));
        }
        hex
    };

    // Provisioning with the matching user-supplied expected_sha256 must verify and succeed!
    let ok_resp = bridge.invoke_json(
        "POST",
        "/api/engine/server/provision",
        Some(&serde_json::json!({
            "profile_id": "minecraft-java",
            "jar_path": jar_path.to_string_lossy(),
            "expected_sha256": expected_hex,
            "accept_eula": true
        })),
    );
    assert!(
        ok_resp.is_ok(),
        "provision_server with matching user-supplied expected_sha256 must succeed, got: {ok_resp:?}"
    );

    // Provisioning with a mismatched expected_sha256 must be rejected!
    let wrong_hex = "0".repeat(64);
    let bad_resp = bridge.invoke_json(
        "POST",
        "/api/engine/server/provision",
        Some(&serde_json::json!({
            "profile_id": "minecraft-java",
            "jar_path": jar_path.to_string_lossy(),
            "expected_sha256": wrong_hex,
            "accept_eula": true
        })),
    );
    assert!(
        bad_resp.is_err(),
        "provision_server with mismatched expected_sha256 must fail"
    );
    Ok(())
}
