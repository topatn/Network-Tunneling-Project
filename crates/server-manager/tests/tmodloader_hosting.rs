//! Integration tests for Modded Terraria (`tModLoader`) hosting (`ADR-026`, `SRV-002`,
//! `SRV-004`, `SRV-005`, `SRV-007`, `SRV-008`, `SRV-010`, `SRV-011`).

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use gtt_server_manager::{
    compute_file_sha256, detect_tmodloader_modpacks_in_dirs, detect_tmodloader_mods_in_dirs,
    import_tmod_file, import_tmodloader_modpack, list_installed_mods, patch_terraria_settings,
    provisionable_default, remove_installed_mod, set_mod_enabled, validate_tmodloader_install_dir,
    verify_and_extract_tmodloader_zip, write_baseline_tmodloader_config, DataPaths,
    ManagedServerState, ManagedServerSupervisor, ServerLaunchSpec, ServerRuntimeKind,
    TModLoaderError, TerrariaError, TerrariaSettings, CONFIRMED_PRESENCE_LABEL,
    MAX_TMODLOADER_ZIP_BYTES, TMODLOADER_PROFILE_ID,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn tmodloader_supervisor_lifecycle_presence_post_ready_password_and_twld_backup() -> TestResult {
    let base = std::env::temp_dir().join("gtt-tmodloader-supervisor-int-test");
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base)?;

    let paths = DataPaths::new(&base, "GTT")?;
    let mut sup = ManagedServerSupervisor::new(paths.clone(), provisionable_default());
    assert!(sup.provisionable_set().contains(TMODLOADER_PROFILE_ID));

    let slug = "calamity-coop";
    let srv_dir = sup.server_dir_for_slug(slug)?;
    fs::create_dir_all(srv_dir.join("bin"))?;
    fs::create_dir_all(srv_dir.join("worlds"))?;
    fs::create_dir_all(srv_dir.join("mods"))?;
    fs::create_dir_all(srv_dir.join("tml-data"))?;
    fs::write(srv_dir.join("worlds").join("CalamityWorld.wld"), b"wld-v1")?;
    fs::write(
        srv_dir.join("worlds").join("CalamityWorld.twld"),
        b"twld-v1",
    )?;

    let cfg_path = write_baseline_tmodloader_config(&srv_dir, 7778, &TerrariaSettings::default())?;
    let cfg_raw = fs::read_to_string(&cfg_path)?;
    assert!(cfg_raw.contains("ip=127.0.0.1"));
    assert!(cfg_raw.contains("port=7778"));
    assert!(cfg_raw.contains("upnp=0"));
    assert!(cfg_raw.contains("modpath="));

    // `modpath` is structurally protected against settings patches (`ADR-026`, `SRV-010`).
    let mut bad_patch = BTreeMap::new();
    bad_patch.insert("modpath".to_owned(), r"C:\Windows\Temp".to_owned());
    assert_eq!(
        patch_terraria_settings(&cfg_path, &bad_patch, &srv_dir.join("worlds")),
        Err(TerrariaError::ProtectedKey("modpath".to_owned()))
    );

    // Lightweight Python mock speaking tModLoader stdout/stdin console protocol.
    let mock_py = srv_dir.join("mock_tmodloader.py");
    let received_cmds = srv_dir.join("received_cmds.txt");
    fs::write(
        &mock_py,
        r#"import sys
print("tModLoader v2025.06.3.0 Dedicated Server", flush=True)
print("Loading mods: CalamityMod, BossChecklist", flush=True)
print("Server started", flush=True)
print("100.64.2.9:44123 is connecting...", flush=True)
print("Aria has joined.", flush=True)
with open("received_cmds.txt", "w", encoding="utf-8") as f:
    for line in sys.stdin:
        cmd = line.strip()
        f.write(cmd + "\n")
        f.flush()
        if cmd == "save":
            print("Validating world save: 100%", flush=True)
        elif cmd == "leave_sim":
            print("Aria has left.", flush=True)
        elif cmd == "exit":
            print("Saving world data: 100%", flush=True)
            break
"#,
    )?;

    let spec = ServerLaunchSpec {
        program: PathBuf::from("python"),
        args: vec![mock_py.display().to_string()],
        required_java_major: 0,
        selected_java_major: 0,
        runtime_kind: ServerRuntimeKind::TModLoader,
    };

    let state = sup.start_server_with_post_ready_command(
        slug,
        spec,
        Some("password tml-vault-secret".to_owned()),
    )?;
    assert_eq!(state, ManagedServerState::Starting);

    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        let _ = sup.poll_process()?;
        if sup.status().state == ManagedServerState::Running
            && sup.confirmed_presence().confirmed_players == 1
        {
            break;
        }
        thread::sleep(Duration::from_millis(40));
    }

    assert_eq!(sup.status().state, ManagedServerState::Running);
    assert_eq!(sup.confirmed_presence().confirmed_players, 1);
    assert_eq!(sup.confirmed_presence().label, CONFIRMED_PRESENCE_LABEL);

    let logs = sup.recent_log_lines(32);
    for line in &logs {
        assert!(!line.contains("100.64.2.9"), "IP leaked in log: {line}");
        assert!(
            !line.contains("tml-vault-secret"),
            "password leaked in log: {line}"
        );
    }

    // Live world save flush uses `save` and waits for completion marker.
    assert!(sup.flush_running_world_save(Duration::from_secs(3))?);

    // Graceful stop sends `exit\n` (not `stop\n`).
    sup.stop_server(Duration::from_secs(5))?;
    assert!(!sup.has_running_process());
    let cmds = fs::read_to_string(&received_cmds)?;
    assert!(cmds.contains("password tml-vault-secret"));
    assert!(cmds.contains("save"));
    assert!(cmds.contains("exit"));
    assert!(!cmds.contains("stop"));

    // Backup & restore preserves both `.wld` and `.twld` modded metadata (`SRV-008`).
    let _ = sup.backup_world_subdir(slug, "pre-calamitas", "worlds")?;
    fs::write(
        srv_dir.join("worlds").join("CalamityWorld.twld"),
        b"corrupt",
    )?;
    let _ = sup.restore_world_subdir(slug, "pre-calamitas", "worlds")?;
    assert_eq!(
        fs::read(srv_dir.join("worlds").join("CalamityWorld.twld"))?,
        b"twld-v1"
    );

    // Recovery from disk restores local port from `serverconfig.txt`.
    let mut recovered_sup = ManagedServerSupervisor::new(paths, provisionable_default());
    assert!(recovered_sup.recover_from_disk_for_game(slug, ServerRuntimeKind::TModLoader)?);
    assert_eq!(recovered_sup.local_server_port(), Some(7778));

    let _ = fs::remove_dir_all(&base);
    Ok(())
}

#[test]
fn tmodloader_modpack_workshop_resolution_toggle_and_remove() -> TestResult {
    let base = std::env::temp_dir().join("gtt-tmodloader-mods-int-test");
    let _ = fs::remove_dir_all(&base);

    let local_mods_dir = base.join("DocsMods");
    let workshop_root = base.join("SteamWorkshop").join("1281930");
    let packs_root = base.join("ModPacks");
    let server_dir = base.join("ServerDir");

    fs::create_dir_all(&local_mods_dir)?;
    fs::create_dir_all(workshop_root.join("2824688072").join("2024.11"))?;
    fs::create_dir_all(workshop_root.join("2824688072").join("2025.06"))?;
    fs::create_dir_all(workshop_root.join("2669644269").join("2025.05"))?;
    fs::create_dir_all(packs_root.join("CalamityPack").join("Mods"))?;
    fs::create_dir_all(packs_root.join("CalamityPack").join("ModConfigs"))?;
    fs::create_dir_all(&server_dir)?;

    // Older and newer versions of CalamityMod in Steam Workshop — must pick 2025.06!
    fs::write(
        workshop_root
            .join("2824688072")
            .join("2024.11")
            .join("CalamityMod.tmod"),
        b"old-calamity",
    )?;
    fs::write(
        workshop_root
            .join("2824688072")
            .join("2025.06")
            .join("CalamityMod.tmod"),
        b"new-calamity-bytes",
    )?;
    fs::write(
        workshop_root
            .join("2669644269")
            .join("2025.05")
            .join("BossChecklist.tmod"),
        b"boss-checklist",
    )?;
    fs::write(local_mods_dir.join("LocalHelper.tmod"), b"local-helper")?;

    fs::write(
        packs_root
            .join("CalamityPack")
            .join("Mods")
            .join("enabled.json"),
        r#"["CalamityMod", "LocalHelper", "MissingMod"]"#,
    )?;
    fs::write(
        packs_root
            .join("CalamityPack")
            .join("Mods")
            .join("install.txt"),
        "2824688072\n",
    )?;
    fs::write(
        packs_root
            .join("CalamityPack")
            .join("ModConfigs")
            .join("CalamityConfig.json"),
        r#"{"BossHealthBoostPercentage": 25}"#,
    )?;

    let packs = detect_tmodloader_modpacks_in_dirs(&[("Test Packs", packs_root.clone())]);
    assert_eq!(packs.len(), 1);
    assert_eq!(packs.first().map(|p| p.name.as_str()), Some("CalamityPack"));
    assert_eq!(packs.first().map(|p| p.has_mod_configs), Some(true));

    let available = detect_tmodloader_mods_in_dirs(
        &[("Local Mods", local_mods_dir.clone())],
        &[("Steam Workshop", workshop_root.clone())],
    );
    assert_eq!(available.len(), 3);

    // Import ModPack: resolves CalamityMod (newest 2025.06) + LocalHelper, reports MissingMod, copies config.
    let imported =
        import_tmodloader_modpack(&packs_root.join("CalamityPack"), &server_dir, &available)?;
    assert_eq!(
        imported.imported_mods,
        vec!["CalamityMod".to_owned(), "LocalHelper".to_owned()]
    );
    assert_eq!(imported.missing_mods, vec!["MissingMod".to_owned()]);
    assert_eq!(imported.configs_copied, 1);
    assert_eq!(
        fs::read(server_dir.join("mods").join("CalamityMod.tmod"))?,
        b"new-calamity-bytes"
    );
    assert!(server_dir
        .join("tml-data")
        .join("ModConfigs")
        .join("CalamityConfig.json")
        .is_file());

    let status = list_installed_mods(&server_dir.join("mods"))?;
    assert_eq!(status.installed.len(), 2);
    assert_eq!(status.missing_enabled, vec!["MissingMod".to_owned()]);

    // Import individual mod, toggle off, then remove.
    let added = import_tmod_file(
        &workshop_root
            .join("2669644269")
            .join("2025.05")
            .join("BossChecklist.tmod"),
        &server_dir.join("mods"),
        true,
    )?;
    assert_eq!(added.mod_name, "BossChecklist");
    assert!(added.enabled);

    let toggled = set_mod_enabled(&server_dir.join("mods"), "BossChecklist", false)?;
    assert!(toggled
        .installed
        .iter()
        .any(|m| m.mod_name == "BossChecklist" && !m.enabled));

    let after_rm = remove_installed_mod(&server_dir.join("mods"), "BossChecklist")?;
    assert!(!after_rm
        .installed
        .iter()
        .any(|m| m.mod_name == "BossChecklist"));
    assert!(!server_dir.join("mods").join("BossChecklist.tmod").exists());

    let _ = fs::remove_dir_all(&base);
    Ok(())
}

#[test]
fn tmodloader_local_install_validation_and_zip_sha256_verification() -> TestResult {
    let base = std::env::temp_dir().join("gtt-tmodloader-install-zip-test");
    let _ = fs::remove_dir_all(&base);

    // 1. Validate local install directory with bundled `dotnet/8.0.0/dotnet.exe`.
    let fake_steam = base.join("SteamTml");
    let dotnet_dir = fake_steam.join("dotnet").join("8.0.0");
    fs::create_dir_all(&dotnet_dir)?;
    fs::write(fake_steam.join("tModLoader.dll"), b"MZ-fake-tml-dll")?;
    let dotnet_name = if cfg!(windows) {
        "dotnet.exe"
    } else {
        "dotnet"
    };
    fs::write(dotnet_dir.join(dotnet_name), b"MZ-fake-dotnet")?;

    let validated = validate_tmodloader_install_dir(&fake_steam)?;
    assert_eq!(validated.dotnet_major, 8);
    assert!(validated.dll_path.ends_with("tModLoader.dll"));

    // Directory without tModLoader.dll is refused.
    assert!(matches!(
        validate_tmodloader_install_dir(&base),
        Err(TModLoaderError::InvalidInstall(_))
    ));

    // 2. Zip SHA-256 verification and extraction via built-in `tar`.
    let src_root = base.join("zip_src");
    fs::create_dir_all(src_root.join("Libraries").join("FNA"))?;
    fs::write(src_root.join("tModLoader.dll"), b"verified-tml-dll")?;
    fs::write(
        src_root.join("Libraries").join("FNA").join("FNA.dll"),
        b"verified-fna",
    )?;
    fs::write(src_root.join("start-tModLoaderServer.bat"), b"ignore-bat")?;

    let zip_path = base.join("tmodloader.zip.part");
    let tar_status = Command::new("tar")
        .args(["-a", "-cf"])
        .arg(&zip_path)
        .arg("-C")
        .arg(&src_root)
        .args(["tModLoader.dll", "Libraries", "start-tModLoaderServer.bat"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    assert!(tar_status.success(), "bsdtar must create zip fixture");

    let (real_sha, _) = compute_file_sha256(&zip_path, MAX_TMODLOADER_ZIP_BYTES)?;

    // Wrong SHA-256 fails and deletes the staged .part archive (`SRV-002`).
    let bad_copy = base.join("bad.zip.part");
    fs::copy(&zip_path, &bad_copy)?;
    let bin_dir = base.join("dest_bin");
    let bad_res = verify_and_extract_tmodloader_zip(&bad_copy, &bin_dir, &"0".repeat(64));
    assert!(matches!(
        bad_res,
        Err(TModLoaderError::DigestMismatch { .. })
    ));
    assert!(!bad_copy.exists(), "tampered archive must be removed");

    // Matching SHA-256 extracts runtime files (skipping .bat) and deletes .part.
    let extracted = verify_and_extract_tmodloader_zip(&zip_path, &bin_dir, &real_sha)?;
    assert_eq!(extracted.files_installed, 2);
    assert!(bin_dir.join("tModLoader.dll").is_file());
    assert!(bin_dir
        .join("Libraries")
        .join("FNA")
        .join("FNA.dll")
        .is_file());
    assert!(!bin_dir.join("start-tModLoaderServer.bat").exists());
    assert!(!zip_path.exists());

    let _ = fs::remove_dir_all(&base);
    Ok(())
}
