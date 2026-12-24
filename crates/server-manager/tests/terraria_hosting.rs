//! Integration tests for Vanilla Terraria hosting (`T-141`, `ADR-025`, `SRV-002`, `SRV-004`,
//! `SRV-005`, `SRV-007`, `SRV-008`, `SRV-010`, `SRV-011`).

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use gtt_server_manager::{
    active_terraria_world_file, compute_file_sha256, detect_terraria_worlds_in_dirs,
    format_terraria_config_path, import_local_terraria_binary, import_terraria_world,
    normalize_terraria_config_paths, provisionable_default, sync_terraria_world,
    verify_and_extract_terraria_zip, write_baseline_terraria_config, DataPaths, ManagedServerState,
    ManagedServerSupervisor, ServerLaunchSpec, ServerRuntimeKind, TerrariaError, TerrariaSettings,
    TerrariaSyncDirection, TerrariaSyncOutcome, CONFIRMED_PRESENCE_LABEL, MAX_TERRARIA_ZIP_BYTES,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn terraria_supervisor_lifecycle_presence_post_ready_password_and_worlds_backup() -> TestResult {
    let base = std::env::temp_dir().join("gtt-terraria-supervisor-int-test");
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base)?;

    let paths = DataPaths::new(&base, "GTT")?;
    let mut sup = ManagedServerSupervisor::new(paths.clone(), provisionable_default());
    let slug = "friday-terraria";
    let srv_dir = sup.server_dir_for_slug(slug)?;
    fs::create_dir_all(srv_dir.join("bin"))?;
    fs::create_dir_all(srv_dir.join("worlds"))?;
    fs::write(srv_dir.join("worlds").join("Crimson.wld"), b"world-v1")?;

    let _ = write_baseline_terraria_config(&srv_dir, 7777, &TerrariaSettings::default())?;

    // Write a lightweight Python mock behaving like TerrariaServer.exe (no EULA or Java needed).
    let mock_py = srv_dir.join("mock_terraria.py");
    let received_cmds = srv_dir.join("received_cmds.txt");
    fs::write(
        &mock_py,
        r#"import sys
print("Terraria Server v1.4.6.2", flush=True)
print("Server started", flush=True)
print("100.64.1.2:54321 is connecting...", flush=True)
print("Alex has joined.", flush=True)
with open("received_cmds.txt", "w", encoding="utf-8") as f:
    for line in sys.stdin:
        cmd = line.strip()
        f.write(cmd + "\n")
        f.flush()
        if cmd == "playing":
            print("Alex (100.64.1.2)", flush=True)
        elif cmd == "leave_sim":
            print("Alex has left.", flush=True)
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
        runtime_kind: ServerRuntimeKind::Terraria,
    };

    // Start WITHOUT any eula.txt or Java check, supplying a vault password applied on stdin after ready.
    let state = sup.start_server_with_post_ready_command(
        slug,
        spec,
        Some("password vault-only-pw".to_owned()),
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
    assert!(sup.confirmed_presence().enabled);
    assert_eq!(sup.confirmed_presence().confirmed_players, 1);
    assert_eq!(sup.confirmed_presence().label, CONFIRMED_PRESENCE_LABEL);

    // Logs must redact 100.64.1.2 and must NOT leak the vault password.
    let logs = sup.recent_log_lines(32);
    for line in &logs {
        assert!(!line.contains("100.64.1.2"), "IP leaked in log: {line}");
        assert!(
            !line.contains("vault-only-pw"),
            "password leaked in log: {line}"
        );
    }

    // Trigger simulated leave and verify confirmed_players drops back to 0.
    sup.send_console_command("leave_sim")?;
    let leave_deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < leave_deadline {
        let _ = sup.poll_process()?;
        if sup.confirmed_presence().confirmed_players == 0 {
            break;
        }
        thread::sleep(Duration::from_millis(30));
    }
    assert_eq!(sup.confirmed_presence().confirmed_players, 0);

    // Graceful stop must write `exit\n` (not `stop\n`) and receive save line.
    sup.stop_server(Duration::from_secs(5))?;
    assert!(!sup.has_running_process());
    let cmds = fs::read_to_string(&received_cmds)?;
    assert!(cmds.contains("password vault-only-pw"));
    assert!(cmds.contains("exit"));
    assert!(!cmds.contains("stop"));

    // Backup & restore `worlds/` subdirectory (`SRV-008`).
    let _ = sup.backup_world_subdir(slug, "pre-wall", "worlds")?;
    fs::write(srv_dir.join("worlds").join("Crimson.wld"), b"corrupted")?;
    let _ = sup.restore_world_subdir(slug, "pre-wall", "worlds")?;
    assert_eq!(
        fs::read(srv_dir.join("worlds").join("Crimson.wld"))?,
        b"world-v1"
    );

    let _ = fs::remove_dir_all(&base);
    Ok(())
}

#[test]
fn local_terraria_import_and_recovery_work_in_confined_bin_dir() -> TestResult {
    let base = std::env::temp_dir().join("gtt-terraria-import-test");
    let _ = fs::remove_dir_all(&base);
    let fake_steam = base.join("SteamTerraria");
    fs::create_dir_all(&fake_steam)?;
    fs::write(fake_steam.join("TerrariaServer.exe"), b"MZ-fake-terraria")?;
    fs::write(fake_steam.join("ReLogic.Native.dll"), b"dll-bytes")?;
    fs::write(fake_steam.join("unrelated.txt"), b"ignore-me")?;

    let paths = DataPaths::new(&base, "GTT")?;
    let mut sup = ManagedServerSupervisor::new(paths, provisionable_default());
    let srv_dir = sup.server_dir_for_slug("steam-tr")?;
    let bin_dir = srv_dir.join("bin");

    // Wrong filename refused.
    assert!(matches!(
        import_local_terraria_binary(&fake_steam.join("unrelated.txt"), &bin_dir),
        Err(TerrariaError::InvalidLocalBinary(_))
    ));

    // Valid import copies TerrariaServer.exe + sibling DLLs only.
    let installed = import_local_terraria_binary(&fake_steam.join("TerrariaServer.exe"), &bin_dir)?;
    assert_eq!(installed.files_installed, 2);
    assert!(bin_dir.join("TerrariaServer.exe").is_file());
    assert!(bin_dir.join("ReLogic.Native.dll").is_file());
    assert!(!bin_dir.join("unrelated.txt").exists());

    // Recovery reads `port=` from serverconfig.txt when bin/TerrariaServer.exe exists.
    let _ = write_baseline_terraria_config(&srv_dir, 7780, &TerrariaSettings::default())?;
    let recovered = sup.recover_from_disk_for_game("steam-tr", ServerRuntimeKind::Terraria)?;
    assert!(recovered);
    assert_eq!(sup.local_server_port(), Some(7780));

    let _ = fs::remove_dir_all(&base);
    Ok(())
}

#[test]
fn zip_sha256_verification_deletes_tampered_and_extracts_verified_windows_files() -> TestResult {
    let base = std::env::temp_dir().join("gtt-terraria-zip-verify-test");
    let _ = fs::remove_dir_all(&base);
    let src_root = base.join("archive_src");
    fs::create_dir_all(src_root.join("1462").join("Windows"))?;
    fs::create_dir_all(src_root.join("1462").join("Linux"))?;
    fs::write(
        src_root
            .join("1462")
            .join("Windows")
            .join("TerrariaServer.exe"),
        b"MZ-terraria-1462",
    )?;
    fs::write(
        src_root
            .join("1462")
            .join("Windows")
            .join("ReLogic.Native.dll"),
        b"native-dll",
    )?;
    fs::write(
        src_root.join("1462").join("Linux").join("TerrariaServer"),
        b"linux-elf",
    )?;

    let zip_path = base.join("terraria-server-1462.zip");
    let status = Command::new("tar")
        .args(["-a", "-cf"])
        .arg(&zip_path)
        .arg("-C")
        .arg(&src_root)
        .arg("1462")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    assert!(status.success(), "tar -a -cf must build test ZIP");

    let (real_sha256, _) = compute_file_sha256(&zip_path, MAX_TERRARIA_ZIP_BYTES)?;
    let bin_dir = base.join("dest").join("bin");

    // 1. Tampered digest deletes staged .part file and installs nothing.
    let bad_part = base.join("bad.zip.part");
    fs::copy(&zip_path, &bad_part)?;
    let wrong_hash = "0".repeat(64);
    let err = verify_and_extract_terraria_zip(&bad_part, &bin_dir, &wrong_hash);
    assert!(matches!(err, Err(TerrariaError::DigestMismatch { .. })));
    assert!(!bad_part.exists());
    assert!(!bin_dir.join("TerrariaServer.exe").exists());

    // 2. Exact digest extracts Windows runtime files only and cleans up .part.
    let good_part = base.join("good.zip.part");
    fs::copy(&zip_path, &good_part)?;
    let installed = verify_and_extract_terraria_zip(&good_part, &bin_dir, &real_sha256)?;
    assert!(!good_part.exists());
    assert_eq!(installed.sha256, real_sha256);
    assert!(bin_dir.join("TerrariaServer.exe").is_file());
    assert!(bin_dir.join("ReLogic.Native.dll").is_file());
    assert!(!bin_dir.join("TerrariaServer").exists());

    let _ = fs::remove_dir_all(&base);
    Ok(())
}

#[test]
fn terraria_config_strips_windows_verbatim_prefix_and_supervisor_drains_large_worldgen_logs(
) -> TestResult {
    // 1. Verbatim `\\?\` prefix stripping for .NET Framework TerrariaServer.exe compatibility.
    assert_eq!(
        format_terraria_config_path(std::path::Path::new(
            r"\\?\C:\Users\chris\AppData\Local\GTT\servers\testworld\worlds"
        )),
        r"C:\Users\chris\AppData\Local\GTT\servers\testworld\worlds"
    );
    assert_eq!(
        format_terraria_config_path(std::path::Path::new(r"\\?\UNC\server\share\worlds")),
        r"\\server\share\worlds"
    );

    let base = std::env::temp_dir().join("gtt-terraria-large-log-repro");
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base)?;

    let paths = DataPaths::new(&base, "GTT")?;
    let mut sup = ManagedServerSupervisor::new(paths, provisionable_default());
    let slug = "worldgen-repro";
    let srv_dir = sup.server_dir_for_slug(slug)?;
    fs::create_dir_all(srv_dir.join("worlds"))?;

    // Baseline config written from a DataPaths-canonicalized dir must NEVER contain `\\?\`.
    let cfg_path = write_baseline_terraria_config(&srv_dir, 7777, &TerrariaSettings::default())?;
    let cfg_text = fs::read_to_string(&cfg_path)?;
    assert!(
        !cfg_text.contains(r"\\?\"),
        "serverconfig.txt must not contain Windows verbatim prefix: {cfg_text}"
    );

    // Existing legacy serverconfig.txt with `\\?\` paths is repaired in-place.
    let legacy = "ip=127.0.0.1\nport=7777\nupnp=0\nworldpath=\\\\?\\C:\\GTT\\worlds\nworld=\\\\?\\C:\\GTT\\worlds\\W.wld\nbanlist=\\\\?\\C:\\GTT\\banlist.txt\n";
    fs::write(&cfg_path, legacy)?;
    assert!(normalize_terraria_config_paths(&cfg_path)?);
    let fixed = fs::read_to_string(&cfg_path)?;
    assert!(!fixed.contains(r"\\?\"));
    assert!(fixed.contains("worldpath=C:\\GTT\\worlds"));
    assert!(fixed.contains("world=C:\\GTT\\worlds\\W.wld"));
    assert!(fixed.contains("banlist=C:\\GTT\\banlist.txt"));
    assert!(!normalize_terraria_config_paths(&cfg_path)?);

    // 2. Supervisor drains >200 KiB of worldgen progress lines in a single poll and detects `: Server started`.
    let mock_py = srv_dir.join("mock_worldgen.py");
    fs::write(
        &mock_py,
        r#"import sys
for i in range(6000):
    print(f"{i/60.0:.1f}% - Generating world terrain - {i%100:.1f}%", flush=False)
print("Listening on port 7777", flush=True)
print(": Server started", flush=True)
for line in sys.stdin:
    if line.strip() == "exit":
        break
"#,
    )?;
    let spec = ServerLaunchSpec {
        program: PathBuf::from("python"),
        args: vec![format_terraria_config_path(&mock_py)],
        required_java_major: 0,
        selected_java_major: 0,
        runtime_kind: ServerRuntimeKind::Terraria,
    };
    let st = sup.start_server(slug, spec)?;
    assert_eq!(st, ManagedServerState::Starting);

    // Wait briefly for the mock process to flush its >200 KiB log, then verify a single poll transitions to Running.
    thread::sleep(Duration::from_millis(400));
    let mut reached_running = false;
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if sup.poll_process()? == ManagedServerState::Running {
            reached_running = true;
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    assert!(
        reached_running,
        "expected Terraria server to reach Running after >200 KiB worldgen log burst; last excerpt: {}",
        sup.status().last_log_excerpt
    );

    sup.stop_server(Duration::from_secs(5))?;
    let _ = fs::remove_dir_all(&base);
    Ok(())
}

#[test]
fn terraria_world_detection_import_and_two_way_atomic_sync_work_safely() -> TestResult {
    let base = std::env::temp_dir().join("gtt-terraria-world-sync-test");
    let _ = fs::remove_dir_all(&base);
    let saves_dir = base.join("MyGamesTerrariaWorlds");
    fs::create_dir_all(&saves_dir)?;

    let src_wld = saves_dir.join("Crimson Haven.wld");
    fs::write(&src_wld, b"terraria-wld-v1-singleplayer")?;
    fs::write(saves_dir.join("notes.txt"), b"not-a-world")?;

    // 1. Auto-detect finds only `.wld` files.
    let detected = detect_terraria_worlds_in_dirs(&[("Terraria Saves", saves_dir.clone())]);
    assert_eq!(detected.len(), 1);
    assert_eq!(
        detected.first().map(|w| w.world_name.as_str()),
        Some("Crimson Haven")
    );

    // 2. Import copies into confined server `worlds/` and updates `serverconfig.txt`.
    let paths = DataPaths::new(&base, "GTT")?;
    let sup = ManagedServerSupervisor::new(paths, provisionable_default());
    let srv_dir = sup.server_dir_for_slug("coop-world")?;
    fs::create_dir_all(&srv_dir)?;
    let _ = write_baseline_terraria_config(&srv_dir, 7777, &TerrariaSettings::default())?;

    // Reject non-.wld file.
    assert!(matches!(
        import_terraria_world(&saves_dir.join("notes.txt"), &srv_dir, None),
        Err(TerrariaError::InvalidLocalBinary(_))
    ));

    let imported = import_terraria_world(&src_wld, &srv_dir, None)?;
    assert_eq!(imported.world_name, "Crimson Haven");
    assert!(imported.confined_wld_path.is_file());
    assert_eq!(
        fs::read(&imported.confined_wld_path)?,
        b"terraria-wld-v1-singleplayer"
    );
    let active_wld = active_terraria_world_file(&srv_dir)?;
    assert_eq!(active_wld, imported.confined_wld_path);
    let cfg_text = fs::read_to_string(srv_dir.join("serverconfig.txt"))?;
    assert!(cfg_text.contains("worldname=Crimson Haven"));
    assert!(cfg_text.contains("Crimson_Haven.wld"));
    assert!(cfg_text.contains("upnp=0"));
    assert!(!cfg_text.contains(r"\\?\"));

    // 3. Identical files -> AlreadyInSync (no-op).
    let same = sync_terraria_world(
        &imported.confined_wld_path,
        &src_wld,
        TerrariaSyncDirection::AutoByMtime,
    )?;
    assert_eq!(same.outcome, TerrariaSyncOutcome::AlreadyInSync);

    // 4. PushToSource updates the original single-player `.wld` and leaves a `.gtt-prev.bak` safety copy.
    fs::write(&imported.confined_wld_path, b"terraria-wld-v2-multiplayer")?;
    let pushed = sync_terraria_world(
        &imported.confined_wld_path,
        &src_wld,
        TerrariaSyncDirection::PushToSource,
    )?;
    assert_eq!(pushed.outcome, TerrariaSyncOutcome::PushedToSource);
    assert_eq!(fs::read(&src_wld)?, b"terraria-wld-v2-multiplayer");
    let bak = saves_dir.join("Crimson Haven.wld.gtt-prev.bak");
    assert!(bak.is_file());
    assert_eq!(fs::read(&bak)?, b"terraria-wld-v1-singleplayer");

    // 5. PullFromSource pulls external single-player progress back into GTT's confined copy.
    fs::write(&src_wld, b"terraria-wld-v3-solo-build")?;
    let pulled = sync_terraria_world(
        &imported.confined_wld_path,
        &src_wld,
        TerrariaSyncDirection::PullFromSource,
    )?;
    assert_eq!(pulled.outcome, TerrariaSyncOutcome::PulledFromSource);
    assert_eq!(
        fs::read(&imported.confined_wld_path)?,
        b"terraria-wld-v3-solo-build"
    );

    let _ = fs::remove_dir_all(&base);
    Ok(())
}

#[test]
fn repro_self_import_and_self_sync_are_safe() -> TestResult {
    let base = std::env::temp_dir().join("gtt-terraria-self-import-repro");
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base)?;

    let paths = DataPaths::new(&base, "GTT")?;
    let sup = ManagedServerSupervisor::new(paths, provisionable_default());
    let srv_dir = sup.server_dir_for_slug("self-sync-srv")?;
    fs::create_dir_all(srv_dir.join("worlds"))?;
    let _ = write_baseline_terraria_config(&srv_dir, 7777, &TerrariaSettings::default())?;

    let confined_wld = srv_dir.join("worlds").join("MyWorld.wld");
    fs::write(&confined_wld, b"terraria-world-bytes-precious")?;

    // 1. Self-import (importing the server's own confined `.wld` over itself) must be rejected
    //    and MUST NOT delete or corrupt the world file.
    let res = import_terraria_world(&confined_wld, &srv_dir, Some("MyWorld"));
    assert!(
        res.is_err(),
        "importing a world over the exact same confined file must return an error, got {res:?}"
    );
    assert_eq!(
        fs::read(&confined_wld)?,
        b"terraria-world-bytes-precious",
        "self-import attempt must leave the world untouched"
    );

    // 2. Self-sync must return AlreadyInSync without deleting the file or leaving `.gtt-prev.bak`.
    let sync = sync_terraria_world(
        &confined_wld,
        &confined_wld,
        TerrariaSyncDirection::PushToSource,
    )?;
    assert_eq!(sync.outcome, TerrariaSyncOutcome::AlreadyInSync);
    assert_eq!(fs::read(&confined_wld)?, b"terraria-world-bytes-precious");
    assert!(!srv_dir
        .join("worlds")
        .join("MyWorld.wld.gtt-prev.bak")
        .exists());

    let _ = fs::remove_dir_all(&base);
    Ok(())
}

#[test]
fn repro_backup_excludes_sync_junk_and_stages_atomically() -> TestResult {
    let base = std::env::temp_dir().join("gtt-backup-atomic-junk-repro");
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base)?;

    let paths = DataPaths::new(&base, "GTT")?;
    let mut sup = ManagedServerSupervisor::new(paths, provisionable_default());
    let srv_dir = sup.server_dir_for_slug("bkp-repro")?;
    let worlds_dir = srv_dir.join("worlds");
    fs::create_dir_all(&worlds_dir)?;
    fs::write(worlds_dir.join("Main.wld"), b"real-world-v1")?;
    fs::write(worlds_dir.join("Main.wld.gtt-prev.bak"), b"duplicate-junk")?;
    fs::write(
        worlds_dir.join("Main.wld.gtt-sync.tmp"),
        b"partial-tmp-junk",
    )?;

    // 1. Backups must exclude `.gtt-prev.bak` and `.gtt-sync.tmp` so disk I/O & storage aren't doubled.
    let bkp_dir = sup.backup_world_subdir("bkp-repro", "daily-2026-12-21", "worlds")?;
    assert_eq!(fs::read(bkp_dir.join("Main.wld"))?, b"real-world-v1");
    assert!(
        !bkp_dir.join("Main.wld.gtt-prev.bak").exists(),
        "backup must not copy .gtt-prev.bak junk"
    );
    assert!(
        !bkp_dir.join("Main.wld.gtt-sync.tmp").exists(),
        "backup must not copy .gtt-sync.tmp junk"
    );

    // 2. If a subsequent overwrite of the same backup_id fails (e.g. source dir missing),
    //    the prior valid backup must remain intact instead of being wiped first.
    fs::remove_dir_all(&worlds_dir)?;
    let failed = sup.backup_world_subdir("bkp-repro", "daily-2026-12-21", "worlds");
    assert!(failed.is_err());
    assert_eq!(
        fs::read(bkp_dir.join("Main.wld"))?,
        b"real-world-v1",
        "failed backup overwrite must preserve existing backup intact"
    );

    let _ = fs::remove_dir_all(&base);
    Ok(())
}

#[test]
fn repro_flush_running_world_save_waits_for_terraria_completion_marker() -> TestResult {
    let base = std::env::temp_dir().join("gtt-terraria-flush-save-repro");
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base)?;

    let paths = DataPaths::new(&base, "GTT")?;
    let mut sup = ManagedServerSupervisor::new(paths, provisionable_default());
    let srv_dir = sup.server_dir_for_slug("flush-save")?;
    let worlds_dir = srv_dir.join("worlds");
    fs::create_dir_all(&worlds_dir)?;
    let wld_path = worlds_dir.join("GTT_World.wld");
    fs::write(&wld_path, b"before-save")?;
    let _ = write_baseline_terraria_config(&srv_dir, 7777, &TerrariaSettings::default())?;

    // Spawn a tiny mock Terraria server that waits for `save` on stdin, delays 450ms (longer than
    // the old buggy 300ms sleep), writes the updated `.wld`, and logs `Validating world save: 100%`.
    let script = format!(
        concat!(
            "[Console]::WriteLine(': Server started'); [Console]::Out.Flush(); ",
            "while (($line = [Console]::ReadLine()) -ne $null) {{ ",
            "  if ($line.Trim() -eq 'save') {{ ",
            "    Start-Sleep -Milliseconds 450; ",
            "    [System.IO.File]::WriteAllText('{}', 'after-save-complete'); ",
            "    [Console]::WriteLine('Validating world save: 100%'); ",
            "    [Console]::Out.Flush(); ",
            "  }} elseif ($line.Trim() -eq 'exit') {{ break }} ",
            "}}"
        ),
        format_terraria_config_path(&wld_path).replace('\'', "''")
    );
    let mut launch = ServerLaunchSpec::terraria(std::path::PathBuf::from("powershell"), 7777);
    launch.args = vec![
        "-NoLogo".to_owned(),
        "-NoProfile".to_owned(),
        "-Command".to_owned(),
        script,
    ];
    sup.start_server("flush-save", launch)?;

    // Wait for mock server to reach Running.
    let mut ready = false;
    for _ in 0..40 {
        let _ = sup.poll_process();
        if sup.status().state == ManagedServerState::Running {
            ready = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(ready, "mock Terraria server should reach Running");

    let confirmed = sup.flush_running_world_save(Duration::from_secs(5))?;
    assert!(
        confirmed,
        "flush_running_world_save must confirm save completion"
    );
    assert_eq!(
        fs::read(&wld_path)?,
        b"after-save-complete",
        "world file must contain post-save bytes once flush completes"
    );

    let _ = sup.stop_server(Duration::from_secs(2));
    let _ = fs::remove_dir_all(&base);
    Ok(())
}

#[test]
fn repro_console_log_redacts_echoed_terraria_password_command() -> TestResult {
    let base = std::env::temp_dir().join("gtt-terraria-pw-redact-repro");
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base)?;

    let paths = DataPaths::new(&base, "GTT")?;
    let mut sup = ManagedServerSupervisor::new(paths, provisionable_default());
    sup.ingest_log_line(": Server started");
    sup.ingest_log_line(": password UltraSecretJoinPassword42");
    sup.ingest_log_line("password AnotherSecret99");
    sup.ingest_log_line("Password: TerrariaConfirmedSecret77");
    let lines = sup.recent_log_lines(20);
    let joined = lines.join("\n");
    assert!(
        !joined.contains("UltraSecretJoinPassword42")
            && !joined.contains("AnotherSecret99")
            && !joined.contains("TerrariaConfirmedSecret77"),
        "echoed/confirmed password lines must be redacted from console logs, got:\n{joined}"
    );

    let _ = fs::remove_dir_all(&base);
    Ok(())
}
