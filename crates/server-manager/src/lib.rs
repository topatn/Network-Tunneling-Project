//! Host-local game server artifact verification, configuration, and data paths.
//!
//! # Boundary
//!
//! Everything here runs **inside the desktop app's process tree**, on the host's own machine.
//! `architecture.md` is explicit: the server manager never talks to the relay or the control
//! plane, never receives a destination from the network, and never installs a service or asks
//! for elevation (`SRV-010`). There is no code path from a network message into this crate, and
//! [`paths`] is the piece that would notice if one appeared.
//!
//! # What is implemented, and what is deliberately not
//!
//! `T-035` asks for artifact *acquisition* from a channel recorded by E-15/E-16. Those
//! experiments are **not complete** — `research.md` RQ-13 records E-15's status as "partially
//! answered 2026-10-17 (desk research only)" and states, in `[X]` terms:
//!
//! > Not confirmed: that the manifest was actually fetched and that a manifest-sourced SHA-1
//! > verifies for the `server.jar` object specifically (the manifest hashes the version JSON,
//! > not necessarily the server jar). **E-15 must verify the real check end to end before
//! > `SRV-002` can be claimed.**
//!
//! So there is currently **no trustworthy digest for the Minecraft Java `server.jar`**. Building
//! a "reject a tampered artifact" control against a digest whose source is unresolved would be
//! the exact failure `GAME-006` and `SRV-003` discipline exists to prevent: a security control
//! that reads as authoritative and is not.
//!
//! Therefore:
//!
//! * [`verify`] **is** implemented, because it is mechanism rather than fact: it compares a
//!   stream against an expected digest and refuses on mismatch. The Adoptium JRE path in
//!   `research.md` is `[V]` with SHA-256 verified and 12/12 checks, so the mechanism has a real
//!   caller today.
//! * **Acquisition is not implemented.** There is no HTTP client here and no recorded source
//!   URL to call for the jar. [`verify::ArtifactSource`] is the seam the caller supplies.
//! * [`config`], [`paths`] and [`provision`] need no unresolved fact and are complete.
//!
//! # The parts that carry security weight
//!
//! * [`verify`] refuses **before** execution and never echoes file contents into its error.
//! * [`config`] makes `enable-rcon=false` and `enable-query=false` **structural**: a generated
//!   file cannot contain `true` for either unless a caller explicitly asks *and* supplies a
//!   secret, so `GAME-008` and `SRV-004` cannot be violated by forgetting a flag.
//! * [`paths`] confines every write to the per-user data directory and resolves symlinks and
//!   `..` **before** the comparison, so a crafted name cannot escape (`SRV-010`).
//! * [`provision`] returns an **empty** list today, because no acquisition experiment has
//!   passed. An empty provisionable list is the correct state, not a missing feature (`SRV-003`).

mod config;
pub mod idle;
pub mod mojang;
mod paths;
mod provision;
pub mod settings;
pub mod supervisor;
pub mod terraria;
pub mod tmodloader;
mod verify;

/// Win32 `CREATE_NO_WINDOW` process creation flag (`0x0800_0000`).
#[cfg(windows)]
pub const WINDOWS_CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Construct a [`std::process::Command`] that suppresses flashing console/terminal windows on
/// Windows when spawned from a GUI-subsystem (`windows_subsystem = "windows"`) desktop binary.
pub fn no_window_command<S: AsRef<std::ffi::OsStr>>(program: S) -> std::process::Command {
    #[allow(unused_mut)]
    let mut cmd = std::process::Command::new(program);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(WINDOWS_CREATE_NO_WINDOW);
    }
    cmd
}

pub use config::{
    generate, unverified_mappings, ConfigError, GeneratedConfig, ServerConfigRequest,
    MAX_CONFIG_BYTES, MIN_SECRET_LEN,
};
pub use idle::{
    IdleDecision, IdleShutdownConfig, IdleTracker, DEFAULT_IDLE_TIMEOUT_MINUTES,
    DEFAULT_STARTUP_GRACE_SECONDS, MAX_IDLE_TIMEOUT_MINUTES, MIN_IDLE_TIMEOUT_MINUTES,
};
pub use mojang::{
    is_allowed_mojang_url, parse_release_manifest, parse_version_server_artifact,
    verify_and_install_sha1, MojangError, MojangServerArtifact, MojangVersionSummary,
    MAX_MANIFEST_BYTES, MAX_SERVER_JAR_BYTES, MAX_VERSION_JSON_BYTES, MOJANG_VERSION_MANIFEST_URL,
};
pub use paths::{DataPaths, PathError};
pub use provision::{
    minecraft_java_acquisition_record, provisionable_default, provisionable_with_minecraft_java,
    terraria_acquisition_record, tmodloader_acquisition_record, AcquisitionRecord, ProvisionError,
    ProvisionableSet, MINECRAFT_JAVA_OFFICIAL_SHA256,
};
pub use settings::{
    is_valid_minecraft_username, patch_minecraft_settings, read_minecraft_settings, read_whitelist,
    MinecraftSettings, SettingsError, WhitelistEntry, EDITABLE_PROPERTY_KEYS,
    PROTECTED_PROPERTY_KEYS,
};
pub use supervisor::{
    is_valid_server_slug, parse_java_major_version, parse_msmp_player_notification, redact_log_ips,
    validate_java_version_output, ConfirmedPresenceSnapshot, ManagedServerError,
    ManagedServerState, ManagedServerStatusSnapshot, ManagedServerSupervisor,
    MsmpPlayerNotification, ServerLaunchSpec, ServerRuntimeKind, CONFIRMED_PRESENCE_LABEL,
    DEFAULT_MAX_CRASH_RESTARTS, MAX_CONFIRMED_PLAYERS, MAX_CONSOLE_COMMAND_BYTES,
    MAX_LOG_EXCERPT_BYTES, MAX_RETAINED_LOG_LINES, MINECRAFT_JAVA_EULA_MARKER,
    MINECRAFT_JAVA_PROFILE_ID, MINECRAFT_JAVA_READY_MARKER,
};
pub use terraria::{
    active_terraria_world_file, build_terraria_official_url, compute_file_sha256,
    detect_local_terraria_installs, detect_local_terraria_worlds, detect_terraria_worlds_in_dirs,
    find_pinned_terraria_release, format_terraria_config_path, import_local_terraria_binary,
    import_terraria_world, is_allowed_terraria_url, is_valid_terraria_world_name,
    normalize_terraria_config_paths, parse_steam_library_paths, parse_terraria_player_event,
    patch_terraria_settings, pinned_terraria_releases, read_terraria_banlist, read_terraria_port,
    read_terraria_settings, rewrite_terraria_port, safe_terraria_world_filename,
    sync_terraria_world, validate_terraria_zip_entries, verify_and_extract_terraria_zip,
    write_baseline_terraria_config, write_baseline_tmodloader_config, TerrariaBanEntry,
    TerrariaDetectedWorld, TerrariaError, TerrariaImportedWorld, TerrariaInstalledBinary,
    TerrariaPlayerEvent, TerrariaReleaseEntry, TerrariaSettings, TerrariaSyncDirection,
    TerrariaSyncOutcome, TerrariaSyncResult, ALLOWED_TERRARIA_LANGUAGES, EDITABLE_TERRARIA_KEYS,
    MAX_DETECTED_TERRARIA_WORLDS, MAX_TERRARIA_BANLIST_ENTRIES, MAX_TERRARIA_EXE_BYTES,
    MAX_TERRARIA_WORLD_BYTES, MAX_TERRARIA_ZIP_BYTES, MAX_TERRARIA_ZIP_ENTRIES,
    PROTECTED_TERRARIA_KEYS, TERRARIA_DEFAULT_PORT, TERRARIA_OFFICIAL_DOWNLOAD_PREFIX,
    TERRARIA_PROFILE_ID, TERRARIA_READY_MARKER, TERRARIA_STOP_COMMAND,
};
pub use tmodloader::{
    build_tmodloader_github_url, detect_bundled_dotnet, detect_local_tmodloader_installs,
    detect_local_tmodloader_modpacks, detect_local_tmodloader_mods,
    detect_local_tmodloader_mods_for_version, detect_local_tmodloader_worlds, detect_system_dotnet,
    detect_tmodloader_dll_version, detect_tmodloader_modpacks_in_dirs,
    detect_tmodloader_mods_in_dirs, detect_tmodloader_mods_in_dirs_for_version, import_tmod_file,
    import_tmodloader_modpack, is_allowed_tmodloader_github_url, is_valid_mod_name,
    list_installed_mods, parse_dotnet_dir_major, parse_dotnet_major_versions,
    parse_dotted_version_key, parse_tmodloader_info_version_bytes, parse_workshop_version_dir,
    read_enabled_mods, read_tmod_header, refresh_installed_mods_from_sources,
    refresh_installed_mods_from_sources_with_mode, remove_installed_mod, set_mod_enabled,
    validate_tmodloader_install_dir, validate_tmodloader_zip_entries,
    verify_and_extract_tmodloader_zip, write_enabled_mods, TModHeaderMeta,
    TModLoaderDetectedInstall, TModLoaderDetectedMod, TModLoaderDetectedModPack, TModLoaderError,
    TModLoaderExtractedRuntime, TModLoaderInstalledMod, TModLoaderModPackImportResult,
    TModLoaderModsRefreshResult, TModLoaderServerModsStatus, TModLoaderValidatedInstall,
    MAX_DETECTED_MODPACKS, MAX_DETECTED_MODS, MAX_MODS_PER_SERVER, MAX_TMODLOADER_ZIP_BYTES,
    MAX_TMODLOADER_ZIP_ENTRIES, MAX_TMOD_FILE_BYTES, TMODLOADER_GITHUB_RELEASE_PREFIX,
    TMODLOADER_PROFILE_ID, TMODLOADER_REQUIRED_DOTNET_MAJOR,
};
pub use verify::{verify, ArtifactSource, Digest, VerifyError};
