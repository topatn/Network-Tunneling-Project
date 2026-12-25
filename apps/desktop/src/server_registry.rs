//! Host-local multi-server registry and concurrent supervisor pool for Minecraft: Java Edition
//! and Vanilla Terraria (`ADR-013`, `ADR-024`, `ADR-025`).
//!
//! Each created server gets its own confined directory under
//! `%LOCALAPPDATA%\GTT\servers\<slug>\` (`SRV-010`), its own local loopback port
//! (`127.0.0.1:<local_port>`, `INV-1`, `SRV-004`, `SRV-005`), its own `ManagedServerSupervisor`
//! (allowing multiple servers to run concurrently), and its own config, console logs, and world
//! backups.
//!
//! Zero secrets (including Terraria server join passwords) are stored in `servers-registry.json`.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use gtt_engine::{
    active_terraria_world_file, build_terraria_official_url, build_tmodloader_github_url,
    detect_local_tmodloader_mods_for_version, detect_tmodloader_dll_version,
    download_https_to_file, find_pinned_terraria_release, import_local_terraria_binary,
    import_terraria_world, import_tmod_file, import_tmodloader_modpack, is_allowed_mojang_url,
    is_valid_server_slug, list_installed_mods, normalize_terraria_config_paths,
    parse_version_server_artifact, patch_minecraft_settings, patch_terraria_settings,
    provisionable_default, read_minecraft_settings, read_terraria_banlist, read_terraria_settings,
    read_whitelist, refresh_installed_mods_from_sources,
    refresh_installed_mods_from_sources_with_mode, remove_installed_mod, rewrite_terraria_port,
    set_mod_enabled, sync_terraria_world, validate_tmodloader_install_dir,
    verify_and_extract_terraria_zip, verify_and_extract_tmodloader_zip, verify_and_install_sha1,
    write_baseline_terraria_config, write_baseline_tmodloader_config, write_enabled_mods,
    DataPaths, HttpMethod, HttpRequest, HttpTransport, ManagedServerState, ManagedServerSupervisor,
    MinecraftSettings, ProcessHttpsTransport, ServerLaunchSpec, ServerRuntimeKind,
    TModLoaderInstalledMod, TModLoaderModPackImportResult, TModLoaderModsRefreshResult,
    TModLoaderServerModsStatus, TerrariaBanEntry, TerrariaImportedWorld, TerrariaSettings,
    TerrariaSyncDirection, TerrariaSyncOutcome, TerrariaSyncResult, WhitelistEntry,
    MAX_SERVER_JAR_BYTES, MAX_TERRARIA_ZIP_BYTES, MAX_TMODLOADER_ZIP_BYTES, MAX_VERSION_JSON_BYTES,
    MINECRAFT_JAVA_PROFILE_ID, TERRARIA_DEFAULT_PORT, TERRARIA_PROFILE_ID, TMODLOADER_PROFILE_ID,
};
use serde::{Deserialize, Serialize};

use crate::host_agent::validate_overlay_port;

/// Persisted registry filename under `%LOCALAPPDATA%\GTT\`.
pub const SERVERS_REGISTRY_FILE: &str = "servers-registry.json";

/// Bounded maximum number of local managed Minecraft servers (`AGENTS.md` §4).
pub const MAX_MANAGED_SERVERS: usize = 32;

/// Minimum JVM heap allocation in MiB.
pub const MIN_SERVER_MEMORY_MB: u32 = 512;

/// Maximum JVM heap allocation in MiB.
pub const MAX_SERVER_MEMORY_MB: u32 = 32_768;

/// Persisted non-secret metadata for one host-local game server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagedServerRecord {
    /// Unique lowercase directory slug (`^[a-z][a-z0-9-]{0,31}$`).
    pub slug: String,
    /// Human-readable server title (`1..=64` non-control chars).
    pub display_name: String,
    /// Game profile identifier (`"minecraft-java"`, `"terraria"`, or `"tmodloader"`).
    #[serde(default = "default_game_profile_id")]
    pub game_profile_id: String,
    /// Loopback TCP listen port (`127.0.0.1:<local_port>`, `1024..=65535`).
    pub local_port: u16,
    /// Preferred Tailscale overlay listen port (`1024..=65535`).
    pub tailscale_port: u16,
    /// Preferred Radmin VPN overlay listen port (`1024..=65535`).
    pub radmin_port: u16,
    /// Installed server version label (e.g. `"1.21.4"`, `"1.4.6.2"`, or `"2025.06.3.0"`), if known.
    pub mc_version: Option<String>,
    /// Recorded binary provenance (`"mojang"`, `"steam_local"`, `"terraria_zip"`, `"github_zip"`), if known.
    #[serde(default)]
    pub binary_source: Option<String>,
    /// Optional host-local read-only Steam/local tModLoader install directory (`ADR-026`, `INV-1`).
    #[serde(default)]
    pub tmodloader_install_dir: Option<String>,
    /// Required Java major version (`SRV-018`; unused for Terraria).
    #[serde(default = "default_java_major")]
    pub required_java_major: u16,
    /// JVM heap allocation in MiB (`512..=32768`; unused for Terraria).
    #[serde(default = "default_memory_mb")]
    pub memory_mb: u32,
    /// Creation timestamp (epoch seconds string).
    #[serde(default)]
    pub created_at: String,
    /// Optional host-local external Terraria `.wld` path linked for safe two-way sync (`INV-1`).
    #[serde(default)]
    pub linked_world_path: Option<String>,
    /// Confined `.wld` filename inside `worlds/` that was linked at import time (guards against
    /// overwriting the linked external save if `worldname` is later renamed).
    #[serde(default)]
    pub linked_confined_world_file: Option<String>,
    /// Whether two-way atomic sync with `linked_world_path` is active on start/stop/daily backup.
    #[serde(default)]
    pub linked_world_sync: bool,
    /// Unix epoch seconds of the most recent linked-world sync, if any.
    #[serde(default)]
    pub last_world_sync_at: Option<String>,
    /// Whether automatic once-a-day backups are enabled for this server (`SRV-008`).
    #[serde(default = "default_true")]
    pub daily_backup_enabled: bool,
    /// Number of daily backup snapshots (`daily-YYYY-MM-DD`) to retain (`1..=30`, default `7`).
    #[serde(default = "default_daily_retention")]
    pub daily_backup_retention: u16,
    /// Local calendar date (`YYYY-MM-DD`) of the most recent automatic daily backup.
    #[serde(default)]
    pub last_daily_backup_date: Option<String>,
}

fn default_game_profile_id() -> String {
    MINECRAFT_JAVA_PROFILE_ID.to_owned()
}

const fn default_java_major() -> u16 {
    21
}

const fn default_memory_mb() -> u32 {
    2048
}

const fn default_true() -> bool {
    true
}

const fn default_daily_retention() -> u16 {
    7
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct PersistedServerRegistry {
    #[serde(default)]
    servers: Vec<ManagedServerRecord>,
}

/// Request payload for creating a new host-local game server (Minecraft Java or Terraria).
#[derive(Debug, Clone, Deserialize)]
pub struct CreateLocalServerRequest {
    /// Human-readable server name.
    pub display_name: String,
    /// Optional slug; derived from `display_name` if omitted.
    pub slug: Option<String>,
    /// Target game profile (`"minecraft-java"` or `"terraria"`, defaults to `"minecraft-java"`).
    #[serde(default = "default_game_profile_id")]
    pub game_profile_id: String,
    /// Optional local loopback port (`1024..=65535`); auto-assigned from game default if omitted.
    pub local_port: Option<u16>,
    /// Optional Tailscale listen port (`1024..=65535`); defaults to `local_port`.
    pub tailscale_port: Option<u16>,
    /// Optional Radmin listen port (`1024..=65535`); defaults to `local_port + 100`.
    pub radmin_port: Option<u16>,
    /// Optional JVM RAM in MiB (`512..=32768`; Minecraft only, default `2048`).
    pub memory_mb: Option<u32>,
    /// Optional initial `gamemode` (Minecraft only).
    pub gamemode: Option<String>,
    /// Optional initial `difficulty` (Minecraft or Terraria).
    pub difficulty: Option<String>,
    /// Optional initial `max_players`.
    pub max_players: Option<u16>,
    /// Optional preset (`"smp"`, `"creative"`, `"hardcore"`, `"defaults"` for MC;
    /// `"classic-coop"`, `"expert-coop"`, `"master"`, `"journey"` for Terraria).
    pub preset: Option<String>,
    /// Optional initial Terraria world name (`1..=32` safe ASCII chars).
    pub world_name: Option<String>,
    /// Optional initial Terraria world size (`"small"`, `"medium"`, `"large"`).
    pub world_size: Option<String>,
    /// Optional initial Terraria/tModLoader world seed.
    pub seed: Option<String>,
    /// Optional local Steam/custom tModLoader install directory to link immediately (`ADR-026`).
    pub tmodloader_install_dir: Option<String>,
}

/// Request payload for updating non-secret server metadata.
#[derive(Debug, Clone, Deserialize)]
pub struct UpdateServerMetaRequest {
    /// Updated display name.
    pub display_name: Option<String>,
    /// Updated JVM RAM in MiB (`512..=32768`).
    pub memory_mb: Option<u32>,
    /// Updated local loopback port (allowed only when stopped).
    pub local_port: Option<u16>,
    /// Updated Tailscale overlay port.
    pub tailscale_port: Option<u16>,
    /// Updated Radmin overlay port.
    pub radmin_port: Option<u16>,
}

/// Backup summary item returned by per-server endpoints.
#[derive(Debug, Clone, Serialize)]
pub struct LocalBackupSummary {
    /// Backup directory identifier.
    pub id: String,
    /// Approximate size in bytes.
    pub size_bytes: u64,
}

/// Live summary DTO for a single managed game server (Minecraft Java or Terraria).
#[derive(Debug, Clone, Serialize)]
pub struct ManagedServerSummaryDto {
    /// Unique lowercase directory slug.
    pub slug: String,
    /// Human-readable display name.
    pub display_name: String,
    /// Game profile identifier (`"minecraft-java"` or `"terraria"`).
    pub game_profile_id: String,
    /// Current lifecycle state (`not_installed`, `configuring`, `starting`, `running`, `crashed`, `failed`, `stopped`).
    pub state: String,
    /// Whether a server process is currently running.
    pub running: bool,
    /// Whether the game server binary (`server.jar` or `bin/TerrariaServer.exe`) is installed.
    pub has_binary: bool,
    /// Backwards-compatible alias for `has_binary` (`server.jar` for Minecraft, `TerrariaServer.exe` for Terraria).
    pub has_jar: bool,
    /// Whether a Minecraft EULA acceptance step is required before starting (`false` for Terraria).
    pub eula_required: bool,
    /// Whether `eula.txt` contains `eula=true` (`SRV-015`; always `true` for Terraria where no EULA gate exists).
    pub eula_accepted: bool,
    /// Loopback listen port (`127.0.0.1:<local_port>`).
    pub local_port: u16,
    /// Configured Tailscale listen port for this server.
    pub tailscale_port: u16,
    /// Configured Radmin listen port for this server.
    pub radmin_port: u16,
    /// Installed version label, if known (backwards-compatible field name).
    pub mc_version: Option<String>,
    /// Installed version label, if known.
    pub server_version: Option<String>,
    /// Recorded binary provenance (`"mojang"`, `"steam_local"`, `"terraria_zip"`, `"github_zip"`), if known.
    pub binary_source: Option<String>,
    /// Host-local read-only tModLoader install directory if linked in-place (`ADR-026`).
    pub tmodloader_install_dir: Option<String>,
    /// Number of `.tmod` files staged inside `servers/<slug>/mods/` (`tmodloader` only).
    pub installed_mod_count: usize,
    /// Number of mods enabled in `servers/<slug>/mods/enabled.json` (`tmodloader` only).
    pub enabled_mod_count: usize,
    /// Required Java major version (Minecraft only).
    pub required_java_major: u16,
    /// JVM heap allocation in MiB (Minecraft only).
    pub memory_mb: u32,
    /// Confirmed in-game player count (MSMP for Minecraft, stdout join/leave for Terraria).
    pub confirmed_players: u32,
    /// Number of local world backups stored for this server.
    pub backup_count: usize,
    /// Most recent log/error excerpt, if any.
    pub last_log_excerpt: String,
    /// Creation timestamp.
    pub created_at: String,
    /// Linked external Terraria `.wld` save path for two-way sync, if configured (host-local only).
    pub linked_world_path: Option<String>,
    /// Whether two-way sync with `linked_world_path` is enabled.
    pub linked_world_sync: bool,
    /// Unix epoch seconds of the most recent linked-world sync, if any.
    pub last_world_sync_at: Option<String>,
    /// Whether automatic once-a-day backups are enabled (`SRV-008`).
    pub daily_backup_enabled: bool,
    /// Number of daily backups retained (`1..=30`, default `7`; manual backups untouched).
    pub daily_backup_retention: u16,
    /// Local calendar date (`YYYY-MM-DD`) of the most recent daily backup, if any.
    pub last_daily_backup_date: Option<String>,
}

/// Detailed view DTO for a single managed Minecraft server.
#[derive(Debug, Clone, Serialize)]
pub struct ManagedServerDetailDto {
    /// Live summary fields.
    #[serde(flatten)]
    pub summary: ManagedServerSummaryDto,
    /// Local world backups stored under `servers/<slug>/backups/`.
    pub backups: Vec<LocalBackupSummary>,
}

/// Concurrent multi-server manager owning a separate [`ManagedServerSupervisor`] per server slug.
pub struct ServerRegistry {
    data_root: PathBuf,
    paths: DataPaths,
    records: BTreeMap<String, ManagedServerRecord>,
    supervisors: BTreeMap<String, ManagedServerSupervisor>,
    /// Per-slug failure backoff `(consecutive_failures, retry_after)` for automatic daily backups
    /// so a failing backup never spams console `save` or hammers disk every 60s.
    daily_backup_backoff: BTreeMap<String, (u32, Instant)>,
}

impl ServerRegistry {
    /// Load or initialize the multi-server registry under `local_app_data/GTT`.
    pub fn load(local_app_data: &Path) -> Result<Self, String> {
        let paths = DataPaths::new(local_app_data, "GTT").map_err(|e| e.to_string())?;
        let data_root = paths.root().to_path_buf();
        let persisted = load_persisted(&data_root);

        let mut records = BTreeMap::new();
        for rec in persisted.servers {
            if is_valid_server_slug(&rec.slug) {
                records.insert(rec.slug.clone(), rec);
            }
        }

        // Auto-register any existing pre-registry `servers/minecraft-java` directory so upgrades
        // preserve the user's server seamlessly.
        let mut dirty = false;
        let legacy_dir = data_root.join("servers").join("minecraft-java");
        if legacy_dir.is_dir() && !records.contains_key("minecraft-java") {
            let port = read_server_port(&legacy_dir.join("server.properties")).unwrap_or(25565);
            records.insert(
                "minecraft-java".to_owned(),
                ManagedServerRecord {
                    slug: "minecraft-java".to_owned(),
                    display_name: "Default Minecraft Server".to_owned(),
                    game_profile_id: MINECRAFT_JAVA_PROFILE_ID.to_owned(),
                    local_port: port,
                    tailscale_port: port,
                    radmin_port: if port < 65535 { port + 1 } else { 25566 },
                    mc_version: None,
                    binary_source: None,
                    tmodloader_install_dir: None,
                    required_java_major: 21,
                    memory_mb: 2048,
                    created_at: now_epoch_string(),
                    linked_world_path: None,
                    linked_confined_world_file: None,
                    linked_world_sync: false,
                    last_world_sync_at: None,
                    daily_backup_enabled: true,
                    daily_backup_retention: default_daily_retention(),
                    last_daily_backup_date: None,
                },
            );
            dirty = true;
        }

        let mut supervisors = BTreeMap::new();
        for (slug, rec) in &records {
            let mut sup = ManagedServerSupervisor::new(paths.clone(), provisionable_default());
            let kind = runtime_kind_for_profile(&rec.game_profile_id);
            let _ = sup.recover_from_disk_for_game(slug, kind);
            supervisors.insert(slug.clone(), sup);
        }

        let reg = Self {
            data_root,
            paths,
            records,
            supervisors,
            daily_backup_backoff: BTreeMap::new(),
        };
        if dirty {
            let _ = reg.save();
        }
        Ok(reg)
    }

    fn save(&self) -> Result<(), String> {
        let persisted = PersistedServerRegistry {
            servers: self.records.values().cloned().collect(),
        };
        fs::create_dir_all(&self.data_root).map_err(|e| e.to_string())?;
        let bytes = serde_json::to_vec_pretty(&persisted).map_err(|e| e.to_string())?;
        let target = self.data_root.join(SERVERS_REGISTRY_FILE);
        let tmp = self.data_root.join(format!("{SERVERS_REGISTRY_FILE}.tmp"));
        let bak = self.data_root.join(format!("{SERVERS_REGISTRY_FILE}.bak"));
        fs::write(&tmp, &bytes).map_err(|e| e.to_string())?;
        let had_target = target.is_file();
        if had_target {
            let _ = fs::remove_file(&bak);
            if let Err(e) = fs::rename(&target, &bak) {
                let _ = fs::remove_file(&tmp);
                return Err(format!("failed rotating servers registry: {e}"));
            }
        }
        if let Err(e) = fs::rename(&tmp, &target) {
            let _ = fs::remove_file(&tmp);
            if had_target && bak.is_file() {
                let _ = fs::rename(&bak, &target);
            }
            return Err(format!("failed committing servers registry: {e}"));
        }
        let _ = fs::remove_file(&bak);
        Ok(())
    }

    fn next_available_port(&self, preferred_start: u16) -> u16 {
        let mut candidate = preferred_start.max(1024);
        while self.records.values().any(|r| r.local_port == candidate) && candidate < 65535 {
            candidate = candidate.saturating_add(1);
        }
        candidate
    }

    fn server_dir(&self, slug: &str) -> Result<PathBuf, String> {
        if !is_valid_server_slug(slug) {
            return Err("invalid server slug".to_owned());
        }
        self.paths
            .resolve(&["servers", slug])
            .map_err(|e| e.to_string())
    }

    /// Return a cloned [`ManagedServerRecord`] if `slug` exists in the registry.
    pub fn record(&self, slug: &str) -> Option<ManagedServerRecord> {
        self.records.get(slug).cloned()
    }

    /// Return `true` if `slug` exists and belongs to the Terraria server family
    /// (`"terraria"` or `"tmodloader"`).
    pub fn is_terraria(&self, slug: &str) -> bool {
        self.records
            .get(slug)
            .is_some_and(|r| is_terraria_family_id(&r.game_profile_id))
    }

    /// Return `true` if `slug` exists and is configured as a Modded Terraria (`tModLoader`) server.
    pub fn is_tmodloader(&self, slug: &str) -> bool {
        self.records
            .get(slug)
            .is_some_and(|r| r.game_profile_id == TMODLOADER_PROFILE_ID)
    }

    /// Poll a registered server's supervisor and return `(state, confirmed_players)` if registered.
    pub fn poll_runtime_state(&mut self, slug: &str) -> Option<(ManagedServerState, u32)> {
        if !self.records.contains_key(slug) {
            return None;
        }
        let sup = self.ensure_supervisor(slug).ok()?;
        let _ = sup.poll_process();
        Some((
            sup.status().state,
            sup.confirmed_presence().confirmed_players,
        ))
    }

    fn ensure_supervisor(&mut self, slug: &str) -> Result<&mut ManagedServerSupervisor, String> {
        let profile_id = self
            .records
            .get(slug)
            .map(|r| r.game_profile_id.clone())
            .ok_or_else(|| format!("server '{slug}' not found"))?;
        if !self.supervisors.contains_key(slug) {
            let mut sup = ManagedServerSupervisor::new(self.paths.clone(), provisionable_default());
            let _ = sup.recover_from_disk_for_game(slug, runtime_kind_for_profile(&profile_id));
            self.supervisors.insert(slug.to_owned(), sup);
        }
        self.supervisors
            .get_mut(slug)
            .ok_or_else(|| "supervisor missing".to_owned())
    }

    fn build_summary(&mut self, slug: &str) -> Result<ManagedServerSummaryDto, String> {
        let rec = self
            .records
            .get(slug)
            .cloned()
            .ok_or_else(|| format!("server '{slug}' not found"))?;
        let dir = self.server_dir(slug)?;
        let is_terraria_fam = is_terraria_family_id(&rec.game_profile_id);
        let is_tmod = rec.game_profile_id == TMODLOADER_PROFILE_ID;
        let has_binary = if is_tmod {
            dir.join("bin").join("tModLoader.dll").is_file()
                || rec
                    .tmodloader_install_dir
                    .as_deref()
                    .is_some_and(|p| Path::new(p).join("tModLoader.dll").is_file())
        } else if rec.game_profile_id == TERRARIA_PROFILE_ID {
            dir.join("bin").join("TerrariaServer.exe").is_file()
        } else {
            dir.join("server.jar").is_file()
        };
        let (installed_mod_count, enabled_mod_count) = if is_tmod {
            match list_installed_mods(&dir.join("mods")) {
                Ok(st) => {
                    let enabled = st.installed.iter().filter(|m| m.enabled).count();
                    (st.installed.len(), enabled)
                }
                Err(_) => (0, 0),
            }
        } else {
            (0, 0)
        };
        let backup_count = count_backup_dirs(&dir.join("backups"));

        let sup = self.ensure_supervisor(slug)?;
        let _ = sup.poll_process();
        let running = sup.has_running_process();
        let eula_required = !is_terraria_fam;
        let eula_accepted = if is_terraria_fam {
            true
        } else {
            sup.is_eula_accepted(slug).unwrap_or(false)
        };
        let status = sup.status().clone();
        let confirmed_players = sup.confirmed_presence().confirmed_players;

        let effective_state = if running {
            status.state.as_str()
        } else if !has_binary && status.state == ManagedServerState::NotInstalled {
            "not_installed"
        } else if matches!(
            status.state,
            ManagedServerState::Failed | ManagedServerState::Crashed
        ) {
            status.state.as_str()
        } else {
            "stopped"
        };

        let version = rec.mc_version.or(status.version);
        Ok(ManagedServerSummaryDto {
            slug: rec.slug,
            display_name: rec.display_name,
            game_profile_id: rec.game_profile_id,
            state: effective_state.to_owned(),
            running,
            has_binary,
            has_jar: has_binary,
            eula_required,
            eula_accepted,
            local_port: rec.local_port,
            tailscale_port: rec.tailscale_port,
            radmin_port: rec.radmin_port,
            mc_version: version.clone(),
            server_version: version,
            binary_source: rec.binary_source,
            tmodloader_install_dir: rec.tmodloader_install_dir,
            installed_mod_count,
            enabled_mod_count,
            required_java_major: rec.required_java_major,
            memory_mb: rec.memory_mb,
            confirmed_players,
            backup_count,
            last_log_excerpt: status.last_log_excerpt,
            created_at: rec.created_at,
            linked_world_path: rec.linked_world_path,
            linked_world_sync: rec.linked_world_sync,
            last_world_sync_at: rec.last_world_sync_at,
            daily_backup_enabled: rec.daily_backup_enabled,
            daily_backup_retention: rec.daily_backup_retention,
            last_daily_backup_date: rec.last_daily_backup_date,
        })
    }

    /// List all local Minecraft servers with fresh polled runtime status.
    pub fn list_servers(&mut self) -> Vec<ManagedServerSummaryDto> {
        let slugs: Vec<String> = self.records.keys().cloned().collect();
        let mut out = Vec::with_capacity(slugs.len());
        for slug in slugs {
            if let Ok(summary) = self.build_summary(&slug) {
                out.push(summary);
            }
        }
        out
    }

    /// Get detailed info + backups for one server.
    pub fn get_server(&mut self, slug: &str) -> Result<ManagedServerDetailDto, String> {
        let mut summary = self.build_summary(slug)?;
        let dir = self.server_dir(slug)?;
        let backups = scan_backups(&dir.join("backups"));
        summary.backup_count = backups.len();
        Ok(ManagedServerDetailDto { summary, backups })
    }

    /// Create a new isolated Minecraft server with safe loopback defaults (`SRV-004`, `SRV-010`,
    /// `SRV-015`).
    pub fn create_server(
        &mut self,
        req: CreateLocalServerRequest,
    ) -> Result<ManagedServerDetailDto, String> {
        if self.records.len() >= MAX_MANAGED_SERVERS {
            return Err(format!(
                "maximum of {MAX_MANAGED_SERVERS} local servers reached"
            ));
        }

        let display_name = req.display_name.trim().to_owned();
        if !gtt_protocol::is_valid_panel_label(&display_name) {
            return Err("display_name must be 1-64 non-control characters".to_owned());
        }

        let slug = match req.slug.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(explicit) => explicit.to_owned(),
            None => slugify_name(&display_name),
        };
        if !is_valid_server_slug(&slug) {
            return Err(
                "slug must match ^[a-z][a-z0-9-]{0,31}$ (lowercase letters, digits, hyphens)"
                    .to_owned(),
            );
        }
        if self.records.contains_key(&slug) {
            return Err(format!("a server with slug '{slug}' already exists"));
        }

        let game_profile_id = req.game_profile_id.trim().to_owned();
        if game_profile_id != MINECRAFT_JAVA_PROFILE_ID
            && game_profile_id != TERRARIA_PROFILE_ID
            && game_profile_id != TMODLOADER_PROFILE_ID
        {
            return Err(
                "game_profile_id must be 'minecraft-java', 'terraria', or 'tmodloader'".to_owned(),
            );
        }
        let is_terraria_fam = is_terraria_family_id(&game_profile_id);
        let is_tmod = game_profile_id == TMODLOADER_PROFILE_ID;

        let default_port = if is_terraria_fam {
            TERRARIA_DEFAULT_PORT
        } else {
            25565
        };
        let local_port = match req.local_port {
            Some(p) => validate_overlay_port(p)?,
            None => self.next_available_port(default_port),
        };
        if self.records.values().any(|r| r.local_port == local_port) {
            return Err(format!(
                "local port {local_port} is already assigned to another server"
            ));
        }

        let tailscale_port = match req.tailscale_port {
            Some(p) => validate_overlay_port(p)?,
            None => local_port,
        };
        let radmin_port = match req.radmin_port {
            Some(p) => validate_overlay_port(p)?,
            None => {
                if local_port < 65435 {
                    local_port + 100
                } else {
                    local_port
                }
            }
        };

        let memory_mb = req
            .memory_mb
            .unwrap_or_else(default_memory_mb)
            .clamp(MIN_SERVER_MEMORY_MB, MAX_SERVER_MEMORY_MB);

        let mut initial_tml_dir: Option<String> = None;
        let mut initial_binary_source: Option<String> = None;
        let mut initial_version: Option<String> = None;
        if is_tmod {
            if let Some(raw_dir) = req
                .tmodloader_install_dir
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let validated = validate_tmodloader_install_dir(Path::new(raw_dir))
                    .map_err(|e| e.to_string())?;
                initial_tml_dir = Some(gtt_engine::format_terraria_config_path(
                    &validated.install_dir,
                ));
                initial_binary_source = Some("steam_local".to_owned());
                initial_version = Some("local".to_owned());
            }
        }

        let dir = self.server_dir(&slug)?;
        fs::create_dir_all(dir.join("backups")).map_err(|e| e.to_string())?;

        if is_terraria_fam {
            fs::create_dir_all(dir.join("worlds")).map_err(|e| e.to_string())?;
            fs::create_dir_all(dir.join("bin")).map_err(|e| e.to_string())?;
            if is_tmod {
                fs::create_dir_all(dir.join("mods")).map_err(|e| e.to_string())?;
                fs::create_dir_all(dir.join("tml-data")).map_err(|e| e.to_string())?;
                let _ = write_enabled_mods(&dir.join("mods"), &[]);
            }
            let mut initial = terraria_preset_settings(req.preset.as_deref());
            initial.motd = sanitize_terraria_motd(&display_name);
            if let Some(wn) = req
                .world_name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                if !gtt_engine::is_valid_terraria_world_name(wn) {
                    return Err(
                        "world_name must be 1-32 ASCII letters, digits, spaces, underscores, or hyphens"
                            .to_owned(),
                    );
                }
                initial.world_name = wn.to_owned();
            }
            if let Some(ws) = req
                .world_size
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                initial.world_size = ws.to_ascii_lowercase();
            }
            if let Some(diff) = req
                .difficulty
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                initial.difficulty = diff.to_ascii_lowercase();
            }
            if let Some(max_p) = req.max_players {
                initial.max_players = max_p.clamp(1, 255);
            }
            if let Some(seed) = req.seed.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                initial.seed = seed.chars().filter(|c| !c.is_control()).take(128).collect();
            }
            if is_tmod {
                let _ = write_baseline_tmodloader_config(&dir, local_port, &initial)
                    .map_err(|e| e.to_string())?;
            } else {
                let _ = write_baseline_terraria_config(&dir, local_port, &initial)
                    .map_err(|e| e.to_string())?;
            }
        } else {
            fs::create_dir_all(dir.join("world")).map_err(|e| e.to_string())?;

            // Write locked safe baseline `server.properties` (`SRV-004`, `INV-1`, `GAME-008`).
            let props_path = dir.join("server.properties");
            let base_props = format!(
                "# Managed by GTT ({slug})\n\
                 server-ip=127.0.0.1\n\
                 server-port={local_port}\n\
                 enable-rcon=false\n\
                 enable-query=false\n\
                 online-mode=true\n\
                 motd={}\n",
                sanitize_motd(&display_name)
            );
            fs::write(&props_path, base_props).map_err(|e| e.to_string())?;

            // Apply optional preset + initial allow-listed properties.
            let mut init_patch = preset_patch(req.preset.as_deref());
            if let Some(gm) = req.gamemode.filter(|s| !s.trim().is_empty()) {
                init_patch.insert("gamemode".to_owned(), gm.trim().to_owned());
            }
            if let Some(diff) = req.difficulty.filter(|s| !s.trim().is_empty()) {
                init_patch.insert("difficulty".to_owned(), diff.trim().to_owned());
            }
            if let Some(max_p) = req.max_players {
                init_patch.insert("max-players".to_owned(), max_p.clamp(1, 100).to_string());
            }
            if !init_patch.is_empty() {
                patch_minecraft_settings(&props_path, &init_patch).map_err(|e| e.to_string())?;
            }

            // SRV-015: Never accept EULA on the host's behalf; create `eula=false`.
            let eula_path = dir.join("eula.txt");
            if !eula_path.exists() {
                fs::write(
                    &eula_path,
                    "# By changing the setting below to TRUE you are indicating your agreement to our EULA (https://aka.ms/MinecraftEULA).\neula=false\n",
                )
                .map_err(|e| e.to_string())?;
            }
        }

        let record = ManagedServerRecord {
            slug: slug.clone(),
            display_name,
            game_profile_id: game_profile_id.clone(),
            local_port,
            tailscale_port,
            radmin_port,
            mc_version: initial_version,
            binary_source: initial_binary_source,
            tmodloader_install_dir: initial_tml_dir,
            required_java_major: if is_terraria_fam { 0 } else { 21 },
            memory_mb,
            created_at: now_epoch_string(),
            linked_world_path: None,
            linked_confined_world_file: None,
            linked_world_sync: false,
            last_world_sync_at: None,
            daily_backup_enabled: true,
            daily_backup_retention: default_daily_retention(),
            last_daily_backup_date: None,
        };
        self.records.insert(slug.clone(), record);

        let mut sup = ManagedServerSupervisor::new(self.paths.clone(), provisionable_default());
        let _ = sup.recover_from_disk_for_game(&slug, runtime_kind_for_profile(&game_profile_id));
        self.supervisors.insert(slug.clone(), sup);
        self.save()?;

        self.get_server(&slug)
    }

    /// Delete a stopped server from the registry (and optionally remove its confined directory).
    pub fn delete_server(&mut self, slug: &str, delete_files: bool) -> Result<(), String> {
        if !self.records.contains_key(slug) {
            return Err(format!("server '{slug}' not found"));
        }
        if let Some(sup) = self.supervisors.get_mut(slug) {
            let _ = sup.poll_process();
            if sup.has_running_process() {
                return Err("stop the server before deleting it".to_owned());
            }
        }
        self.supervisors.remove(slug);
        self.records.remove(slug);
        self.save()?;

        if delete_files {
            let dir = self.server_dir(slug)?;
            if dir.exists() {
                fs::remove_dir_all(&dir)
                    .map_err(|e| format!("failed to remove server files: {e}"))?;
            }
        }
        Ok(())
    }

    /// Update display name, RAM, or ports for a server.
    pub fn update_meta(
        &mut self,
        slug: &str,
        req: UpdateServerMetaRequest,
    ) -> Result<ManagedServerDetailDto, String> {
        let is_running = self
            .supervisors
            .get_mut(slug)
            .map(|s| {
                let _ = s.poll_process();
                s.has_running_process()
            })
            .unwrap_or(false);

        if let Some(ref name) = req.display_name {
            let trimmed = name.trim();
            if !gtt_protocol::is_valid_panel_label(trimmed) {
                return Err("display_name must be 1-64 non-control characters".to_owned());
            }
        }
        if let Some(port) = req.local_port {
            let port = validate_overlay_port(port)?;
            if is_running {
                return Err("stop the server before changing its local port".to_owned());
            }
            if self
                .records
                .values()
                .any(|r| r.slug != slug && r.local_port == port)
            {
                return Err(format!(
                    "local port {port} is already assigned to another server"
                ));
            }
        }
        if let Some(port) = req.tailscale_port {
            validate_overlay_port(port)?;
        }
        if let Some(port) = req.radmin_port {
            validate_overlay_port(port)?;
        }

        let dir = self.server_dir(slug)?;
        let rec = self
            .records
            .get_mut(slug)
            .ok_or_else(|| format!("server '{slug}' not found"))?;
        if let Some(name) = req.display_name {
            rec.display_name = name.trim().to_owned();
        }
        if let Some(mem) = req.memory_mb {
            rec.memory_mb = mem.clamp(MIN_SERVER_MEMORY_MB, MAX_SERVER_MEMORY_MB);
        }
        if let Some(port) = req.local_port {
            rec.local_port = port;
            if is_terraria_family_id(&rec.game_profile_id) {
                rewrite_terraria_port(&dir.join("serverconfig.txt"), port)
                    .map_err(|e| e.to_string())?;
            } else {
                rewrite_server_port(&dir.join("server.properties"), port)?;
            }
        }
        if let Some(port) = req.tailscale_port {
            rec.tailscale_port = port;
        }
        if let Some(port) = req.radmin_port {
            rec.radmin_port = port;
        }
        self.save()?;
        self.get_server(slug)
    }

    /// Deliberately set or revoke host EULA acceptance for a single Minecraft server (`SRV-015`).
    pub fn set_eula(
        &mut self,
        slug: &str,
        accepted: bool,
    ) -> Result<ManagedServerDetailDto, String> {
        if self.is_terraria(slug) {
            return Err("Terraria servers do not require a Minecraft EULA".to_owned());
        }
        let dir = self.server_dir(slug)?;
        fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        let sup = self.ensure_supervisor(slug)?;
        sup.set_eula_accepted(slug, accepted)
            .map_err(|e| e.to_string())?;
        self.get_server(slug)
    }

    /// Download and SHA-1 verify an official Mojang `server.jar` into `servers/<slug>/server.jar`.
    pub fn download_mojang_jar(
        &mut self,
        slug: &str,
        version_id: &str,
        version_url: &str,
    ) -> Result<(String, u16), String> {
        if !self.records.contains_key(slug) {
            return Err(format!("server '{slug}' not found"));
        }
        if let Some(sup) = self.supervisors.get_mut(slug) {
            let _ = sup.poll_process();
            if sup.has_running_process() {
                return Err("stop the server before replacing server.jar".to_owned());
            }
        }
        if !is_allowed_mojang_url(version_url) {
            return Err("version_url is not on allow-listed Mojang HTTPS hosts".to_owned());
        }
        let mut transport = ProcessHttpsTransport::new();
        let resp = transport
            .send(&HttpRequest {
                method: HttpMethod::Get,
                url: version_url.to_owned(),
                headers: vec![("Accept".to_owned(), "application/json".to_owned())],
                body: None,
                connect_timeout: Duration::from_secs(5),
                request_timeout: Duration::from_secs(15),
                max_response_body_bytes: MAX_VERSION_JSON_BYTES,
            })
            .map_err(|e| format!("failed to fetch Mojang version metadata: {e}"))?;
        if !(200..300).contains(&resp.status) {
            return Err("Mojang version metadata returned non-200".to_owned());
        }
        let artifact = parse_version_server_artifact(&resp.body).map_err(|e| e.to_string())?;

        let srv_dir = self.server_dir(slug)?;
        fs::create_dir_all(&srv_dir).map_err(|e| e.to_string())?;
        let part_path = srv_dir.join("server.jar.part");
        let dest_path = srv_dir.join("server.jar");

        download_https_to_file(
            &artifact.url,
            &part_path,
            MAX_SERVER_JAR_BYTES,
            Duration::from_secs(180),
        )
        .map_err(|e| e.to_string())?;

        let verified_sha1 =
            verify_and_install_sha1(&part_path, &dest_path, &artifact.sha1, Some(artifact.size))
                .map_err(|e| e.to_string())?;

        if let Some(rec) = self.records.get_mut(slug) {
            rec.mc_version = Some(version_id.to_owned());
            rec.binary_source = Some("mojang".to_owned());
            rec.required_java_major = artifact.java_major_version;
        }
        self.save()?;
        Ok((verified_sha1, artifact.java_major_version))
    }

    /// Import a host-selected local/Steam `TerrariaServer.exe` into `servers/<slug>/bin/`
    /// (`ADR-025`, `SRV-002`, `SRV-010`).
    pub fn install_terraria_from_local(
        &mut self,
        slug: &str,
        local_exe_path: &str,
    ) -> Result<(String, usize), String> {
        let rec = self
            .records
            .get(slug)
            .cloned()
            .ok_or_else(|| format!("server '{slug}' not found"))?;
        if rec.game_profile_id != TERRARIA_PROFILE_ID {
            return Err(
                "local Terraria binary import is only valid for Terraria servers".to_owned(),
            );
        }
        if let Some(sup) = self.supervisors.get_mut(slug) {
            let _ = sup.poll_process();
            if sup.has_running_process() {
                return Err("stop the server before replacing TerrariaServer.exe".to_owned());
            }
        }
        let dir = self.server_dir(slug)?;
        let installed =
            import_local_terraria_binary(Path::new(local_exe_path.trim()), &dir.join("bin"))
                .map_err(|e| e.to_string())?;
        if let Some(r) = self.records.get_mut(slug) {
            r.binary_source = Some("steam_local".to_owned());
            if r.mc_version.is_none() {
                r.mc_version = Some("local".to_owned());
            }
        }
        self.save()?;
        Ok((installed.sha256, installed.files_installed))
    }

    /// Download and SHA-256 verify an official `terraria.org` dedicated server ZIP into
    /// `servers/<slug>/bin/` (`ADR-025`, `SRV-002`).
    pub fn download_terraria_zip(
        &mut self,
        slug: &str,
        version_digits: &str,
        expected_sha256: Option<&str>,
    ) -> Result<(String, String, usize), String> {
        let rec = self
            .records
            .get(slug)
            .cloned()
            .ok_or_else(|| format!("server '{slug}' not found"))?;
        if rec.game_profile_id != TERRARIA_PROFILE_ID {
            return Err("Terraria ZIP download is only valid for Terraria servers".to_owned());
        }
        if let Some(sup) = self.supervisors.get_mut(slug) {
            let _ = sup.poll_process();
            if sup.has_running_process() {
                return Err("stop the server before replacing TerrariaServer.exe".to_owned());
            }
        }

        let (url, sha256, version_label) = match find_pinned_terraria_release(version_digits) {
            Some(entry) => (
                entry.url,
                expected_sha256
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .unwrap_or(entry.sha256),
                entry.version_label,
            ),
            None => {
                let sha = expected_sha256
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        "version is not in the pinned SHA-256 catalog; provide expected_sha256 (64 hex chars) or import a local TerrariaServer.exe (SRV-002)".to_owned()
                    })?;
                let url = build_terraria_official_url(version_digits).map_err(|e| e.to_string())?;
                (url, sha.to_owned(), version_digits.trim().to_owned())
            }
        };

        let srv_dir = self.server_dir(slug)?;
        fs::create_dir_all(&srv_dir).map_err(|e| e.to_string())?;
        let part_path = srv_dir.join("terraria-server.zip.part");

        download_https_to_file(
            &url,
            &part_path,
            MAX_TERRARIA_ZIP_BYTES,
            Duration::from_secs(180),
        )
        .map_err(|e| e.to_string())?;

        let installed = verify_and_extract_terraria_zip(&part_path, &srv_dir.join("bin"), &sha256)
            .map_err(|e| e.to_string())?;

        if let Some(r) = self.records.get_mut(slug) {
            r.mc_version = Some(version_label.clone());
            r.binary_source = Some("terraria_zip".to_owned());
        }
        self.save()?;
        Ok((version_label, installed.sha256, installed.files_installed))
    }

    /// Link a host-local Steam/custom tModLoader installation read-only in-place (`ADR-026`,
    /// `SRV-010`). Zero binary duplication; all runtime writes stay confined inside `servers/<slug>/`.
    pub fn link_local_tmodloader(
        &mut self,
        slug: &str,
        install_dir: &str,
    ) -> Result<(String, String, u16), String> {
        let rec = self
            .records
            .get(slug)
            .cloned()
            .ok_or_else(|| format!("server '{slug}' not found"))?;
        if rec.game_profile_id != TMODLOADER_PROFILE_ID {
            return Err(
                "tModLoader runtime linking is only valid for tModLoader servers".to_owned(),
            );
        }
        if let Some(sup) = self.supervisors.get_mut(slug) {
            let _ = sup.poll_process();
            if sup.has_running_process() {
                return Err("stop the server before changing its tModLoader runtime".to_owned());
            }
        }
        let validated = validate_tmodloader_install_dir(Path::new(install_dir.trim()))
            .map_err(|e| e.to_string())?;
        let clean_dir = gtt_engine::format_terraria_config_path(&validated.install_dir);
        let clean_dotnet = gtt_engine::format_terraria_config_path(&validated.dotnet_path);

        let dir = self.server_dir(slug)?;
        let extracted_dll = dir.join("bin").join("tModLoader.dll");
        if extracted_dll.is_file() {
            let _ = fs::remove_file(&extracted_dll);
        }

        if let Some(r) = self.records.get_mut(slug) {
            r.tmodloader_install_dir = Some(clean_dir.clone());
            r.binary_source = Some("steam_local".to_owned());
            r.mc_version = detect_tmodloader_dll_version(&validated.dll_path)
                .map(|(y, m)| format!("{y}.{m}"))
                .or_else(|| Some("local".to_owned()));
        }
        self.save()?;
        Ok((clean_dir, clean_dotnet, validated.dotnet_major))
    }

    /// Download and SHA-256 verify an official tModLoader GitHub Release `tModLoader.zip` into
    /// `servers/<slug>/bin/` (`ADR-026`, `SRV-002`).
    pub fn download_tmodloader_zip(
        &mut self,
        slug: &str,
        release_tag: &str,
        expected_sha256: &str,
    ) -> Result<(String, String, usize), String> {
        let rec = self
            .records
            .get(slug)
            .cloned()
            .ok_or_else(|| format!("server '{slug}' not found"))?;
        if rec.game_profile_id != TMODLOADER_PROFILE_ID {
            return Err(
                "tModLoader GitHub ZIP download is only valid for tModLoader servers".to_owned(),
            );
        }
        if let Some(sup) = self.supervisors.get_mut(slug) {
            let _ = sup.poll_process();
            if sup.has_running_process() {
                return Err("stop the server before replacing its tModLoader runtime".to_owned());
            }
        }
        let sha = expected_sha256.trim();
        if sha.len() != 64 || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(
                "expected_sha256 (64 hex chars) is required to verify official tModLoader.zip (SRV-002)"
                    .to_owned(),
            );
        }
        let url = build_tmodloader_github_url(release_tag).map_err(|e| e.to_string())?;
        let srv_dir = self.server_dir(slug)?;
        fs::create_dir_all(&srv_dir).map_err(|e| e.to_string())?;
        let part_path = srv_dir.join("tmodloader.zip.part");

        download_https_to_file(
            &url,
            &part_path,
            MAX_TMODLOADER_ZIP_BYTES,
            Duration::from_secs(300),
        )
        .map_err(|e| e.to_string())?;

        let extracted = verify_and_extract_tmodloader_zip(&part_path, &srv_dir.join("bin"), sha)
            .map_err(|e| e.to_string())?;

        let clean_tag = release_tag
            .trim()
            .trim_start_matches('v')
            .trim_start_matches('V')
            .to_owned();
        if let Some(r) = self.records.get_mut(slug) {
            r.tmodloader_install_dir = None;
            r.mc_version = Some(clean_tag.clone());
            r.binary_source = Some("github_zip".to_owned());
        }
        self.save()?;
        Ok((clean_tag, extracted.sha256, extracted.files_installed))
    }

    /// List installed `.tmod` files and `enabled.json` status for a tModLoader server.
    pub fn get_tmodloader_mods(&self, slug: &str) -> Result<TModLoaderServerModsStatus, String> {
        if !self.is_tmodloader(slug) {
            return Err("mod management is only valid for tModLoader servers".to_owned());
        }
        let dir = self.server_dir(slug)?;
        list_installed_mods(&dir.join("mods")).map_err(|e| e.to_string())
    }

    /// Import a single `.tmod` file into `servers/<slug>/mods/` and optionally enable it.
    pub fn import_tmodloader_mod(
        &mut self,
        slug: &str,
        source_tmod_path: &str,
        enable: bool,
    ) -> Result<TModLoaderInstalledMod, String> {
        if !self.is_tmodloader(slug) {
            return Err("mod import is only valid for tModLoader servers".to_owned());
        }
        if let Some(sup) = self.supervisors.get_mut(slug) {
            let _ = sup.poll_process();
            if sup.has_running_process() {
                return Err("stop the server before importing or modifying mods".to_owned());
            }
        }
        let dir = self.server_dir(slug)?;
        import_tmod_file(
            Path::new(source_tmod_path.trim()),
            &dir.join("mods"),
            enable,
        )
        .map_err(|e| e.to_string())
    }

    fn resolve_tmodloader_target_version(&self, slug: &str) -> Option<(u32, u32)> {
        let rec = self.records.get(slug)?;
        let dir = self.server_dir(slug).ok()?;
        let bin_dll = dir.join("bin").join("tModLoader.dll");
        if bin_dll.is_file() {
            if let Some(v) = detect_tmodloader_dll_version(&bin_dll) {
                return Some(v);
            }
        }
        if let Some(ref linked) = rec.tmodloader_install_dir {
            let dll = Path::new(linked).join("tModLoader.dll");
            if let Some(v) = detect_tmodloader_dll_version(&dll) {
                return Some(v);
            }
        }
        None
    }

    /// Import a local tModLoader ModPack into `servers/<slug>/mods/`, resolving local & Steam
    /// Workshop (`1281930`) `.tmod` files compatible with this server's `tModLoader.dll` version.
    pub fn import_tmodloader_modpack(
        &mut self,
        slug: &str,
        pack_dir: &str,
    ) -> Result<TModLoaderModPackImportResult, String> {
        if !self.is_tmodloader(slug) {
            return Err("ModPack import is only valid for tModLoader servers".to_owned());
        }
        if let Some(sup) = self.supervisors.get_mut(slug) {
            let _ = sup.poll_process();
            if sup.has_running_process() {
                return Err("stop the server before importing a ModPack".to_owned());
            }
        }
        let dir = self.server_dir(slug)?;
        let target_ver = self.resolve_tmodloader_target_version(slug);
        let available = detect_local_tmodloader_mods_for_version(target_ver);
        import_tmodloader_modpack(Path::new(pack_dir.trim()), &dir, &available)
            .map_err(|e| e.to_string())
    }

    /// Refresh all staged `.tmod` files in `servers/<slug>/mods/` against compatible Steam
    /// Workshop / local builds for this server's `tModLoader.dll` version, and optionally
    /// re-enable mods that tModLoader previously auto-disabled.
    pub fn resync_tmodloader_mods(
        &mut self,
        slug: &str,
        reenable_disabled: bool,
    ) -> Result<TModLoaderModsRefreshResult, String> {
        if !self.is_tmodloader(slug) {
            return Err("mod resync is only valid for tModLoader servers".to_owned());
        }
        if let Some(sup) = self.supervisors.get_mut(slug) {
            let _ = sup.poll_process();
            if sup.has_running_process() {
                return Err("stop the server before resyncing mods".to_owned());
            }
        }
        let dir = self.server_dir(slug)?;
        let target_ver = self.resolve_tmodloader_target_version(slug);
        let available = detect_local_tmodloader_mods_for_version(target_ver);
        refresh_installed_mods_from_sources(
            &dir.join("mods"),
            &available,
            target_ver,
            reenable_disabled,
        )
        .map_err(|e| e.to_string())
    }

    /// Enable or disable a mod in `servers/<slug>/mods/enabled.json`.
    pub fn toggle_tmodloader_mod(
        &mut self,
        slug: &str,
        mod_name: &str,
        enabled: bool,
    ) -> Result<TModLoaderServerModsStatus, String> {
        if !self.is_tmodloader(slug) {
            return Err("mod toggling is only valid for tModLoader servers".to_owned());
        }
        if let Some(sup) = self.supervisors.get_mut(slug) {
            let _ = sup.poll_process();
            if sup.has_running_process() {
                return Err("stop the server before toggling mods".to_owned());
            }
        }
        let dir = self.server_dir(slug)?;
        set_mod_enabled(&dir.join("mods"), mod_name, enabled).map_err(|e| e.to_string())
    }

    /// Remove a `.tmod` file from `servers/<slug>/mods/` and `enabled.json`.
    pub fn remove_tmodloader_mod(
        &mut self,
        slug: &str,
        mod_name: &str,
    ) -> Result<TModLoaderServerModsStatus, String> {
        if !self.is_tmodloader(slug) {
            return Err("mod removal is only valid for tModLoader servers".to_owned());
        }
        if let Some(sup) = self.supervisors.get_mut(slug) {
            let _ = sup.poll_process();
            if sup.has_running_process() {
                return Err("stop the server before removing mods".to_owned());
            }
        }
        let dir = self.server_dir(slug)?;
        remove_installed_mod(&dir.join("mods"), mod_name).map_err(|e| e.to_string())
    }

    /// Start one specific managed server process without stopping other servers.
    pub fn start_server(&mut self, slug: &str) -> Result<ManagedServerSummaryDto, String> {
        self.start_server_with_password(slug, None)
    }

    /// Start one specific managed server process, optionally applying a vault-backed Terraria join
    /// password over `stdin` once `"Server started"` is observed (`ADR-025`, `SEC-002`).
    pub fn start_server_with_password(
        &mut self,
        slug: &str,
        terraria_password: Option<String>,
    ) -> Result<ManagedServerSummaryDto, String> {
        let rec = self
            .records
            .get(slug)
            .cloned()
            .ok_or_else(|| format!("server '{slug}' not found"))?;
        let dir = self.server_dir(slug)?;

        if rec.game_profile_id == TMODLOADER_PROFILE_ID {
            let bin_dir = dir.join("bin");
            let runtime_dir = if bin_dir.join("tModLoader.dll").is_file() {
                bin_dir
            } else if let Some(ref linked) = rec.tmodloader_install_dir {
                PathBuf::from(linked)
            } else {
                return Err(
                    "tModLoader runtime is not configured yet; link your local Steam tModLoader install or download an official GitHub ZIP first"
                        .to_owned(),
                );
            };
            let validated =
                validate_tmodloader_install_dir(&runtime_dir).map_err(|e| e.to_string())?;
            let mods_dir = dir.join("mods");
            let tml_data_dir = dir.join("tml-data");
            fs::create_dir_all(&mods_dir).map_err(|e| e.to_string())?;
            fs::create_dir_all(&tml_data_dir).map_err(|e| e.to_string())?;
            let cfg_path = dir.join("serverconfig.txt");
            if !cfg_path.is_file() {
                let _ = write_baseline_tmodloader_config(
                    &dir,
                    rec.local_port,
                    &TerrariaSettings::default(),
                )
                .map_err(|e| e.to_string())?;
            } else {
                let _ = normalize_terraria_config_paths(&cfg_path);
            }
            if rec.linked_world_sync {
                if let Some(ref linked) = rec.linked_world_path {
                    if let Ok(confined) = active_terraria_world_file(&dir) {
                        if verify_linked_confined_world(&rec, &confined).is_ok() {
                            if let Ok(sync_res) = sync_terraria_world(
                                &confined,
                                Path::new(linked),
                                TerrariaSyncDirection::PullIfNewer,
                            ) {
                                if matches!(
                                    sync_res.outcome,
                                    TerrariaSyncOutcome::PulledFromSource
                                        | TerrariaSyncOutcome::PushedToSource
                                ) {
                                    if let Some(r) = self.records.get_mut(slug) {
                                        r.last_world_sync_at =
                                            Some(sync_res.synced_epoch_secs.to_string());
                                    }
                                    let _ = self.save();
                                }
                            }
                        }
                    }
                }
            }
            // Automatically bring staged `.tmod` files up to date with the latest compatible Steam
            // Workshop / local build for this `tModLoader.dll` before booting, without changing
            // `enabled.json` (fast size + `.tmod` header version + mtime check).
            let target_ver = detect_tmodloader_dll_version(&validated.dll_path);
            let available = detect_local_tmodloader_mods_for_version(target_ver);
            let _ = refresh_installed_mods_from_sources_with_mode(
                &mods_dir, &available, target_ver, false, false,
            );
            let launch = ServerLaunchSpec::tmodloader(
                validated.dotnet_path,
                validated.dll_path,
                &cfg_path,
                &tml_data_dir,
                &mods_dir,
                rec.local_port,
            );
            let post_ready_cmd = terraria_password
                .map(|pw| pw.trim().to_owned())
                .filter(|pw| !pw.is_empty() && !pw.chars().any(char::is_control))
                .map(|pw| format!("password {pw}"));
            let sup = self.ensure_supervisor(slug)?;
            sup.start_server_with_post_ready_command(slug, launch, post_ready_cmd)
                .map_err(|e| e.to_string())?;
            return self.build_summary(slug);
        }

        if rec.game_profile_id == TERRARIA_PROFILE_ID {
            let exe = dir.join("bin").join("TerrariaServer.exe");
            if !exe.is_file() {
                return Err(
                    "TerrariaServer.exe is not installed yet; import from Steam or download an official ZIP first"
                        .to_owned(),
                );
            }
            let cfg_path = dir.join("serverconfig.txt");
            if !cfg_path.is_file() {
                let _ = write_baseline_terraria_config(
                    &dir,
                    rec.local_port,
                    &TerrariaSettings::default(),
                )
                .map_err(|e| e.to_string())?;
            } else {
                // Auto-repair any legacy `\\?\` verbatim paths that .NET TerrariaServer.exe rejects.
                let _ = normalize_terraria_config_paths(&cfg_path);
            }
            // If two-way world sync is linked, pull newer external single-player edits safely before start.
            if rec.linked_world_sync {
                if let Some(ref linked) = rec.linked_world_path {
                    if let Ok(confined) = active_terraria_world_file(&dir) {
                        if verify_linked_confined_world(&rec, &confined).is_ok() {
                            if let Ok(sync_res) = sync_terraria_world(
                                &confined,
                                Path::new(linked),
                                TerrariaSyncDirection::PullIfNewer,
                            ) {
                                if matches!(
                                    sync_res.outcome,
                                    TerrariaSyncOutcome::PulledFromSource
                                        | TerrariaSyncOutcome::PushedToSource
                                ) {
                                    if let Some(r) = self.records.get_mut(slug) {
                                        r.last_world_sync_at =
                                            Some(sync_res.synced_epoch_secs.to_string());
                                    }
                                    let _ = self.save();
                                }
                            }
                        }
                    }
                }
            }
            let launch = ServerLaunchSpec::terraria(exe, rec.local_port);
            let post_ready_cmd = terraria_password
                .map(|pw| pw.trim().to_owned())
                .filter(|pw| !pw.is_empty() && !pw.chars().any(char::is_control))
                .map(|pw| format!("password {pw}"));
            let sup = self.ensure_supervisor(slug)?;
            sup.start_server_with_post_ready_command(slug, launch, post_ready_cmd)
                .map_err(|e| e.to_string())?;
            return self.build_summary(slug);
        }

        if !dir.join("server.jar").is_file() {
            return Err(
                "server.jar is not installed yet; download a Mojang release first".to_owned(),
            );
        }

        let mut launch = ServerLaunchSpec::detect_system_java(rec.required_java_major)
            .map_err(|e| format!("Java runtime validation failed: {e}"))?;
        launch.args = vec![
            format!("-Xms{}M", rec.memory_mb.min(1024)),
            format!("-Xmx{}M", rec.memory_mb),
            "-jar".to_owned(),
            "server.jar".to_owned(),
            "nogui".to_owned(),
        ];

        let sup = self.ensure_supervisor(slug)?;
        sup.start_server(slug, launch).map_err(|e| e.to_string())?;
        self.build_summary(slug)
    }

    /// Gracefully stop one specific managed server process (`stop` for MC, `exit` for Terraria).
    ///
    /// For Terraria servers with two-way world sync enabled, pushes the saved confined `.wld` file
    /// back to the linked external save file atomically after `TerrariaServer.exe` exits.
    pub fn stop_server(&mut self, slug: &str) -> Result<ManagedServerSummaryDto, String> {
        let sup = self.ensure_supervisor(slug)?;
        sup.stop_server(Duration::from_secs(10))
            .map_err(|e| e.to_string())?;
        if let Some(rec) = self.records.get(slug).cloned() {
            if is_terraria_family_id(&rec.game_profile_id) && rec.linked_world_sync {
                if let Some(ref linked) = rec.linked_world_path {
                    if let Ok(dir) = self.server_dir(slug) {
                        if let Ok(confined) = active_terraria_world_file(&dir) {
                            if verify_linked_confined_world(&rec, &confined).is_ok() {
                                if let Ok(sync_res) = sync_terraria_world(
                                    &confined,
                                    Path::new(linked),
                                    TerrariaSyncDirection::PushToSource,
                                ) {
                                    if matches!(
                                        sync_res.outcome,
                                        TerrariaSyncOutcome::PushedToSource
                                            | TerrariaSyncOutcome::PulledFromSource
                                    ) {
                                        if let Some(r) = self.records.get_mut(slug) {
                                            r.last_world_sync_at =
                                                Some(sync_res.synced_epoch_secs.to_string());
                                        }
                                        let _ = self.save();
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        self.build_summary(slug)
    }

    /// Import an existing host-local Terraria `.wld` save into `servers/<slug>/worlds/` and
    /// optionally link it for safe two-way sync (`SRV-010`, `ADR-025`).
    pub fn import_terraria_world(
        &mut self,
        slug: &str,
        source_wld_path: &str,
        link_sync: bool,
        world_name_override: Option<&str>,
    ) -> Result<TerrariaImportedWorld, String> {
        let rec = self
            .records
            .get(slug)
            .cloned()
            .ok_or_else(|| format!("server '{slug}' not found"))?;
        if !is_terraria_family_id(&rec.game_profile_id) {
            return Err(
                "world .wld import is only valid for Terraria and tModLoader servers".to_owned(),
            );
        }
        if let Some(sup) = self.supervisors.get_mut(slug) {
            let _ = sup.poll_process();
            if sup.has_running_process() {
                return Err("stop the server before importing an existing world file".to_owned());
            }
        }
        let dir = self.server_dir(slug)?;
        let imported =
            import_terraria_world(Path::new(source_wld_path.trim()), &dir, world_name_override)
                .map_err(|e| e.to_string())?;
        let confined_file_name = imported
            .confined_wld_path
            .file_name()
            .and_then(|n| n.to_str())
            .map(ToOwned::to_owned);
        if let Some(r) = self.records.get_mut(slug) {
            if link_sync {
                r.linked_world_path = Some(imported.source_wld_path.clone());
                r.linked_confined_world_file = confined_file_name;
                r.linked_world_sync = true;
                r.last_world_sync_at = Some(now_epoch_string());
            } else {
                r.linked_world_path = None;
                r.linked_confined_world_file = None;
                r.linked_world_sync = false;
                r.last_world_sync_at = None;
            }
        }
        self.save()?;
        Ok(imported)
    }

    /// Synchronize a Terraria server's confined `.wld` with its linked external `.wld` file.
    pub fn sync_terraria_world(
        &mut self,
        slug: &str,
        direction: TerrariaSyncDirection,
    ) -> Result<TerrariaSyncResult, String> {
        let rec = self
            .records
            .get(slug)
            .cloned()
            .ok_or_else(|| format!("server '{slug}' not found"))?;
        if !is_terraria_family_id(&rec.game_profile_id) {
            return Err(
                "linked world sync is only valid for Terraria and tModLoader servers".to_owned(),
            );
        }
        let linked = rec
            .linked_world_path
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| "no external Terraria world file is linked to this server".to_owned())?
            .to_owned();

        let dir = self.server_dir(slug)?;
        let confined = active_terraria_world_file(&dir).map_err(|e| e.to_string())?;
        verify_linked_confined_world(&rec, &confined)?;

        let is_running = self
            .supervisors
            .get_mut(slug)
            .map(|s| {
                let _ = s.poll_process();
                s.has_running_process()
            })
            .unwrap_or(false);

        if is_running
            && matches!(
                direction,
                TerrariaSyncDirection::PullFromSource | TerrariaSyncDirection::PullIfNewer
            )
        {
            return Err(
                "stop the Terraria server before pulling an external world file into GTT"
                    .to_owned(),
            );
        }
        let effective_dir = if is_running {
            // While running, ask Terraria to flush the live world to disk and wait for the save
            // completion log marker so we never push a half-written `.wld`.
            if let Some(sup) = self.supervisors.get_mut(slug) {
                let saved = sup
                    .flush_running_world_save(Duration::from_secs(6))
                    .map_err(|e| format!("failed requesting live world save: {e}"))?;
                if !saved {
                    return Err(
                        "Terraria server did not confirm world save completion within 6s; stop the server or retry once saving finishes"
                            .to_owned(),
                    );
                }
            }
            TerrariaSyncDirection::PushToSource
        } else {
            direction
        };

        let res = sync_terraria_world(&confined, Path::new(&linked), effective_dir)
            .map_err(|e| e.to_string())?;
        if matches!(
            res.outcome,
            TerrariaSyncOutcome::PushedToSource | TerrariaSyncOutcome::PulledFromSource
        ) {
            if let Some(r) = self.records.get_mut(slug) {
                r.last_world_sync_at = Some(res.synced_epoch_secs.to_string());
            }
            self.save()?;
        }
        Ok(res)
    }

    /// Unlink an external Terraria `.wld` file without deleting GTT's confined world copy.
    pub fn unlink_terraria_world(&mut self, slug: &str) -> Result<ManagedServerDetailDto, String> {
        let rec = self
            .records
            .get_mut(slug)
            .ok_or_else(|| format!("server '{slug}' not found"))?;
        rec.linked_world_path = None;
        rec.linked_confined_world_file = None;
        rec.linked_world_sync = false;
        self.save()?;
        self.get_server(slug)
    }

    /// Configure the automatic once-a-day backup schedule and retention count (`1..=30`, `SRV-008`).
    pub fn set_daily_backup_policy(
        &mut self,
        slug: &str,
        enabled: bool,
        retention: Option<u16>,
    ) -> Result<ManagedServerDetailDto, String> {
        let rec = self
            .records
            .get_mut(slug)
            .ok_or_else(|| format!("server '{slug}' not found"))?;
        rec.daily_backup_enabled = enabled;
        if let Some(keep) = retention {
            rec.daily_backup_retention = keep.clamp(1, 30);
        }
        self.save()?;
        self.get_server(slug)
    }

    /// Run a daily backup (`daily-YYYY-MM-DD`) for one server if due (or when `force` is true),
    /// pruning older `daily-*` snapshots beyond `daily_backup_retention` while keeping all manual
    /// backups intact (`SRV-008`).
    pub fn run_daily_backup_for_server(
        &mut self,
        slug: &str,
        today_ymd: &str,
        force: bool,
    ) -> Result<Option<String>, String> {
        if !is_valid_ymd_date(today_ymd) {
            return Err("today_ymd must match YYYY-MM-DD".to_owned());
        }
        let rec = self
            .records
            .get(slug)
            .cloned()
            .ok_or_else(|| format!("server '{slug}' not found"))?;
        if !force {
            if !rec.daily_backup_enabled || rec.last_daily_backup_date.as_deref() == Some(today_ymd)
            {
                return Ok(None);
            }
            if let Some((_, retry_after)) = self.daily_backup_backoff.get(slug) {
                if Instant::now() < *retry_after {
                    return Ok(None);
                }
            }
        }

        let dir = self.server_dir(slug)?;
        let is_terraria = is_terraria_family_id(&rec.game_profile_id);
        let world_subdir = if is_terraria { "worlds" } else { "world" };
        if !dir_has_world_files(&dir.join(world_subdir), is_terraria) {
            return Ok(None);
        }

        let backup_id = format!("daily-{today_ymd}");
        let existing_daily_dir = dir.join("backups").join(&backup_id);
        if !force
            && existing_daily_dir.is_dir()
            && dir_has_world_files(&existing_daily_dir, is_terraria)
        {
            // Today's snapshot already exists on disk (e.g. crash before registry save); adopt it
            // without re-copying the entire world.
            self.daily_backup_backoff.remove(slug);
            if let Some(r) = self.records.get_mut(slug) {
                r.last_daily_backup_date = Some(today_ymd.to_owned());
            }
            let _ = self.save();
            return Ok(None);
        }

        let is_running = self
            .supervisors
            .get_mut(slug)
            .map(|s| {
                let _ = s.poll_process();
                s.has_running_process()
            })
            .unwrap_or(false);
        if is_running {
            if let Some(sup) = self.supervisors.get_mut(slug) {
                let _ = sup.flush_running_world_save(Duration::from_secs(6));
            }
        }

        let sup = self.ensure_supervisor(slug)?;
        if let Err(err) = sup.backup_world_subdir(slug, &backup_id, world_subdir) {
            if !force {
                let prev_fails = self
                    .daily_backup_backoff
                    .get(slug)
                    .map_or(0, |(c, _)| *c)
                    .saturating_add(1);
                let delay_secs = match prev_fails {
                    1 => 300,
                    2 => 900,
                    3 => 1800,
                    _ => 3600,
                };
                self.daily_backup_backoff.insert(
                    slug.to_owned(),
                    (prev_fails, Instant::now() + Duration::from_secs(delay_secs)),
                );
            }
            return Err(err.to_string());
        }
        self.daily_backup_backoff.remove(slug);

        // If Terraria has a linked world, also sync the fresh save back to the original `.wld`.
        if is_terraria && rec.linked_world_sync {
            if let Some(ref linked) = rec.linked_world_path {
                if let Ok(confined) = active_terraria_world_file(&dir) {
                    if verify_linked_confined_world(&rec, &confined).is_ok() {
                        if let Ok(sync_res) = sync_terraria_world(
                            &confined,
                            Path::new(linked),
                            TerrariaSyncDirection::PushToSource,
                        ) {
                            if matches!(
                                sync_res.outcome,
                                TerrariaSyncOutcome::PushedToSource
                                    | TerrariaSyncOutcome::PulledFromSource
                            ) {
                                if let Some(r) = self.records.get_mut(slug) {
                                    r.last_world_sync_at =
                                        Some(sync_res.synced_epoch_secs.to_string());
                                }
                            }
                        }
                    }
                }
            }
        }

        prune_daily_backups(
            &dir.join("backups"),
            usize::from(rec.daily_backup_retention.clamp(1, 30)),
        );

        if let Some(r) = self.records.get_mut(slug) {
            r.last_daily_backup_date = Some(today_ymd.to_owned());
        }
        self.save()?;
        Ok(Some(backup_id))
    }

    /// Run all due once-a-day backups across every registered server for `today_ymd` (`YYYY-MM-DD`).
    pub fn run_due_daily_backups(&mut self, today_ymd: &str) -> Vec<(String, String)> {
        let slugs: Vec<String> = self.records.keys().cloned().collect();
        let mut created = Vec::new();
        for slug in slugs {
            if let Ok(Some(backup_id)) = self.run_daily_backup_for_server(&slug, today_ymd, false) {
                created.push((slug, backup_id));
            }
        }
        created
    }

    /// Read all 27 allow-listed Minecraft `server.properties` values for a single server.
    pub fn get_settings(&self, slug: &str) -> Result<MinecraftSettings, String> {
        let dir = self.server_dir(slug)?;
        read_minecraft_settings(&dir.join("server.properties")).map_err(|e| e.to_string())
    }

    /// Patch allow-listed Minecraft `server.properties` values for a single server (`SRV-004`).
    pub fn patch_settings(
        &self,
        slug: &str,
        patch: &BTreeMap<String, String>,
    ) -> Result<MinecraftSettings, String> {
        if !self.records.contains_key(slug) {
            return Err(format!("server '{slug}' not found"));
        }
        let dir = self.server_dir(slug)?;
        fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        patch_minecraft_settings(&dir.join("server.properties"), patch).map_err(|e| e.to_string())
    }

    /// Read allow-listed Terraria `serverconfig.txt` settings for a single Terraria server.
    pub fn get_terraria_settings(&self, slug: &str) -> Result<TerrariaSettings, String> {
        let dir = self.server_dir(slug)?;
        read_terraria_settings(&dir.join("serverconfig.txt")).map_err(|e| e.to_string())
    }

    /// Patch allow-listed Terraria `serverconfig.txt` settings (`ADR-025`, `SRV-004`).
    pub fn patch_terraria_settings(
        &self,
        slug: &str,
        patch: &BTreeMap<String, String>,
    ) -> Result<TerrariaSettings, String> {
        if !self.records.contains_key(slug) {
            return Err(format!("server '{slug}' not found"));
        }
        let dir = self.server_dir(slug)?;
        let worlds_dir = dir.join("worlds");
        fs::create_dir_all(&worlds_dir).map_err(|e| e.to_string())?;
        patch_terraria_settings(&dir.join("serverconfig.txt"), patch, &worlds_dir)
            .map_err(|e| e.to_string())
    }

    /// Read IP-redacted Terraria `banlist.txt` entries (`PRIV-002`).
    pub fn get_banlist(&self, slug: &str) -> Result<Vec<TerrariaBanEntry>, String> {
        let dir = self.server_dir(slug)?;
        read_terraria_banlist(&dir.join("banlist.txt")).map_err(|e| e.to_string())
    }

    /// Read `whitelist.json` entries for a single Minecraft server.
    pub fn get_whitelist(&self, slug: &str) -> Result<Vec<WhitelistEntry>, String> {
        let dir = self.server_dir(slug)?;
        read_whitelist(&dir.join("whitelist.json")).map_err(|e| e.to_string())
    }

    /// Poll and return recent IP-redacted console log lines for a single server.
    pub fn get_logs(&mut self, slug: &str, max_lines: usize) -> Result<Vec<String>, String> {
        let sup = self.ensure_supervisor(slug)?;
        let _ = sup.poll_process();
        Ok(sup.recent_log_lines(max_lines.clamp(1, 200)))
    }

    /// Resolve the best target server slug for legacy single-server console/log routes:
    /// prefers `preferred_slug` if running, then any currently running registered server,
    /// then `preferred_slug` if registered, then the first registered server.
    pub fn resolve_console_slug(&mut self, preferred_slug: &str) -> Option<String> {
        let slugs: Vec<String> = self.records.keys().cloned().collect();
        if slugs.is_empty() {
            return None;
        }
        if self.records.contains_key(preferred_slug) {
            if let Ok(sup) = self.ensure_supervisor(preferred_slug) {
                let _ = sup.poll_process();
                if sup.has_running_process() {
                    return Some(preferred_slug.to_owned());
                }
            }
        }
        for slug in &slugs {
            if slug == preferred_slug {
                continue;
            }
            if let Ok(sup) = self.ensure_supervisor(slug) {
                let _ = sup.poll_process();
                if sup.has_running_process() {
                    return Some(slug.clone());
                }
            }
        }
        if self.records.contains_key(preferred_slug) {
            return Some(preferred_slug.to_owned());
        }
        slugs.into_iter().next()
    }

    /// Send a single-line console command to one running server's stdin.
    pub fn send_console(&mut self, slug: &str, command: &str) -> Result<(), String> {
        let sup = self.ensure_supervisor(slug)?;
        let _ = sup.poll_process();
        sup.send_console_command(command).map_err(|e| e.to_string())
    }

    /// Create a local world backup for one server (`world/` for MC, `worlds/` for Terraria, `SRV-008`).
    pub fn create_backup(&mut self, slug: &str, label: Option<&str>) -> Result<String, String> {
        let backup_id = make_backup_id(label);
        let subdir = if self.is_terraria(slug) {
            "worlds"
        } else {
            "world"
        };
        let sup = self.ensure_supervisor(slug)?;
        if sup.has_running_process() {
            let _ = sup.flush_running_world_save(Duration::from_secs(6));
        }
        let _ = sup
            .backup_world_subdir(slug, &backup_id, subdir)
            .map_err(|e| e.to_string())?;
        Ok(backup_id)
    }

    /// Restore a local world backup for one server (`world/` for MC, `worlds/` for Terraria, `SRV-008`).
    pub fn restore_backup(&mut self, slug: &str, backup_id: &str) -> Result<(), String> {
        if !is_valid_server_slug(backup_id) {
            return Err("invalid backup_id".to_owned());
        }
        let subdir = if self.is_terraria(slug) {
            "worlds"
        } else {
            "world"
        };
        let sup = self.ensure_supervisor(slug)?;
        let _ = sup
            .restore_world_subdir(slug, backup_id, subdir)
            .map_err(|e| e.to_string())?;
        if let Some(rec) = self.records.get(slug).cloned() {
            if is_terraria_family_id(&rec.game_profile_id) && rec.linked_world_sync {
                if let Some(ref linked) = rec.linked_world_path {
                    if let Ok(dir) = self.server_dir(slug) {
                        if let Ok(confined) = active_terraria_world_file(&dir) {
                            if verify_linked_confined_world(&rec, &confined).is_ok() {
                                if let Ok(sync_res) = sync_terraria_world(
                                    &confined,
                                    Path::new(linked),
                                    TerrariaSyncDirection::PushToSource,
                                ) {
                                    if matches!(
                                        sync_res.outcome,
                                        TerrariaSyncOutcome::PushedToSource
                                            | TerrariaSyncOutcome::PulledFromSource
                                    ) {
                                        if let Some(r) = self.records.get_mut(slug) {
                                            r.last_world_sync_at =
                                                Some(sync_res.synced_epoch_secs.to_string());
                                        }
                                        let _ = self.save();
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

fn verify_linked_confined_world(
    rec: &ManagedServerRecord,
    confined_wld: &Path,
) -> Result<(), String> {
    let Some(expected) = rec.linked_confined_world_file.as_deref() else {
        return Ok(());
    };
    let actual = confined_wld
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("");
    let matches = if cfg!(windows) {
        actual.eq_ignore_ascii_case(expected)
    } else {
        actual == expected
    };
    if !matches {
        return Err(format!(
            "active Terraria world '{actual}' no longer matches linked world '{expected}'; unlink or re-import before syncing to avoid overwriting the wrong save"
        ));
    }
    Ok(())
}

fn is_valid_ymd_date(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 10
        && b.get(4) == Some(&b'-')
        && b.get(7) == Some(&b'-')
        && b.iter()
            .enumerate()
            .all(|(i, c)| i == 4 || i == 7 || c.is_ascii_digit())
}

fn dir_has_world_files(dir: &Path, is_terraria: bool) -> bool {
    let Ok(entries) = fs::read_dir(dir) else {
        return false;
    };
    for entry in entries.flatten().take(128) {
        if is_terraria {
            if entry
                .path()
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("wld"))
                && entry.file_type().is_ok_and(|ft| ft.is_file())
            {
                return true;
            }
        } else {
            return true;
        }
    }
    false
}

/// Prune `daily-*` backup directories exceeding `keep` (newest-first by YYYY-MM-DD lexicographic
/// sort), never removing manually created backups.
fn prune_daily_backups(backups_dir: &Path, keep: usize) {
    let Ok(entries) = fs::read_dir(backups_dir) else {
        return;
    };
    let mut daily_ids = Vec::new();
    for entry in entries.flatten().take(512) {
        if entry.file_type().is_ok_and(|ft| ft.is_dir()) {
            if let Some(name) = entry.file_name().to_str() {
                if name.starts_with("daily-") {
                    daily_ids.push(name.to_owned());
                }
            }
        }
    }
    daily_ids.sort_by(|a, b| b.cmp(a));
    for old_id in daily_ids.into_iter().skip(keep) {
        let _ = fs::remove_dir_all(backups_dir.join(old_id));
    }
}

fn load_persisted(data_root: &Path) -> PersistedServerRegistry {
    let Ok(bytes) = fs::read(data_root.join(SERVERS_REGISTRY_FILE)) else {
        return PersistedServerRegistry::default();
    };
    serde_json::from_slice(&bytes).unwrap_or_default()
}

fn now_epoch_string() -> String {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs().to_string())
        .unwrap_or_else(|_| "0".to_owned())
}

fn make_backup_id(label: Option<&str>) -> String {
    let ts = now_epoch_string();
    let prefix = label
        .map(slugify_name)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "bkp".to_owned());
    let short_prefix: String = prefix.chars().take(16).collect();
    let candidate = format!("{short_prefix}-{ts}");
    candidate.chars().take(32).collect()
}

fn slugify_name(name: &str) -> String {
    let mut out = String::new();
    let mut prev_dash = false;
    for ch in name.chars() {
        let lower = ch.to_ascii_lowercase();
        if lower.is_ascii_lowercase() || (lower.is_ascii_digit() && !out.is_empty()) {
            out.push(lower);
            prev_dash = false;
        } else if !out.is_empty() && !prev_dash {
            out.push('-');
            prev_dash = true;
        }
        if out.len() >= 31 {
            break;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    if out
        .as_bytes()
        .first()
        .is_none_or(|b| !b.is_ascii_lowercase())
    {
        format!("mc-{out}")
            .trim_end_matches('-')
            .chars()
            .take(32)
            .collect()
    } else {
        out
    }
}

fn is_terraria_family_id(profile_id: &str) -> bool {
    profile_id == TERRARIA_PROFILE_ID || profile_id == TMODLOADER_PROFILE_ID
}

fn runtime_kind_for_profile(profile_id: &str) -> ServerRuntimeKind {
    if profile_id == TMODLOADER_PROFILE_ID {
        ServerRuntimeKind::TModLoader
    } else if profile_id == TERRARIA_PROFILE_ID {
        ServerRuntimeKind::Terraria
    } else {
        ServerRuntimeKind::MinecraftJava
    }
}

fn sanitize_motd(raw: &str) -> String {
    raw.chars().filter(|c| !c.is_control()).take(59).collect()
}

fn sanitize_terraria_motd(raw: &str) -> String {
    raw.chars().filter(|c| !c.is_control()).take(128).collect()
}

fn terraria_preset_settings(preset: Option<&str>) -> TerrariaSettings {
    let mut s = TerrariaSettings::default();
    match preset.unwrap_or("classic-coop") {
        "expert-coop" => {
            s.difficulty = "expert".to_owned();
            s.world_size = "medium".to_owned();
            s.max_players = 8;
        }
        "master" => {
            s.difficulty = "master".to_owned();
            s.world_size = "large".to_owned();
            s.max_players = 8;
        }
        "journey" => {
            s.difficulty = "journey".to_owned();
            s.world_size = "medium".to_owned();
            s.max_players = 8;
        }
        _ => {
            s.difficulty = "classic".to_owned();
            s.world_size = "medium".to_owned();
            s.max_players = 8;
        }
    }
    s
}

fn read_server_port(props_path: &Path) -> Option<u16> {
    let text = fs::read_to_string(props_path).ok()?;
    for line in text.lines() {
        if let Some((k, v)) = line.split_once('=') {
            if k.trim() == "server-port" {
                if let Ok(port) = v.trim().parse::<u16>() {
                    return Some(port);
                }
            }
        }
    }
    None
}

fn rewrite_server_port(props_path: &Path, port: u16) -> Result<(), String> {
    let existing = fs::read_to_string(props_path).unwrap_or_default();
    let mut lines = Vec::new();
    let mut replaced = false;
    for line in existing.lines() {
        if let Some((k, _)) = line.split_once('=') {
            if k.trim() == "server-port" {
                lines.push(format!("server-port={port}"));
                replaced = true;
                continue;
            }
        }
        lines.push(line.to_owned());
    }
    if !replaced {
        lines.push(format!("server-port={port}"));
    }
    let mut out = lines.join("\n");
    out.push('\n');
    fs::write(props_path, out).map_err(|e| e.to_string())
}

fn preset_patch(preset: Option<&str>) -> BTreeMap<String, String> {
    let mut m = BTreeMap::new();
    match preset.unwrap_or("defaults") {
        "smp" => {
            m.insert("difficulty".to_owned(), "normal".to_owned());
            m.insert("gamemode".to_owned(), "survival".to_owned());
            m.insert("pvp".to_owned(), "true".to_owned());
            m.insert("white-list".to_owned(), "true".to_owned());
            m.insert("enforce-whitelist".to_owned(), "true".to_owned());
        }
        "creative" => {
            m.insert("difficulty".to_owned(), "peaceful".to_owned());
            m.insert("gamemode".to_owned(), "creative".to_owned());
            m.insert("force-gamemode".to_owned(), "true".to_owned());
            m.insert("pvp".to_owned(), "false".to_owned());
            m.insert("allow-flight".to_owned(), "true".to_owned());
            m.insert("enable-command-block".to_owned(), "true".to_owned());
            m.insert("level-type".to_owned(), "minecraft:flat".to_owned());
            m.insert("spawn-monsters".to_owned(), "false".to_owned());
        }
        "hardcore" => {
            m.insert("difficulty".to_owned(), "hard".to_owned());
            m.insert("gamemode".to_owned(), "survival".to_owned());
            m.insert("hardcore".to_owned(), "true".to_owned());
            m.insert("force-gamemode".to_owned(), "true".to_owned());
            m.insert("pvp".to_owned(), "true".to_owned());
        }
        _ => {}
    }
    m
}

fn is_staging_dir_name(name: &str) -> bool {
    name.starts_with('.') || name.ends_with(".tmp")
}

/// Fast non-recursive backup count for server list polling (avoids walking every backup file on
/// every poll of `GET /api/engine/servers`).
fn count_backup_dirs(backups_dir: &Path) -> usize {
    let Ok(entries) = fs::read_dir(backups_dir) else {
        return 0;
    };
    entries
        .flatten()
        .take(512)
        .filter(|entry| {
            entry.file_type().is_ok_and(|ft| ft.is_dir())
                && entry
                    .file_name()
                    .to_str()
                    .is_some_and(|name| !is_staging_dir_name(name))
        })
        .count()
}

fn scan_backups(backups_dir: &Path) -> Vec<LocalBackupSummary> {
    let Ok(entries) = fs::read_dir(backups_dir) else {
        return Vec::new();
    };
    let mut list = Vec::new();
    for entry in entries.flatten().take(512) {
        if let Ok(ft) = entry.file_type() {
            if ft.is_dir() {
                if let Some(name) = entry.file_name().to_str() {
                    if is_staging_dir_name(name) {
                        continue;
                    }
                    list.push(LocalBackupSummary {
                        id: name.to_owned(),
                        size_bytes: dir_size_bounded(&entry.path(), 0),
                    });
                }
            }
        }
    }
    list.sort_by(|a, b| b.id.cmp(&a.id));
    list
}

fn dir_size_bounded(dir: &Path, depth: u8) -> u64 {
    if depth > 6 {
        return 0;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    let mut total: u64 = 0;
    for entry in entries.flatten().take(512) {
        if let Ok(meta) = entry.metadata() {
            if meta.is_file() {
                total = total.saturating_add(meta.len());
            } else if meta.is_dir() {
                total = total.saturating_add(dir_size_bounded(&entry.path(), depth + 1));
            }
        }
    }
    total
}
