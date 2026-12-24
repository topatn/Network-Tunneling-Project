//! Host-agent configuration, vault key constants, and outbound heartbeat/command worker
//! (`T-134`, `ADR-024`, `PNL-002`–`PNL-005`).
//!
//! ## Secret boundary (`SEC-002`, `AGENTS.md` §7)
//!
//! Only non-secret preferences (`control_plane_url`, `server_id`, `server_slug`,
//! `radmin_network_name`, idle timeout, etc.) are persisted to `panel-agent.json`.
//! All secrets (`tailscale_api_token`, `radmin_network_password`, `host_agent_token`) stay
//! strictly inside [`EncryptedFileVault`] (`%LOCALAPPDATA%\GTT\vault\credentials.enc`).

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use gtt_engine::{
    CliTailscaleDetector, HttpMethod, HttpRequest, HttpTransport, IdleDecision, IdleShutdownConfig,
    IdleTracker, ManagedServerState, ProcessHttpsTransport, SessionConnectivityMode,
    TailscaleApiClient, TailscaleDetector,
};
use gtt_protocol::{
    CompleteServerCommandRequest, HostAgentCommandsResponse, HostAgentHeartbeatRequest,
    HostAgentServerReport, OverlayTransportMode, ServerCommandDto, ServerCommandKind,
    ServerCommandStatus, ServerRuntimeState, HOST_AGENT_TOKEN_PREFIX,
};
use serde::{Deserialize, Serialize};

use crate::credentials::{CredentialVault, EncryptedFileVault, SecretString};
use crate::engine_bridge::EngineBridge;

/// Vault key for the host's Tailscale API v2 token (`tskey-api-...`).
pub const VAULT_KEY_TAILSCALE_TOKEN: &str = "tailscale_api_token";

/// Vault key for the host's optional Radmin VPN room password (never uploaded).
pub const VAULT_KEY_RADMIN_PASSWORD: &str = "radmin_network_password";

/// Vault key for the host-agent bearer token (`gtt_ha_...`).
pub const VAULT_KEY_AGENT_TOKEN: &str = "host_agent_token";

/// Vault key prefix for an optional host-local Terraria join password (never uploaded, `ADR-025`).
pub const VAULT_KEY_TERRARIA_PASSWORD_PREFIX: &str = "terraria_password_";

/// Build the per-server encrypted vault key for an optional Terraria join password.
pub fn terraria_password_vault_key(slug: &str) -> String {
    format!("{VAULT_KEY_TERRARIA_PASSWORD_PREFIX}{slug}")
}

/// Filename for non-secret host-agent & overlay settings under `%LOCALAPPDATA%\GTT\`.
pub const AGENT_CONFIG_FILE: &str = "panel-agent.json";

/// Maximum pending-approval commands kept in memory for the desktop UI.
pub const MAX_PENDING_APPROVALS: usize = 16;

/// Non-secret host-agent and overlay preferences persisted to `panel-agent.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostAgentConfig {
    /// Control-plane base URL (`https://...`; `http://127.0.0.1` / `localhost` allowed in debug).
    pub control_plane_url: Option<String>,
    /// Registered host agent UUID.
    pub host_agent_id: Option<String>,
    /// Shared server UUID linked to this PC.
    pub server_id: Option<String>,
    /// Local server directory slug (`^[a-z][a-z0-9-]{0,31}$`).
    #[serde(default = "default_slug")]
    pub server_slug: String,
    /// Preferred overlay transport (`"tailscale"` or `"radmin"`).
    #[serde(default = "default_transport")]
    pub preferred_transport: String,
    /// Optional Radmin VPN network name created by the host (never a password).
    pub radmin_network_name: Option<String>,
    /// Overlay TCP listen port for the Tailscale IP (`1024..=65535`, default `25565`).
    #[serde(default = "default_tailscale_port")]
    pub tailscale_port: u16,
    /// Overlay TCP listen port for the Radmin IP (`1024..=65535`, default `25566`).
    #[serde(default = "default_radmin_port")]
    pub radmin_port: u16,
    /// Whether idle auto-stop is enabled (`PNL-005`).
    #[serde(default = "default_true")]
    pub idle_shutdown_enabled: bool,
    /// Idle auto-stop delay in minutes (`1..=240`).
    #[serde(default = "default_idle_minutes")]
    pub idle_shutdown_minutes: u16,
    /// Configured max players reported in heartbeats.
    #[serde(default = "default_max_players")]
    pub max_players: u16,
    /// Required Java major version (`SRV-018`, updated from Mojang manifest metadata).
    #[serde(default = "default_java_major")]
    pub required_java_major: u16,
    /// Installed Minecraft server version label, if known.
    pub server_version: Option<String>,
}

fn default_slug() -> String {
    "minecraft-java".to_owned()
}
fn default_transport() -> String {
    "tailscale".to_owned()
}
const fn default_true() -> bool {
    true
}
const fn default_idle_minutes() -> u16 {
    15
}
const fn default_max_players() -> u16 {
    20
}
const fn default_java_major() -> u16 {
    25
}
const fn default_tailscale_port() -> u16 {
    25565
}
const fn default_radmin_port() -> u16 {
    25566
}

/// Validate a user-space overlay TCP listen port (`1024..=65535`, `SEC-012`).
pub fn validate_overlay_port(port: u16) -> Result<u16, &'static str> {
    if port < 1024 {
        return Err("port must be between 1024 and 65535 (non-privileged)");
    }
    Ok(port)
}

impl Default for HostAgentConfig {
    fn default() -> Self {
        Self {
            control_plane_url: None,
            host_agent_id: None,
            server_id: None,
            server_slug: default_slug(),
            preferred_transport: default_transport(),
            radmin_network_name: None,
            tailscale_port: default_tailscale_port(),
            radmin_port: default_radmin_port(),
            idle_shutdown_enabled: true,
            idle_shutdown_minutes: 15,
            max_players: 20,
            required_java_major: 25,
            server_version: None,
        }
    }
}

impl HostAgentConfig {
    /// Load `panel-agent.json` from `data_root` (returns defaults if missing/unreadable).
    pub fn load(data_root: &Path) -> Self {
        let path = data_root.join(AGENT_CONFIG_FILE);
        let Ok(bytes) = fs::read(path) else {
            return Self::default();
        };
        serde_json::from_slice(&bytes).unwrap_or_default()
    }

    /// Persist `panel-agent.json` (contains zero secrets).
    pub fn save(&self, data_root: &Path) -> Result<(), String> {
        fs::create_dir_all(data_root).map_err(|e| e.to_string())?;
        let path = data_root.join(AGENT_CONFIG_FILE);
        let bytes = serde_json::to_vec_pretty(self).map_err(|e| e.to_string())?;
        fs::write(path, bytes).map_err(|e| e.to_string())
    }
}

/// Validate a control-plane base URL (`https://...`; loopback HTTP permitted in debug builds only).
pub fn validate_control_plane_url(raw: &str) -> Result<String, &'static str> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() || trimmed.len() > 512 || trimmed.bytes().any(|b| !b.is_ascii_graphic()) {
        return Err("control_plane_url must be 1-512 visible ASCII characters");
    }
    if trimmed.starts_with("https://") && trimmed.len() > "https://".len() {
        return Ok(trimmed.to_owned());
    }
    if cfg!(any(debug_assertions, test))
        && (trimmed.starts_with("http://127.0.0.1:")
            || trimmed.starts_with("http://localhost:")
            || trimmed.starts_with("http://[::1]:"))
    {
        return Ok(trimmed.to_owned());
    }
    Err("control_plane_url must start with https://")
}

/// Shared runtime state observed by both `EngineBridge` HTTP routes and the worker thread.
pub struct HostAgentState {
    /// Non-secret persisted configuration.
    pub config: HostAgentConfig,
    /// Directory root (`%LOCALAPPDATA%\GTT`).
    pub data_root: PathBuf,
    /// Pending-approval remote commands waiting for host confirmation in the desktop UI.
    pub pending_approvals: Vec<ServerCommandDto>,
    /// Whether the most recent heartbeat succeeded.
    pub connected: bool,
    /// Last error summary (never includes tokens).
    pub last_error: Option<String>,
    /// Last successful heartbeat RFC 3339 timestamp.
    pub last_heartbeat_at: Option<String>,
    /// Idle auto-stop tracker.
    pub idle_tracker: IdleTracker,
    /// Seconds remaining before idle auto-stop, if counting down.
    pub idle_seconds_remaining: Option<u64>,
    /// Local override decisions when host clicks Approve/Deny in the desktop UI.
    pub approved_locally: Vec<String>,
    /// Commands denied locally.
    pub denied_locally: Vec<String>,
}

impl HostAgentState {
    /// Initialize state from `data_root`.
    pub fn new(data_root: PathBuf) -> Self {
        let config = HostAgentConfig::load(&data_root);
        let idle_cfg = IdleShutdownConfig::from_minutes(
            config.idle_shutdown_enabled,
            config.idle_shutdown_minutes,
        );
        Self {
            config,
            data_root,
            pending_approvals: Vec::new(),
            connected: false,
            last_error: None,
            last_heartbeat_at: None,
            idle_tracker: IdleTracker::new(idle_cfg),
            idle_seconds_remaining: None,
            approved_locally: Vec::new(),
            denied_locally: Vec::new(),
        }
    }

    /// Open the per-user encrypted vault rooted at `self.data_root`.
    pub fn vault(&self) -> Result<EncryptedFileVault, String> {
        EncryptedFileVault::from_data_root(&self.data_root).map_err(|e| e.to_string())
    }

    /// True if a `gtt_ha_...` token is stored in the encrypted vault.
    pub fn has_agent_token(&self) -> bool {
        self.vault()
            .ok()
            .and_then(|v| v.get_secret(VAULT_KEY_AGENT_TOKEN).ok().flatten())
            .is_some()
    }

    /// True if a Tailscale API token is stored in the encrypted vault.
    pub fn has_tailscale_token(&self) -> bool {
        self.vault()
            .ok()
            .and_then(|v| v.get_secret(VAULT_KEY_TAILSCALE_TOKEN).ok().flatten())
            .is_some()
    }

    /// True if a Radmin room password is stored in the encrypted vault.
    pub fn has_radmin_password(&self) -> bool {
        self.vault()
            .ok()
            .and_then(|v| v.get_secret(VAULT_KEY_RADMIN_PASSWORD).ok().flatten())
            .is_some()
    }
}

/// Public DTO returned by `GET /api/engine/agent/status`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostAgentStatusDto {
    pub paired: bool,
    pub connected: bool,
    pub control_plane_url: Option<String>,
    pub host_agent_id: Option<String>,
    pub server_id: Option<String>,
    pub server_slug: String,
    pub preferred_transport: String,
    pub idle_shutdown_enabled: bool,
    pub idle_shutdown_minutes: u16,
    pub idle_seconds_remaining: Option<u64>,
    pub last_heartbeat_at: Option<String>,
    pub last_error: Option<String>,
    pub pending_approvals: Vec<ServerCommandDto>,
}

fn make_transport(url: &str) -> ProcessHttpsTransport {
    #[cfg(any(debug_assertions, test))]
    {
        if url.starts_with("http://") {
            return ProcessHttpsTransport::new_allow_loopback_http_for_dev();
        }
    }
    let _ = url;
    ProcessHttpsTransport::new()
}

fn map_runtime_state(state: ManagedServerState) -> ServerRuntimeState {
    match state {
        ManagedServerState::NotInstalled | ManagedServerState::Configuring => {
            ServerRuntimeState::Offline
        }
        ManagedServerState::Downloading
        | ManagedServerState::Verifying
        | ManagedServerState::Starting
        | ManagedServerState::Updating => ServerRuntimeState::Starting,
        ManagedServerState::Running => ServerRuntimeState::Online,
        ManagedServerState::Crashed | ManagedServerState::Failed => ServerRuntimeState::Failed,
    }
}

/// Spawn the background host-agent worker thread (stops when `stop_flag` is set).
pub fn spawn_host_agent_worker(
    bridge: EngineBridge,
    state: Arc<Mutex<HostAgentState>>,
    stop_flag: Arc<AtomicBool>,
) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        let mut last_hb: Option<Instant> = None;
        let mut last_poll: Option<Instant> = None;
        let mut last_daily_check: Option<Instant> = None;
        let mut backoff_secs = 2u64;

        while !stop_flag.load(Ordering::SeqCst) {
            // 1. Poll server lifecycle, overlay counters, and idle auto-stop policy.
            tick_idle_shutdown(&bridge, &state);

            // 1b. Run due automatic once-a-day backups every 60s (idempotent per calendar date).
            let now_tick = Instant::now();
            let daily_due = last_daily_check.is_none_or(|prev| {
                now_tick.saturating_duration_since(prev) >= Duration::from_secs(60)
            });
            if daily_due {
                last_daily_check = Some(now_tick);
                let today_ymd = chrono::Local::now().format("%Y-%m-%d").to_string();
                let _ = bridge.run_due_daily_backups(&today_ymd);
            }

            // 2. If paired, heartbeat every 10s and poll commands every 3s (or backoff).
            let paired_info = read_paired_info(&state);
            if let Some((base_url, token)) = paired_info {
                let now = Instant::now();
                let mut had_error = false;

                let hb_due = last_hb.is_none_or(|prev| {
                    now.saturating_duration_since(prev) >= Duration::from_secs(10)
                });
                if hb_due {
                    last_hb = Some(now);
                    match send_heartbeat(&bridge, &state, &base_url, &token) {
                        Ok(ts) => {
                            if let Ok(mut guard) = state.lock() {
                                guard.connected = true;
                                guard.last_error = None;
                                guard.last_heartbeat_at = Some(ts);
                            }
                        }
                        Err(err) => {
                            had_error = true;
                            if let Ok(mut guard) = state.lock() {
                                guard.connected = false;
                                guard.last_error = Some(err);
                            }
                        }
                    }
                }

                let poll_due = last_poll.is_none_or(|prev| {
                    now.saturating_duration_since(prev) >= Duration::from_secs(backoff_secs.max(3))
                });
                if !had_error && poll_due {
                    last_poll = Some(now);
                    match poll_commands(&base_url, &token) {
                        Ok(commands) => {
                            backoff_secs = 3;
                            process_polled_commands(&bridge, &state, &base_url, &token, commands);
                        }
                        Err(err) => {
                            had_error = true;
                            if let Ok(mut guard) = state.lock() {
                                guard.connected = false;
                                guard.last_error = Some(err);
                            }
                        }
                    }
                }

                if had_error {
                    backoff_secs = (backoff_secs.saturating_mul(2)).min(30);
                } else {
                    backoff_secs = 3;
                }
            }

            thread::sleep(Duration::from_secs(2));
        }
    })
}

fn read_paired_info(state: &Arc<Mutex<HostAgentState>>) -> Option<(String, SecretString)> {
    let guard = state.lock().ok()?;
    let url = guard.config.control_plane_url.clone()?;
    let vault = guard.vault().ok()?;
    let token = vault.get_secret(VAULT_KEY_AGENT_TOKEN).ok().flatten()?;
    if !token.expose_secret().starts_with(HOST_AGENT_TOKEN_PREFIX) {
        return None;
    }
    Some((url, token))
}

fn tick_idle_shutdown(bridge: &EngineBridge, state: &Arc<Mutex<HostAgentState>>) {
    let Some((srv_state, confirmed, observed_tcp)) = bridge.poll_for_idle_check() else {
        return;
    };
    let decision = {
        let Ok(mut guard) = state.lock() else {
            return;
        };
        let dec = guard
            .idle_tracker
            .observe(Instant::now(), srv_state, confirmed, observed_tcp);
        guard.idle_seconds_remaining = match dec {
            IdleDecision::KeepRunning { seconds_until_stop } => seconds_until_stop,
            IdleDecision::StopNow => Some(0),
        };
        dec
    };
    if decision == IdleDecision::StopNow {
        let _ = bridge.stop_overlay_and_server("idle_auto_stop");
        if let Ok(mut guard) = state.lock() {
            guard.idle_tracker.reset();
            guard.idle_seconds_remaining = None;
        }
    }
}

fn send_heartbeat(
    bridge: &EngineBridge,
    state: &Arc<Mutex<HostAgentState>>,
    base_url: &str,
    token: &SecretString,
) -> Result<String, String> {
    let cfg = state
        .lock()
        .map_err(|_| "agent mutex poisoned".to_owned())?
        .config
        .clone();

    let mut servers = Vec::new();
    if let Some(server_id) = cfg.server_id {
        if let Ok((srv_state, mode, overlay_host, dns_name, port, players)) =
            bridge.snapshot_for_heartbeat()
        {
            let transport_mode = match mode {
                SessionConnectivityMode::TailscaleNodeShare => OverlayTransportMode::Tailscale,
                SessionConnectivityMode::RadminVpnAssisted => OverlayTransportMode::Radmin,
                SessionConnectivityMode::GttRelay => {
                    if cfg.preferred_transport == "radmin" {
                        OverlayTransportMode::Radmin
                    } else if cfg.preferred_transport == "relay" {
                        OverlayTransportMode::None
                    } else {
                        OverlayTransportMode::Tailscale
                    }
                }
            };
            servers.push(HostAgentServerReport {
                server_id,
                runtime_state: map_runtime_state(srv_state),
                transport_mode,
                server_version: cfg.server_version,
                overlay_host,
                overlay_dns_name: dns_name,
                overlay_port: port,
                radmin_network_name: cfg.radmin_network_name,
                player_count: u16::try_from(players).unwrap_or(u16::MAX),
                max_players: cfg.max_players,
                status_message: None,
            });
        }
    }

    let payload = HostAgentHeartbeatRequest { servers };
    let body = serde_json::to_vec(&payload).map_err(|e| e.to_string())?;
    let mut transport = make_transport(base_url);
    let resp = transport
        .send(&HttpRequest {
            method: HttpMethod::Post,
            url: format!("{base_url}/internal/v1/host-agents/heartbeat"),
            headers: vec![
                (
                    "Authorization".to_owned(),
                    format!("Bearer {}", token.expose_secret()),
                ),
                ("Content-Type".to_owned(), "application/json".to_owned()),
            ],
            body: Some(body),
            connect_timeout: Duration::from_secs(5),
            request_timeout: Duration::from_secs(10),
            max_response_body_bytes: 64 * 1024,
        })
        .map_err(|e| e.to_string())?;

    if !(200..300).contains(&resp.status) {
        return Err(format!("heartbeat returned HTTP {}", resp.status));
    }
    let parsed: serde_json::Value = serde_json::from_slice(&resp.body).unwrap_or_default();
    Ok(parsed
        .get("recorded_at")
        .and_then(|v| v.as_str())
        .map(str::to_owned)
        .unwrap_or_else(|| chrono::Utc::now().to_rfc3339()))
}

fn poll_commands(base_url: &str, token: &SecretString) -> Result<Vec<ServerCommandDto>, String> {
    let mut transport = make_transport(base_url);
    let resp = transport
        .send(&HttpRequest {
            method: HttpMethod::Get,
            url: format!("{base_url}/internal/v1/host-agents/commands/next"),
            headers: vec![
                (
                    "Authorization".to_owned(),
                    format!("Bearer {}", token.expose_secret()),
                ),
                ("Accept".to_owned(), "application/json".to_owned()),
            ],
            body: None,
            connect_timeout: Duration::from_secs(5),
            request_timeout: Duration::from_secs(10),
            max_response_body_bytes: 128 * 1024,
        })
        .map_err(|e| e.to_string())?;

    if !(200..300).contains(&resp.status) {
        return Err(format!("command poll returned HTTP {}", resp.status));
    }
    let parsed: HostAgentCommandsResponse =
        serde_json::from_slice(&resp.body).map_err(|e| e.to_string())?;
    Ok(parsed.commands)
}

fn process_polled_commands(
    bridge: &EngineBridge,
    state: &Arc<Mutex<HostAgentState>>,
    base_url: &str,
    token: &SecretString,
    commands: Vec<ServerCommandDto>,
) {
    let mut pending = Vec::new();
    let mut to_execute = Vec::new();
    let mut to_reject = Vec::new();

    if let Ok(mut guard) = state.lock() {
        for cmd in commands {
            if cmd.status == ServerCommandStatus::PendingApproval {
                if guard.approved_locally.iter().any(|id| id == &cmd.id) {
                    guard.approved_locally.retain(|id| id != &cmd.id);
                    to_execute.push(cmd);
                } else if guard.denied_locally.iter().any(|id| id == &cmd.id) {
                    guard.denied_locally.retain(|id| id != &cmd.id);
                    to_reject.push(cmd);
                } else if pending.len() < MAX_PENDING_APPROVALS {
                    pending.push(cmd);
                }
            } else {
                to_execute.push(cmd);
            }
        }
        guard.pending_approvals = pending;
    }

    for cmd in to_reject {
        let _ = post_complete(
            base_url,
            token,
            &cmd.id,
            &CompleteServerCommandRequest {
                succeeded: false,
                result_code: Some("rejected_by_host".to_owned()),
                invite_url: None,
                result_summary: Some("Rejected by host in GTT Desktop.".to_owned()),
                log_lines: None,
                settings: None,
                terraria_settings: None,
            },
        );
    }

    for cmd in to_execute {
        let completion = execute_command(bridge, state, &cmd);
        let _ = post_complete(base_url, token, &cmd.id, &completion);
    }
}

fn execute_command(
    bridge: &EngineBridge,
    state: &Arc<Mutex<HostAgentState>>,
    cmd: &ServerCommandDto,
) -> CompleteServerCommandRequest {
    let (slug, transport_pref) = state
        .lock()
        .map(|g| {
            (
                g.config.server_slug.clone(),
                g.config.preferred_transport.clone(),
            )
        })
        .unwrap_or_else(|_| (cmd.server_slug.clone(), "tailscale".to_owned()));

    match cmd.kind {
        ServerCommandKind::StartServer => {
            match bridge.start_server_and_overlay(&slug, &transport_pref) {
                Ok(()) => CompleteServerCommandRequest {
                    succeeded: true,
                    result_code: Some("started".to_owned()),
                    invite_url: None,
                    result_summary: Some("Server started on host PC.".to_owned()),
                    log_lines: None,
                    settings: None,
                    terraria_settings: None,
                },
                Err(_) => CompleteServerCommandRequest {
                    succeeded: false,
                    result_code: Some("start_failed".to_owned()),
                    invite_url: None,
                    result_summary: Some("Server failed to start on host PC.".to_owned()),
                    log_lines: None,
                    settings: None,
                    terraria_settings: None,
                },
            }
        }
        ServerCommandKind::StopServer => match bridge.stop_overlay_and_server("remote_stop") {
            Ok(()) => CompleteServerCommandRequest {
                succeeded: true,
                result_code: Some("stopped".to_owned()),
                invite_url: None,
                result_summary: Some("Server stopped gracefully.".to_owned()),
                log_lines: None,
                settings: None,
                terraria_settings: None,
            },
            Err(_) => CompleteServerCommandRequest {
                succeeded: false,
                result_code: Some("stop_failed".to_owned()),
                invite_url: None,
                result_summary: Some("Failed to stop server cleanly.".to_owned()),
                log_lines: None,
                settings: None,
                terraria_settings: None,
            },
        },
        ServerCommandKind::MintTailscaleInvite => mint_tailscale_invite_for_command(state),
        ServerCommandKind::CreateBackup => match bridge.create_operator_backup(&slug) {
            Ok(summary) => CompleteServerCommandRequest {
                succeeded: true,
                result_code: Some("backup_created".to_owned()),
                invite_url: None,
                result_summary: Some(summary),
                log_lines: None,
                settings: None,
                terraria_settings: None,
            },
            Err(_) => CompleteServerCommandRequest {
                succeeded: false,
                result_code: Some("backup_failed".to_owned()),
                invite_url: None,
                result_summary: Some(
                    "World backup failed (verify world directory exists).".to_owned(),
                ),
                log_lines: None,
                settings: None,
                terraria_settings: None,
            },
        },
        ServerCommandKind::UpdateSettings => {
            if let Some(patch) = cmd
                .payload
                .as_ref()
                .and_then(|p| p.terraria_settings.as_ref())
            {
                return match bridge.patch_terraria_settings_for_operator(&slug, patch) {
                    Ok(summary) => CompleteServerCommandRequest {
                        succeeded: true,
                        result_code: Some("settings_updated".to_owned()),
                        invite_url: None,
                        result_summary: Some(summary),
                        log_lines: None,
                        settings: None,
                        terraria_settings: None,
                    },
                    Err(_) => CompleteServerCommandRequest {
                        succeeded: false,
                        result_code: Some("settings_failed".to_owned()),
                        invite_url: None,
                        result_summary: Some(
                            "Failed to update allow-listed Terraria serverconfig.txt.".to_owned(),
                        ),
                        log_lines: None,
                        settings: None,
                        terraria_settings: None,
                    },
                };
            }
            let Some(patch) = cmd.payload.as_ref().and_then(|p| p.settings.as_ref()) else {
                return CompleteServerCommandRequest {
                    succeeded: false,
                    result_code: Some("invalid_payload".to_owned()),
                    invite_url: None,
                    result_summary: Some("Missing allow-listed settings payload.".to_owned()),
                    log_lines: None,
                    settings: None,
                    terraria_settings: None,
                };
            };
            match bridge.patch_server_properties_for_operator(&slug, patch) {
                Ok(summary) => CompleteServerCommandRequest {
                    succeeded: true,
                    result_code: Some("settings_updated".to_owned()),
                    invite_url: None,
                    result_summary: Some(summary),
                    log_lines: None,
                    settings: None,
                    terraria_settings: None,
                },
                Err(_) => CompleteServerCommandRequest {
                    succeeded: false,
                    result_code: Some("settings_failed".to_owned()),
                    invite_url: None,
                    result_summary: Some(
                        "Failed to update allow-listed server.properties.".to_owned(),
                    ),
                    log_lines: None,
                    settings: None,
                    terraria_settings: None,
                },
            }
        }
        ServerCommandKind::WhitelistAdd | ServerCommandKind::WhitelistRemove => {
            let Some(username) = cmd.payload.as_ref().and_then(|p| p.username.as_deref()) else {
                return CompleteServerCommandRequest {
                    succeeded: false,
                    result_code: Some("invalid_payload".to_owned()),
                    invite_url: None,
                    result_summary: Some("Missing Minecraft username.".to_owned()),
                    log_lines: None,
                    settings: None,
                    terraria_settings: None,
                };
            };
            let add = cmd.kind == ServerCommandKind::WhitelistAdd;
            match bridge.run_whitelist_command(add, username) {
                Ok(summary) => CompleteServerCommandRequest {
                    succeeded: true,
                    result_code: Some(
                        if add {
                            "whitelist_added"
                        } else {
                            "whitelist_removed"
                        }
                        .to_owned(),
                    ),
                    invite_url: None,
                    result_summary: Some(summary),
                    log_lines: None,
                    settings: None,
                    terraria_settings: None,
                },
                Err(err) => {
                    let code = if err == "server_not_running" {
                        "server_not_running"
                    } else {
                        "whitelist_failed"
                    };
                    CompleteServerCommandRequest {
                        succeeded: false,
                        result_code: Some(code.to_owned()),
                        invite_url: None,
                        result_summary: Some(if code == "server_not_running" {
                            "Start the server before running whitelist commands.".to_owned()
                        } else {
                            "Failed to run whitelist command.".to_owned()
                        }),
                        log_lines: None,
                        settings: None,
                        terraria_settings: None,
                    }
                }
            }
        }
        ServerCommandKind::FetchLogs => {
            let requested = cmd
                .payload
                .as_ref()
                .and_then(|p| p.max_lines)
                .map(usize::from)
                .unwrap_or(50);
            let lines = bridge.recent_redacted_logs(requested);
            let count = lines.len();
            CompleteServerCommandRequest {
                succeeded: true,
                result_code: Some("logs_fetched".to_owned()),
                invite_url: None,
                result_summary: Some(format!("Fetched {count} redacted log line(s).")),
                log_lines: Some(lines),
                settings: None,
                terraria_settings: None,
            }
        }
        ServerCommandKind::FetchSettings => {
            if bridge.is_terraria_server(&slug) {
                return match bridge.read_terraria_settings_for_operator(&slug) {
                    Ok(snapshot) => CompleteServerCommandRequest {
                        succeeded: true,
                        result_code: Some("settings_fetched".to_owned()),
                        invite_url: None,
                        result_summary: Some(
                            "Loaded current Terraria serverconfig.txt from host PC.".to_owned(),
                        ),
                        log_lines: None,
                        settings: None,
                        terraria_settings: Some(snapshot),
                    },
                    Err(_) => CompleteServerCommandRequest {
                        succeeded: false,
                        result_code: Some("settings_read_failed".to_owned()),
                        invite_url: None,
                        result_summary: Some(
                            "Failed to read Terraria serverconfig.txt on host PC.".to_owned(),
                        ),
                        log_lines: None,
                        settings: None,
                        terraria_settings: None,
                    },
                };
            }
            match bridge.read_server_properties_for_operator(&slug) {
                Ok(snapshot) => CompleteServerCommandRequest {
                    succeeded: true,
                    result_code: Some("settings_fetched".to_owned()),
                    invite_url: None,
                    result_summary: Some(
                        "Loaded current server.properties from host PC.".to_owned(),
                    ),
                    log_lines: None,
                    settings: Some(snapshot),
                    terraria_settings: None,
                },
                Err(_) => CompleteServerCommandRequest {
                    succeeded: false,
                    result_code: Some("settings_read_failed".to_owned()),
                    invite_url: None,
                    result_summary: Some("Failed to read server.properties on host PC.".to_owned()),
                    log_lines: None,
                    settings: None,
                    terraria_settings: None,
                },
            }
        }
    }
}

fn mint_tailscale_invite_for_command(
    state: &Arc<Mutex<HostAgentState>>,
) -> CompleteServerCommandRequest {
    let token_opt = state
        .lock()
        .ok()
        .and_then(|g| g.vault().ok())
        .and_then(|v| v.get_secret(VAULT_KEY_TAILSCALE_TOKEN).ok().flatten());
    let Some(ts_token) = token_opt else {
        return CompleteServerCommandRequest {
            succeeded: false,
            result_code: Some("manual_invite_required".to_owned()),
            invite_url: None,
            result_summary: None,
            log_lines: None,
            settings: None,
            terraria_settings: None,
        };
    };

    let detector = CliTailscaleDetector::new();
    let Ok(status) = detector.query_status() else {
        return CompleteServerCommandRequest {
            succeeded: false,
            result_code: Some("tailscale_unavailable".to_owned()),
            invite_url: None,
            result_summary: None,
            log_lines: None,
            settings: None,
            terraria_settings: None,
        };
    };
    let Some(node_id) = status.node_id else {
        return CompleteServerCommandRequest {
            succeeded: false,
            result_code: Some("tailscale_node_id_missing".to_owned()),
            invite_url: None,
            result_summary: None,
            log_lines: None,
            settings: None,
            terraria_settings: None,
        };
    };

    let Ok(mut client) =
        TailscaleApiClient::new(ProcessHttpsTransport::new(), ts_token.expose_secret())
    else {
        return CompleteServerCommandRequest {
            succeeded: false,
            result_code: Some("tailscale_token_invalid".to_owned()),
            invite_url: None,
            result_summary: None,
            log_lines: None,
            settings: None,
            terraria_settings: None,
        };
    };

    match client.create_device_invite(&node_id, false, None) {
        Ok(inv) if !inv.invite_url.is_empty() => CompleteServerCommandRequest {
            succeeded: true,
            result_code: Some("invite_minted".to_owned()),
            invite_url: Some(inv.invite_url),
            result_summary: None,
            log_lines: None,
            settings: None,
            terraria_settings: None,
        },
        _ => CompleteServerCommandRequest {
            succeeded: false,
            result_code: Some("tailscale_api_failed".to_owned()),
            invite_url: None,
            result_summary: None,
            log_lines: None,
            settings: None,
            terraria_settings: None,
        },
    }
}

fn post_complete(
    base_url: &str,
    token: &SecretString,
    command_id: &str,
    req: &CompleteServerCommandRequest,
) -> Result<(), String> {
    let body = serde_json::to_vec(req).map_err(|e| e.to_string())?;
    let mut transport = make_transport(base_url);
    let resp = transport
        .send(&HttpRequest {
            method: HttpMethod::Post,
            url: format!("{base_url}/internal/v1/host-agents/commands/{command_id}/complete"),
            headers: vec![
                (
                    "Authorization".to_owned(),
                    format!("Bearer {}", token.expose_secret()),
                ),
                ("Content-Type".to_owned(), "application/json".to_owned()),
            ],
            body: Some(body),
            connect_timeout: Duration::from_secs(5),
            request_timeout: Duration::from_secs(10),
            max_response_body_bytes: 64 * 1024,
        })
        .map_err(|e| e.to_string())?;
    if (200..300).contains(&resp.status) {
        Ok(())
    } else {
        Err(format!("complete returned HTTP {}", resp.status))
    }
}
