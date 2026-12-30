//! Engine <-> UI bridge coordinator (`T-070`, `T-073`, `T-080`, `T-083`, `contracts.md` §13).
//!
//! Exposes thread-safe in-process engine control for the standalone native desktop GUI
//! (`apps/desktop/src/ui/`) and a headless JSON-only loopback API (`--headless`), coordinating
//! profile validation, local target policy, QUIC tunnel establishment, 5-layer status reporting,
//! and event draining.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use gtt_engine::{
    redact_diagnostic_text, scan_diagnostics_for_leaks, EngineEvent, EngineLifecycle,
    EngineStatusSnapshot, LocalProbeResult, MappingTargetInput, PlayersSeenSnapshot,
    PublicMappingEndpoint, SessionConnectivityMode, CONFIRMED_PRESENCE_LABEL,
    DEFAULT_PROBE_TIMEOUT,
};
use gtt_profiles::{Profile, Registry};
use gtt_protocol::{
    AllocatedPortDto, AllocationDto, ControlMessage, EngineSessionState, HelloAckMapping,
    HelloAckMessage, RelayEndpointDto, SessionLimits, StartTunnelResponse, HOST_AGENT_TOKEN_PREFIX,
};

use crate::credentials::{CredentialVault, SecretString};
use crate::host_agent::{
    spawn_host_agent_worker, terraria_password_vault_key, validate_control_plane_url,
    validate_overlay_port, HostAgentState, HostAgentStatusDto, VAULT_KEY_AGENT_TOKEN,
    VAULT_KEY_RADMIN_PASSWORD, VAULT_KEY_TAILSCALE_TOKEN,
};
use crate::server_registry::{
    CreateLocalServerRequest, ManagedServerRecord, ServerRegistry, UpdateServerMetaRequest,
};

/// Format an [`EngineSessionState`] as a static string slice.
pub fn session_state_str(state: EngineSessionState) -> &'static str {
    match state {
        EngineSessionState::Idle => "Idle",
        EngineSessionState::Connecting => "Connecting",
        EngineSessionState::Authenticating => "Authenticating",
        EngineSessionState::Active => "Active",
        EngineSessionState::Degraded => "Degraded",
        EngineSessionState::Reconnecting => "Reconnecting",
        EngineSessionState::Failed => "Failed",
        EngineSessionState::Stopped => "Stopped",
    }
}

/// Public endpoint DTO exposed to the UI (`FR-005`, `contracts.md` §§5.8, 10, 13).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicEndpointDto {
    pub index: u16,
    pub mapping_key: String,
    pub protocol: String,
    pub relay_host: String,
    pub public_port: u16,
    pub display_address: String,
}

impl From<&PublicMappingEndpoint> for PublicEndpointDto {
    fn from(ep: &PublicMappingEndpoint) -> Self {
        Self {
            index: ep.index,
            mapping_key: ep.mapping_key.clone(),
            protocol: ep.protocol.as_str().to_lowercase(),
            relay_host: ep.relay_host.clone(),
            public_port: ep.public_port,
            display_address: ep.display_address(),
        }
    }
}

/// Local probe result DTO for the Layer 2 status indicator (`FR-011`, `T-072`, `contracts.md` §13).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalProbeDto {
    pub mapping_key: String,
    pub level: String,
    pub status: String,
    pub ok: bool,
    pub detail: String,
}

impl From<&LocalProbeResult> for LocalProbeDto {
    fn from(r: &LocalProbeResult) -> Self {
        Self {
            mapping_key: r.mapping_key.clone(),
            level: r.level.as_str().to_owned(),
            status: r.status.as_str().to_owned(),
            ok: r.ok,
            detail: r.detail.clone(),
        }
    }
}

/// Players-seen DTO for Layer 3 status indicator (`FR-012`, `T-073`, `UX-002`, `contracts.md` §13).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlayersSeenDto {
    pub distinct_sources: u32,
    pub tcp_flows: u32,
    pub udp_flows: u32,
    pub label: String,
}

impl From<&PlayersSeenSnapshot> for PlayersSeenDto {
    fn from(p: &PlayersSeenSnapshot) -> Self {
        Self {
            distinct_sources: p.distinct_sources,
            tcp_flows: p.tcp_flows,
            udp_flows: p.udp_flows,
            label: p.label.to_owned(),
        }
    }
}

/// Managed server status DTO for Layer 4 indicator (`SRV-006`, `T-076`, `contracts.md` §13).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagedServerStatusDto {
    pub profile_id: String,
    pub state: String,
    pub version: Option<String>,
    pub last_log_excerpt: String,
    pub last_backup_id: Option<String>,
    pub crash_count: u32,
}

/// Confirmed presence DTO for Layer 5 indicator (`SRV-011`, `T-076`, `contracts.md` §13).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfirmedPresenceDto {
    pub enabled: bool,
    pub confirmed_players: u32,
    pub label: String,
}

/// Complete multi-layer status snapshot sent to the UI (`contracts.md` §13, `FR-010`, `UX-002`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineStatusSnapshotDto {
    /// Active tunnel UUID, if started.
    pub tunnel_id: Option<String>,
    /// Active allocation UUID, if started.
    pub allocation_id: Option<String>,
    /// High-level UI tunnel state label (`DESIGN.md` §6: "Not running", "Connecting", "Connected",
    /// "Degraded", "Reconnecting", "Failed").
    pub tunnel_state: String,
    /// Raw engine state machine enum variant name (`contracts.md` §12).
    pub raw_state: String,
    /// Public relay endpoints (`relay.host:port`) per enabled mapping (`FR-005`).
    pub public_endpoints: Vec<PublicEndpointDto>,
    /// Most recent sampled round-trip time in milliseconds.
    pub last_rtt_ms: Option<u64>,
    /// Summary for the Local Server reachability indicator ("Reachable", "Not reachable", "Checking", "Unknown").
    pub local_server_summary: String,
    /// Individual probe results per mapping (`FR-011`).
    pub local_probes: Vec<LocalProbeDto>,
    /// Observed guest traffic metrics (`FR-012`).
    pub players_seen: PlayersSeenDto,
    /// Managed server lifecycle status (`SRV-006`).
    pub managed_server: ManagedServerStatusDto,
    /// Confirmed in-game presence (`SRV-011`).
    pub confirmed_presence: ConfirmedPresenceDto,
    /// Connectivity mode ("GttRelay" or "TailscaleNodeShare", `ADR-022`).
    pub connectivity_mode: String,
}

/// Convert an [`EngineStatusSnapshot`] into [`EngineStatusSnapshotDto`].
pub fn convert_snapshot_to_dto(
    snapshot: &EngineStatusSnapshot,
    mode: SessionConnectivityMode,
) -> EngineStatusSnapshotDto {
    let ui_tunnel_state = match snapshot.tunnel_state {
        EngineSessionState::Idle | EngineSessionState::Stopped => "Not running",
        EngineSessionState::Connecting | EngineSessionState::Authenticating => "Connecting",
        EngineSessionState::Active => "Connected",
        EngineSessionState::Degraded => "Degraded",
        EngineSessionState::Reconnecting => "Reconnecting",
        EngineSessionState::Failed => "Failed",
    };

    let local_summary = if snapshot.local_probes.is_empty() {
        "Unknown".to_owned()
    } else if snapshot.local_probes.iter().all(|p| p.ok) {
        "Reachable".to_owned()
    } else if snapshot.local_probes.iter().any(|p| p.ok) {
        "Checking".to_owned()
    } else if snapshot
        .local_probes
        .iter()
        .any(|p| p.status == gtt_engine::ProbeStatus::Unreachable)
    {
        "Not reachable".to_owned()
    } else {
        "Unknown".to_owned()
    };

    let connectivity_mode_str = match mode {
        SessionConnectivityMode::GttRelay => "GttRelay".to_owned(),
        SessionConnectivityMode::TailscaleNodeShare => "TailscaleNodeShare".to_owned(),
        SessionConnectivityMode::RadminVpnAssisted => "RadminVpnAssisted".to_owned(),
    };

    EngineStatusSnapshotDto {
        tunnel_id: snapshot.tunnel_id.clone(),
        allocation_id: snapshot.allocation_id.clone(),
        tunnel_state: ui_tunnel_state.to_owned(),
        raw_state: session_state_str(snapshot.tunnel_state).to_owned(),
        public_endpoints: snapshot
            .public_endpoints
            .iter()
            .map(PublicEndpointDto::from)
            .collect(),
        last_rtt_ms: snapshot.last_rtt_ms,
        local_server_summary: local_summary,
        local_probes: snapshot
            .local_probes
            .iter()
            .map(LocalProbeDto::from)
            .collect(),
        players_seen: PlayersSeenDto::from(&snapshot.players_seen),
        managed_server: ManagedServerStatusDto {
            profile_id: snapshot.managed_server.profile_id.clone(),
            state: snapshot.managed_server.state.as_str().to_owned(),
            version: snapshot.managed_server.version.clone(),
            last_log_excerpt: snapshot.managed_server.last_log_excerpt.clone(),
            last_backup_id: snapshot.managed_server.last_backup_id.clone(),
            crash_count: snapshot.managed_server.crash_count,
        },
        confirmed_presence: ConfirmedPresenceDto {
            enabled: snapshot.confirmed_presence.enabled,
            confirmed_players: snapshot.confirmed_presence.confirmed_players,
            label: CONFIRMED_PRESENCE_LABEL.to_owned(),
        },
        connectivity_mode: connectivity_mode_str,
    }
}

/// Request body for `POST /api/engine/configure` (`contracts.md` §13 `configure_mappings`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfigureMappingsRequest {
    pub profile_id: String,
    pub mappings: Vec<MappingTargetInputDto>,
}

/// Single mapping target input in [`ConfigureMappingsRequest`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MappingTargetInputDto {
    pub mapping_key: String,
    pub local_host: String,
    pub local_port: u16,
    pub enabled: bool,
    #[serde(default)]
    pub confirm_non_loopback: bool,
}

impl From<&MappingTargetInputDto> for MappingTargetInput {
    fn from(dto: &MappingTargetInputDto) -> Self {
        Self {
            mapping_key: dto.mapping_key.clone(),
            local_host: dto.local_host.clone(),
            local_port: dto.local_port,
            enabled: dto.enabled,
            confirm_non_loopback: dto.confirm_non_loopback,
        }
    }
}

/// Response body for `POST /api/engine/configure`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfigureMappingsResponse {
    pub ok: bool,
    pub profile_id: String,
    pub status: EngineStatusSnapshotDto,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub validation_errors: Vec<String>,
}

/// Request body for `POST /api/engine/start` (`contracts.md` §13 `start_tunnel`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StartTunnelRequestDto {
    pub mode: Option<String>,
    pub tunnel_id: Option<String>,
    pub allocation_token: Option<String>,
    pub relay_host: Option<String>,
    pub public_port: Option<u16>,
}

/// Request body for `POST /api/engine/stop` (`contracts.md` §13 `stop_tunnel`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StopTunnelRequestDto {
    pub reason: Option<String>,
}

/// Request body for `POST /api/engine/probe` (`contracts.md` §13 `probe_local`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProbeLocalRequestDto {
    pub mapping_key: Option<String>,
}

/// Provisionable profile entry DTO (`contracts.md` §13 `list_provisionable`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProvisionableProfileEntryDto {
    pub profile_id: String,
    pub display_name: String,
    pub provisionable: bool,
    pub detail: String,
}

fn default_minecraft_profile_id() -> String {
    "minecraft-java".to_owned()
}

/// Request payload to provision a managed server (`contracts.md` §13 `provision_server`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProvisionServerRequestDto {
    #[serde(default = "default_minecraft_profile_id")]
    pub profile_id: String,
    pub jar_path: Option<String>,
    #[serde(default)]
    pub expected_sha256: Option<String>,
    #[serde(default)]
    pub accept_eula: bool,
    pub version: Option<String>,
    pub max_players: Option<u16>,
}

/// Request payload to start a managed server (`contracts.md` §13 `start_managed_server`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartManagedServerRequestDto {
    #[serde(default = "default_minecraft_profile_id")]
    pub profile_id: String,
}

/// Request payload to stop a managed server (`contracts.md` §13 `stop_managed_server`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StopManagedServerRequestDto {
    pub timeout_secs: Option<u64>,
}

/// Request payload to backup a managed world (`contracts.md` §13 `backup_world`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupWorldRequestDto {
    pub profile_id: Option<String>,
    pub backup_id: Option<String>,
}

/// Request payload to restore a managed world (`contracts.md` §13 `restore_world`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreWorldRequestDto {
    pub profile_id: Option<String>,
    pub backup_id: String,
}

/// Response payload for managed server lifecycle actions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagedServerActionResponseDto {
    pub ok: bool,
    pub state: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server_port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub backup_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_log_excerpt: Option<String>,
}

/// Event DTO pushed to the UI (`contracts.md` §13).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EngineEventDto {
    pub event_type: String,
    pub summary: String,
    pub detail: Option<String>,
}

impl From<&EngineEvent> for EngineEventDto {
    fn from(ev: &EngineEvent) -> Self {
        match ev {
            EngineEvent::TunnelStatusChanged { state, reason } => Self {
                event_type: "tunnel_status_changed".to_owned(),
                summary: format!(
                    "Tunnel session state changed to {}",
                    session_state_str(*state)
                ),
                detail: Some(reason.clone()),
            },
            EngineEvent::LocalProbeResult(r) => Self {
                event_type: "local_probe_result".to_owned(),
                summary: format!("{}: {}", r.mapping_key, r.status.as_str()),
                detail: Some(r.detail.clone()),
            },
            EngineEvent::PlayersSeen(p) => Self {
                event_type: "players_seen".to_owned(),
                summary: format!("{} distinct sources observed", p.distinct_sources),
                detail: Some(format!(
                    "tcp_flows={}, udp_flows={}",
                    p.tcp_flows, p.udp_flows
                )),
            },
            EngineEvent::ManagedServerStatusChanged { state, progress } => Self {
                event_type: "managed_server_status_changed".to_owned(),
                summary: format!("Managed server state is {}", state.as_str()),
                detail: progress.map(|p| format!("{p}%")),
            },
            EngineEvent::ManagedServerLog { excerpt } => Self {
                event_type: "managed_server_log".to_owned(),
                summary: "Server log excerpt".to_owned(),
                detail: Some(excerpt.clone()),
            },
            EngineEvent::ManagedServerUpdate { state } => Self {
                event_type: "managed_server_update".to_owned(),
                summary: format!("Server update state is {state}"),
                detail: None,
            },
            EngineEvent::ConfirmedPresence(p) => Self {
                event_type: "confirmed_presence".to_owned(),
                summary: format!("{} confirmed players", p.confirmed_players),
                detail: Some(format!("enabled={}", p.enabled)),
            },
            EngineEvent::EngineError { code, message } => Self {
                event_type: "engine_error".to_owned(),
                summary: format!("Engine error ({code})"),
                detail: Some(message.clone()),
            },
        }
    }
}

/// Embedded bundled profiles fallback if the filesystem `profiles/` directory is unavailable.
const BUNDLED_MINECRAFT_JAVA: &str = include_str!("../../../profiles/minecraft-java.json");
const BUNDLED_MINECRAFT_BEDROCK: &str = include_str!("../../../profiles/minecraft-bedrock.json");
const BUNDLED_TERRARIA: &str = include_str!("../../../profiles/terraria.json");
const BUNDLED_TMODLOADER: &str = include_str!("../../../profiles/tmodloader.json");
const BUNDLED_L4D2: &str = include_str!("../../../profiles/l4d2.json");
const BUNDLED_L4D1: &str = include_str!("../../../profiles/l4d1.json");

/// Load bundled profiles into a [`Registry`], trying disk first and falling back to the
/// embedded JSON profiles compiled directly into the standalone binary.
pub fn load_bundled_profiles() -> Registry {
    let candidates = [
        PathBuf::from("profiles"),
        PathBuf::from("../../profiles"),
        PathBuf::from("../profiles"),
    ];

    for path in &candidates {
        if path.is_dir() {
            if let Ok(reg) = Registry::load_dir(path) {
                return reg;
            }
        }
    }

    let embedded = [
        ("l4d1.json", BUNDLED_L4D1),
        ("l4d2.json", BUNDLED_L4D2),
        ("minecraft-bedrock.json", BUNDLED_MINECRAFT_BEDROCK),
        ("minecraft-java.json", BUNDLED_MINECRAFT_JAVA),
        ("terraria.json", BUNDLED_TERRARIA),
        ("tmodloader.json", BUNDLED_TMODLOADER),
    ];
    Registry::load_entries(&embedded).unwrap_or_default()
}

/// Internal mutable state protected by [`Mutex`].
struct EngineBridgeInner {
    registry: Registry,
    active_profile_id: String,
    lifecycle: EngineLifecycle,
    client_version: String,
}

/// Thread-safe coordinator between the desktop shell and the Rust tunnel engine
/// (`contracts.md` §13, `T-070`, `T-073`, `T-080`).
#[derive(Clone)]
pub struct EngineBridge {
    inner: Arc<Mutex<EngineBridgeInner>>,
    agent_state: Arc<Mutex<HostAgentState>>,
    server_registry: Arc<Mutex<ServerRegistry>>,
}

impl EngineBridge {
    /// Initialize a new [`EngineBridge`] with bundled profiles and the default Minecraft: Java
    /// Edition profile in `Idle` state.
    pub fn new() -> Result<Self, String> {
        let local_app_data = std::env::var("LOCALAPPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|_| std::env::temp_dir());
        Self::new_with_local_app_data(local_app_data)
    }

    /// Initialize an [`EngineBridge`] rooted at a custom `local_app_data` directory (useful for
    /// isolated integration tests without touching `%LOCALAPPDATA%\GTT`).
    pub fn new_with_local_app_data(local_app_data: PathBuf) -> Result<Self, String> {
        let registry = load_bundled_profiles();
        let default_profile_id = "minecraft-java";

        let profile = match registry.get(default_profile_id) {
            Some(p) => p.clone(),
            None => serde_json::from_str::<Profile>(BUNDLED_MINECRAFT_JAVA)
                .map_err(|e| format!("failed to parse bundled default profile: {e}"))?,
        };

        let mut target_port = 25565;
        let mut initial_supervisor = None;
        if let Ok(paths) = gtt_engine::DataPaths::new(&local_app_data, "GTT") {
            let provisionable = gtt_engine::provisionable_default();
            let mut supervisor = gtt_engine::ManagedServerSupervisor::new(paths, provisionable);
            let _ = supervisor.recover_from_disk(default_profile_id);
            if let Some(p) = supervisor.local_server_port() {
                target_port = p;
            }
            initial_supervisor = Some(supervisor);
        }

        let default_inputs = vec![MappingTargetInput {
            mapping_key: "game".to_owned(),
            local_host: "127.0.0.1".to_owned(),
            local_port: target_port,
            enabled: true,
            confirm_non_loopback: false,
        }];

        let mut lifecycle = EngineLifecycle::configure(&profile, &default_inputs, "0.1.0")
            .map_err(|e| format!("initial engine configure failed: {e:?}"))?;

        if let Some(supervisor) = initial_supervisor {
            lifecycle.attach_server_supervisor(supervisor);
        }

        let data_root = local_app_data.join("GTT");
        let server_registry = ServerRegistry::load(&local_app_data)?;
        Ok(Self {
            inner: Arc::new(Mutex::new(EngineBridgeInner {
                registry,
                active_profile_id: default_profile_id.to_owned(),
                lifecycle,
                client_version: "0.1.0".to_owned(),
            })),
            agent_state: Arc::new(Mutex::new(HostAgentState::new(data_root))),
            server_registry: Arc::new(Mutex::new(server_registry)),
        })
    }

    /// Spawn the background host-agent worker handling idle auto-stop and outbound panel sync.
    pub fn start_host_agent_worker(&self) -> Arc<AtomicBool> {
        let stop = Arc::new(AtomicBool::new(false));
        let _ = spawn_host_agent_worker(
            self.clone(),
            Arc::clone(&self.agent_state),
            Arc::clone(&stop),
        );
        stop
    }

    /// Retrieve the current 5-layer status snapshot (`contracts.md` §13 `get_status`).
    pub fn get_status(&self) -> Result<EngineStatusSnapshotDto, String> {
        let mut inner = self
            .inner
            .lock()
            .map_err(|e| format!("mutex poisoned: {e}"))?;
        let _ = inner.lifecycle.poll_managed_server();
        let snapshot = inner.lifecycle.get_status();
        let mode = inner.lifecycle.connectivity_mode();
        Ok(convert_snapshot_to_dto(&snapshot, mode))
    }

    /// Configure local mappings against a game profile (`contracts.md` §13 `configure_mappings`).
    pub fn configure_mappings(
        &self,
        req: ConfigureMappingsRequest,
    ) -> Result<ConfigureMappingsResponse, String> {
        let mut inner = self
            .inner
            .lock()
            .map_err(|e| format!("mutex poisoned: {e}"))?;

        let profile = match inner.registry.get(&req.profile_id) {
            Some(p) => p.clone(),
            None => {
                let embedded = match req.profile_id.as_str() {
                    "minecraft-java" => Some(BUNDLED_MINECRAFT_JAVA),
                    "minecraft-bedrock" => Some(BUNDLED_MINECRAFT_BEDROCK),
                    "terraria" => Some(BUNDLED_TERRARIA),
                    "tmodloader" => Some(BUNDLED_TMODLOADER),
                    "l4d2" => Some(BUNDLED_L4D2),
                    "l4d1" => Some(BUNDLED_L4D1),
                    _ => None,
                };
                match embedded {
                    Some(src) => serde_json::from_str::<Profile>(src)
                        .map_err(|e| format!("failed to parse profile {}: {e}", req.profile_id))?,
                    None => return Err(format!("unknown game profile id: {}", req.profile_id)),
                }
            }
        };

        let inputs: Vec<MappingTargetInput> =
            req.mappings.iter().map(MappingTargetInput::from).collect();
        let prev_sup = inner.lifecycle.take_server_supervisor();
        match EngineLifecycle::configure(&profile, &inputs, &inner.client_version) {
            Ok(mut new_lifecycle) => {
                if let Some(sup) = prev_sup {
                    new_lifecycle.attach_server_supervisor(sup);
                }
                inner.lifecycle = new_lifecycle;
                inner.active_profile_id = req.profile_id.clone();
                let snapshot = inner.lifecycle.get_status();
                let mode = inner.lifecycle.connectivity_mode();
                Ok(ConfigureMappingsResponse {
                    ok: true,
                    profile_id: req.profile_id,
                    status: convert_snapshot_to_dto(&snapshot, mode),
                    validation_errors: Vec::new(),
                })
            }
            Err(failures) => {
                if let Some(sup) = prev_sup {
                    inner.lifecycle.attach_server_supervisor(sup);
                }
                let error_msgs: Vec<String> = failures
                    .iter()
                    .map(|f| format!("{}: {:?}", f.mapping_key, f.violation))
                    .collect();
                let snapshot = inner.lifecycle.get_status();
                let mode = inner.lifecycle.connectivity_mode();
                Ok(ConfigureMappingsResponse {
                    ok: false,
                    profile_id: req.profile_id,
                    status: convert_snapshot_to_dto(&snapshot, mode),
                    validation_errors: error_msgs,
                })
            }
        }
    }

    /// Start the tunnel session (`contracts.md` §13 `start_tunnel`).
    ///
    /// Drives the session state machine (`Idle -> Connecting -> Active`, `contracts.md` §12) and
    /// assigns public endpoints.
    pub fn start_tunnel(
        &self,
        req: StartTunnelRequestDto,
    ) -> Result<EngineStatusSnapshotDto, String> {
        let mut inner = self
            .inner
            .lock()
            .map_err(|e| format!("mutex poisoned: {e}"))?;

        let tunnel_id = req
            .tunnel_id
            .unwrap_or_else(|| "11111111-1111-4111-8111-111111111111".to_owned());
        let allocation_id = "22222222-2222-4222-8222-222222222222".to_owned();
        let relay_host = req
            .relay_host
            .unwrap_or_else(|| "relay.us-east.example.test".to_owned());
        let token = req
            .allocation_token
            .unwrap_or_else(|| "mock_allocation_token".to_owned());

        let mut ports = Vec::new();
        for target in inner.lifecycle.target_table().targets() {
            if target.enabled() {
                let public_port = req
                    .public_port
                    .unwrap_or_else(|| target.local_addr().port());
                let wire_proto = target.protocol();
                ports.push(AllocatedPortDto {
                    mapping_key: target.mapping_key().to_owned(),
                    protocol: wire_proto,
                    public_port,
                });
            }
        }

        let start_resp = StartTunnelResponse {
            tunnel_id,
            allocation_token: token,
            allocation: AllocationDto {
                id: allocation_id,
                expires_at: "2026-11-06T12:00:00Z".to_owned(),
                relay: RelayEndpointDto {
                    region: "us-east".to_owned(),
                    host: relay_host,
                    tunnel_port: 4433,
                },
                ports,
            },
        };

        // 1. Transition Idle -> Connecting with public endpoints
        inner.lifecycle.begin_start_with_response(&start_resp)?;

        // 2. Transition Connecting -> Authenticating on QUIC established
        let _hello_frame = inner.lifecycle.on_quic_connected()?;

        // 3. Complete relay handshake: transition Authenticating -> Active
        let ack_mappings: Vec<HelloAckMapping> = inner
            .lifecycle
            .public_endpoints()
            .iter()
            .map(|ep| HelloAckMapping {
                index: ep.index,
                mapping_key: ep.mapping_key.clone(),
                protocol: ep.protocol,
                public_port: ep.public_port,
            })
            .collect();

        let ack = HelloAckMessage {
            session_id: "44444444-4444-4444-8444-444444444441".to_owned(),
            heartbeat_interval_ms: 5000,
            idle_timeout_ms: 30000,
            limits: SessionLimits {
                max_tcp_flows: 128,
                max_udp_flows: 256,
            },
            mappings: ack_mappings,
        };

        inner
            .lifecycle
            .handle_relay_control_message(ControlMessage::HelloAck(ack), 0)?;

        let snapshot = inner.lifecycle.get_status();
        let mode = inner.lifecycle.connectivity_mode();
        Ok(convert_snapshot_to_dto(&snapshot, mode))
    }

    /// Stop the tunnel session (`contracts.md` §13 `stop_tunnel`).
    pub fn stop_tunnel(
        &self,
        req: StopTunnelRequestDto,
    ) -> Result<EngineStatusSnapshotDto, String> {
        let mut inner = self
            .inner
            .lock()
            .map_err(|e| format!("mutex poisoned: {e}"))?;
        let reason = req.reason.unwrap_or_else(|| "user stopped".to_owned());
        let _ = inner.lifecycle.stop(&reason);
        let snapshot = inner.lifecycle.get_status();
        let mode = inner.lifecycle.connectivity_mode();
        Ok(convert_snapshot_to_dto(&snapshot, mode))
    }

    /// Run local reachability probes on configured targets (`contracts.md` §13 `probe_local`).
    pub fn probe_local(&self, req: ProbeLocalRequestDto) -> Result<Vec<LocalProbeDto>, String> {
        let mut inner = self
            .inner
            .lock()
            .map_err(|e| format!("mutex poisoned: {e}"))?;
        let results = inner
            .lifecycle
            .probe_local(req.mapping_key.as_deref(), DEFAULT_PROBE_TIMEOUT);
        Ok(results.iter().map(LocalProbeDto::from).collect())
    }

    /// Drain queued engine events for UI consumption (`contracts.md` §13).
    pub fn drain_events(&self) -> Result<Vec<EngineEventDto>, String> {
        let mut inner = self
            .inner
            .lock()
            .map_err(|e| format!("mutex poisoned: {e}"))?;
        let events = inner.lifecycle.drain_events();
        Ok(events.iter().map(EngineEventDto::from).collect())
    }

    /// List provisionable server profiles (`contracts.md` §13 `list_provisionable`, `SRV-003`).
    pub fn list_provisionable(&self) -> Result<Vec<ProvisionableProfileEntryDto>, String> {
        let inner = self
            .inner
            .lock()
            .map_err(|e| format!("mutex poisoned: {e}"))?;
        let entries = inner
            .lifecycle
            .list_provisionable(inner.registry.profiles(), None);
        Ok(entries
            .into_iter()
            .map(|e| ProvisionableProfileEntryDto {
                profile_id: e.profile_id,
                display_name: e.display_name,
                provisionable: e.provisionable,
                detail: e.detail,
            })
            .collect())
    }

    /// Provision a Minecraft: Java Edition server artifact (`contracts.md` §13 `provision_server`).
    pub fn provision_server(
        &self,
        req: ProvisionServerRequestDto,
    ) -> Result<ManagedServerActionResponseDto, String> {
        let mut inner = self
            .inner
            .lock()
            .map_err(|e| format!("mutex poisoned: {e}"))?;

        let profile = match inner.registry.get(&req.profile_id) {
            Some(p) => p.clone(),
            None => {
                let embedded = match req.profile_id.as_str() {
                    "minecraft-java" => Some(BUNDLED_MINECRAFT_JAVA),
                    _ => None,
                };
                match embedded {
                    Some(src) => serde_json::from_str::<Profile>(src)
                        .map_err(|e| format!("failed to parse profile {}: {e}", req.profile_id))?,
                    None => return Err(format!("unknown game profile id: {}", req.profile_id)),
                }
            }
        };

        // Resolve candidate path for server.jar
        let candidate_path =
            if let Some(p) = req.jar_path.as_deref().filter(|s| !s.trim().is_empty()) {
                PathBuf::from(p.trim())
            } else {
                std::env::var("USERPROFILE")
                    .map(|u| Path::new(&u).join("Downloads").join("server.jar"))
                    .unwrap_or_else(|_| PathBuf::from("server.jar"))
            };

        if !candidate_path.exists() {
            return Err(format!(
                "server.jar not found at {:?}; please provide a valid path",
                candidate_path
            ));
        }

        let expected_hex = req
            .expected_sha256
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(gtt_engine::MINECRAFT_JAVA_OFFICIAL_SHA256);
        let expected_digest = gtt_engine::Digest::parse_hex(expected_hex)
            .map_err(|e| format!("invalid expected SHA-256 digest: {e:?}"))?;

        let artifact = gtt_engine::ArtifactSource {
            path: candidate_path,
            expected: expected_digest,
        };

        let version = req.version.as_deref().unwrap_or("26.3");
        let max_players = req.max_players.unwrap_or(20);

        let (_record, generated) = inner
            .lifecycle
            .provision_server(&profile, &artifact, version, max_players)
            .map_err(|e| format!("provisioning failed: {e}"))?;

        if req.accept_eula {
            inner
                .lifecycle
                .set_managed_server_eula(&req.profile_id, true)
                .map_err(|e| format!("failed to record EULA acceptance: {e}"))?;
        }

        // Reconfigure mapping 'game' -> 127.0.0.1:<generated.server_port>
        let inputs = vec![MappingTargetInput {
            mapping_key: "game".to_owned(),
            local_host: "127.0.0.1".to_owned(),
            local_port: generated.server_port,
            enabled: true,
            confirm_non_loopback: false,
        }];
        let prev_sup = inner.lifecycle.take_server_supervisor();
        if let Ok(mut new_lc) = EngineLifecycle::configure(&profile, &inputs, &inner.client_version)
        {
            if let Some(sup) = prev_sup {
                new_lc.attach_server_supervisor(sup);
            }
            inner.lifecycle = new_lc;
        } else if let Some(sup) = prev_sup {
            inner.lifecycle.attach_server_supervisor(sup);
        }

        let status = inner.lifecycle.get_managed_server_status();
        Ok(ManagedServerActionResponseDto {
            ok: true,
            state: status.state.as_str().to_owned(),
            profile_id: Some(req.profile_id),
            version: status.version.clone(),
            server_port: Some(generated.server_port),
            backup_id: None,
            message: Some(format!(
                "Successfully provisioned Minecraft: Java Edition on local port {}",
                generated.server_port
            )),
            last_log_excerpt: Some(status.last_log_excerpt.clone()),
        })
    }

    /// Start a provisioned Minecraft: Java Edition server (`contracts.md` §13 `start_managed_server`).
    pub fn start_managed_server(
        &self,
        req: StartManagedServerRequestDto,
    ) -> Result<ManagedServerActionResponseDto, String> {
        let mut inner = self
            .inner
            .lock()
            .map_err(|e| format!("mutex poisoned: {e}"))?;

        let launch_spec = gtt_engine::ServerLaunchSpec::detect_system_java(25)
            .map_err(|e| format!("Java runtime validation failed: {e}"))?;

        let state = inner
            .lifecycle
            .start_managed_server(&req.profile_id, launch_spec)
            .map_err(|e| format!("failed to start managed server: {e}"))?;

        let status = inner.lifecycle.get_managed_server_status();
        let port = inner
            .lifecycle
            .server_supervisor()
            .and_then(|s| s.local_server_port())
            .unwrap_or(25565);
        Ok(ManagedServerActionResponseDto {
            ok: true,
            state: state.as_str().to_owned(),
            profile_id: Some(req.profile_id),
            version: status.version.clone(),
            server_port: Some(port),
            backup_id: None,
            message: Some("Managed Minecraft server process started".to_owned()),
            last_log_excerpt: Some(status.last_log_excerpt.clone()),
        })
    }

    /// Stop the managed server process (`contracts.md` §13 `stop_managed_server`).
    pub fn stop_managed_server(
        &self,
        req: StopManagedServerRequestDto,
    ) -> Result<ManagedServerActionResponseDto, String> {
        let mut inner = self
            .inner
            .lock()
            .map_err(|e| format!("mutex poisoned: {e}"))?;

        let timeout = Duration::from_secs(req.timeout_secs.unwrap_or(10));
        let state = inner
            .lifecycle
            .stop_managed_server(timeout)
            .map_err(|e| format!("failed to stop managed server: {e}"))?;

        let status = inner.lifecycle.get_managed_server_status();
        Ok(ManagedServerActionResponseDto {
            ok: true,
            state: state.as_str().to_owned(),
            profile_id: Some(status.profile_id.clone()),
            version: status.version.clone(),
            server_port: None,
            backup_id: None,
            message: Some("Managed server stopped".to_owned()),
            last_log_excerpt: Some(status.last_log_excerpt.clone()),
        })
    }

    /// Create a world backup (`contracts.md` §13 `backup_world`, `SRV-008`).
    pub fn backup_managed_world(
        &self,
        req: BackupWorldRequestDto,
    ) -> Result<ManagedServerActionResponseDto, String> {
        let mut inner = self
            .inner
            .lock()
            .map_err(|e| format!("mutex poisoned: {e}"))?;

        let profile_id = req
            .profile_id
            .unwrap_or_else(|| "minecraft-java".to_owned());
        let backup_id = req.backup_id.unwrap_or_else(|| {
            format!(
                "bkp_{}",
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0)
            )
        });

        let _ = inner
            .lifecycle
            .backup_world(&profile_id, &backup_id)
            .map_err(|e| format!("failed to backup world: {e}"))?;

        let status = inner.lifecycle.get_managed_server_status();
        let port = inner
            .lifecycle
            .server_supervisor()
            .and_then(|s| s.local_server_port());
        Ok(ManagedServerActionResponseDto {
            ok: true,
            state: status.state.as_str().to_owned(),
            profile_id: Some(profile_id),
            version: status.version.clone(),
            server_port: port,
            backup_id: Some(backup_id.clone()),
            message: Some(format!("World backup {backup_id} created")),
            last_log_excerpt: Some(status.last_log_excerpt.clone()),
        })
    }

    /// Restore a world backup (`contracts.md` §13 `restore_world`, `SRV-008`).
    pub fn restore_managed_world(
        &self,
        req: RestoreWorldRequestDto,
    ) -> Result<ManagedServerActionResponseDto, String> {
        let mut inner = self
            .inner
            .lock()
            .map_err(|e| format!("mutex poisoned: {e}"))?;

        let profile_id = req
            .profile_id
            .unwrap_or_else(|| "minecraft-java".to_owned());
        let backup_id = req.backup_id;

        let _ = inner
            .lifecycle
            .restore_world(&profile_id, &backup_id)
            .map_err(|e| format!("failed to restore world: {e}"))?;

        let status = inner.lifecycle.get_managed_server_status();
        let port = inner
            .lifecycle
            .server_supervisor()
            .and_then(|s| s.local_server_port());
        Ok(ManagedServerActionResponseDto {
            ok: true,
            state: status.state.as_str().to_owned(),
            profile_id: Some(profile_id),
            version: status.version.clone(),
            server_port: port,
            backup_id: Some(backup_id.clone()),
            message: Some(format!("World restored from backup {backup_id}")),
            last_log_excerpt: Some(status.last_log_excerpt.clone()),
        })
    }

    /// Retrieve latest managed server status and poll child logs (`contracts.md` §13 `get_managed_server_status`).
    pub fn get_managed_server_status(&self) -> Result<ManagedServerActionResponseDto, String> {
        let mut inner = self
            .inner
            .lock()
            .map_err(|e| format!("mutex poisoned: {e}"))?;

        let _ = inner.lifecycle.poll_managed_server();
        let status = inner.lifecycle.get_managed_server_status();
        let port = inner
            .lifecycle
            .server_supervisor()
            .and_then(|s| s.local_server_port())
            .unwrap_or(25565);
        Ok(ManagedServerActionResponseDto {
            ok: true,
            state: status.state.as_str().to_owned(),
            profile_id: Some(status.profile_id.clone()),
            version: status.version.clone(),
            server_port: Some(port),
            backup_id: status.last_backup_id.clone(),
            message: None,
            last_log_excerpt: Some(status.last_log_excerpt.clone()),
        })
    }

    /// Export a redacted diagnostics bundle (`FR-013`, `PRIV-002`, `T-075`).
    pub fn export_diagnostics(&self) -> Result<String, String> {
        let inner = self
            .inner
            .lock()
            .map_err(|e| format!("mutex poisoned: {e}"))?;
        let now_ms = match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
            Ok(d) => u64::try_from(d.as_millis()).unwrap_or(0),
            Err(_) => 0,
        };
        let bundle = inner.lifecycle.export_diagnostics_bundle(now_ms, &[]);
        let raw_json = serde_json::to_string_pretty(&bundle)
            .map_err(|e| format!("serialization error: {e}"))?;
        let redacted = redact_diagnostic_text(&raw_json);
        let leaks = scan_diagnostics_for_leaks(&redacted);
        if !leaks.is_empty() {
            return Err(format!(
                "diagnostics bundle contained sensitive data: {leaks:?}"
            ));
        }
        Ok(redacted)
    }

    /// Handle incoming HTTP request from the loopback server for `/api/engine/*` routes.
    ///
    /// Returns `(http_status, content_type, response_body_bytes)`.
    pub fn handle_http_request(
        &self,
        method: &str,
        path: &str,
        body_bytes: &[u8],
    ) -> (u16, &'static str, Vec<u8>) {
        if method == "OPTIONS" {
            return (204, "text/plain", Vec::new());
        }

        match (method, path) {
            ("GET", "/api/engine/status") => match self.get_status() {
                Ok(dto) => match serde_json::to_vec(&dto) {
                    Ok(bytes) => (200, "application/json; charset=utf-8", bytes),
                    Err(e) => (
                        500,
                        "application/json; charset=utf-8",
                        format!("{{\"error\":\"{e}\"}}").into_bytes(),
                    ),
                },
                Err(e) => (
                    500,
                    "application/json; charset=utf-8",
                    format!("{{\"error\":\"{e}\"}}").into_bytes(),
                ),
            },
            ("POST", "/api/engine/configure") => {
                let req: ConfigureMappingsRequest = match serde_json::from_slice(body_bytes) {
                    Ok(r) => r,
                    Err(e) => {
                        return (
                            400,
                            "application/json; charset=utf-8",
                            format!("{{\"error\":\"invalid configure request: {e}\"}}")
                                .into_bytes(),
                        );
                    }
                };
                match self.configure_mappings(req) {
                    Ok(resp) => match serde_json::to_vec(&resp) {
                        Ok(bytes) => (200, "application/json; charset=utf-8", bytes),
                        Err(e) => (
                            500,
                            "application/json; charset=utf-8",
                            format!("{{\"error\":\"{e}\"}}").into_bytes(),
                        ),
                    },
                    Err(e) => (
                        400,
                        "application/json; charset=utf-8",
                        format!("{{\"error\":\"{e}\"}}").into_bytes(),
                    ),
                }
            }
            ("POST", "/api/engine/start") => {
                let req: StartTunnelRequestDto =
                    serde_json::from_slice(body_bytes).unwrap_or_default();
                match self.start_tunnel(req) {
                    Ok(dto) => match serde_json::to_vec(&dto) {
                        Ok(bytes) => (200, "application/json; charset=utf-8", bytes),
                        Err(e) => (
                            500,
                            "application/json; charset=utf-8",
                            format!("{{\"error\":\"{e}\"}}").into_bytes(),
                        ),
                    },
                    Err(e) => (
                        500,
                        "application/json; charset=utf-8",
                        format!("{{\"error\":\"{e}\"}}").into_bytes(),
                    ),
                }
            }
            ("POST", "/api/engine/stop") => {
                let req: StopTunnelRequestDto =
                    serde_json::from_slice(body_bytes).unwrap_or_default();
                match self.stop_tunnel(req) {
                    Ok(dto) => match serde_json::to_vec(&dto) {
                        Ok(bytes) => (200, "application/json; charset=utf-8", bytes),
                        Err(e) => (
                            500,
                            "application/json; charset=utf-8",
                            format!("{{\"error\":\"{e}\"}}").into_bytes(),
                        ),
                    },
                    Err(e) => (
                        500,
                        "application/json; charset=utf-8",
                        format!("{{\"error\":\"{e}\"}}").into_bytes(),
                    ),
                }
            }
            ("POST", "/api/engine/probe") => {
                let req: ProbeLocalRequestDto =
                    serde_json::from_slice(body_bytes).unwrap_or_default();
                match self.probe_local(req) {
                    Ok(probes) => match serde_json::to_vec(&probes) {
                        Ok(bytes) => (200, "application/json; charset=utf-8", bytes),
                        Err(e) => (
                            500,
                            "application/json; charset=utf-8",
                            format!("{{\"error\":\"{e}\"}}").into_bytes(),
                        ),
                    },
                    Err(e) => (
                        500,
                        "application/json; charset=utf-8",
                        format!("{{\"error\":\"{e}\"}}").into_bytes(),
                    ),
                }
            }
            ("GET", "/api/engine/events") => match self.drain_events() {
                Ok(events) => match serde_json::to_vec(&events) {
                    Ok(bytes) => (200, "application/json; charset=utf-8", bytes),
                    Err(e) => (
                        500,
                        "application/json; charset=utf-8",
                        format!("{{\"error\":\"{e}\"}}").into_bytes(),
                    ),
                },
                Err(e) => (
                    500,
                    "application/json; charset=utf-8",
                    format!("{{\"error\":\"{e}\"}}").into_bytes(),
                ),
            },
            ("GET", "/api/engine/provisionable") => match self.list_provisionable() {
                Ok(list) => match serde_json::to_vec(&list) {
                    Ok(bytes) => (200, "application/json; charset=utf-8", bytes),
                    Err(e) => (
                        500,
                        "application/json; charset=utf-8",
                        format!("{{\"error\":\"{e}\"}}").into_bytes(),
                    ),
                },
                Err(e) => (
                    500,
                    "application/json; charset=utf-8",
                    format!("{{\"error\":\"{e}\"}}").into_bytes(),
                ),
            },
            ("GET", "/api/engine/diagnostics") => match self.export_diagnostics() {
                Ok(redacted) => (
                    200,
                    "application/json; charset=utf-8",
                    redacted.into_bytes(),
                ),
                Err(e) => (
                    500,
                    "application/json; charset=utf-8",
                    format!("{{\"error\":\"{e}\"}}").into_bytes(),
                ),
            },
            ("POST", "/api/engine/server/provision") => {
                let req: ProvisionServerRequestDto = match serde_json::from_slice(body_bytes) {
                    Ok(r) => r,
                    Err(e) => {
                        return (
                            400,
                            "application/json; charset=utf-8",
                            format!("{{\"error\":\"invalid provision request: {e}\"}}")
                                .into_bytes(),
                        );
                    }
                };
                match self.provision_server(req) {
                    Ok(resp) => match serde_json::to_vec(&resp) {
                        Ok(bytes) => (200, "application/json; charset=utf-8", bytes),
                        Err(e) => (
                            500,
                            "application/json; charset=utf-8",
                            format!("{{\"error\":\"{e}\"}}").into_bytes(),
                        ),
                    },
                    Err(e) => (
                        400,
                        "application/json; charset=utf-8",
                        format!("{{\"error\":\"{e}\"}}").into_bytes(),
                    ),
                }
            }
            ("POST", "/api/engine/server/start") => {
                let req: StartManagedServerRequestDto = serde_json::from_slice(body_bytes)
                    .unwrap_or(StartManagedServerRequestDto {
                        profile_id: "minecraft-java".to_owned(),
                    });
                match self.start_managed_server(req) {
                    Ok(resp) => match serde_json::to_vec(&resp) {
                        Ok(bytes) => (200, "application/json; charset=utf-8", bytes),
                        Err(e) => (
                            500,
                            "application/json; charset=utf-8",
                            format!("{{\"error\":\"{e}\"}}").into_bytes(),
                        ),
                    },
                    Err(e) => (
                        400,
                        "application/json; charset=utf-8",
                        format!("{{\"error\":\"{e}\"}}").into_bytes(),
                    ),
                }
            }
            ("POST", "/api/engine/server/stop") => {
                let req: StopManagedServerRequestDto =
                    serde_json::from_slice(body_bytes).unwrap_or_default();
                match self.stop_managed_server(req) {
                    Ok(resp) => match serde_json::to_vec(&resp) {
                        Ok(bytes) => (200, "application/json; charset=utf-8", bytes),
                        Err(e) => (
                            500,
                            "application/json; charset=utf-8",
                            format!("{{\"error\":\"{e}\"}}").into_bytes(),
                        ),
                    },
                    Err(e) => (
                        400,
                        "application/json; charset=utf-8",
                        format!("{{\"error\":\"{e}\"}}").into_bytes(),
                    ),
                }
            }
            ("POST", "/api/engine/server/backup") => {
                let req: BackupWorldRequestDto =
                    serde_json::from_slice(body_bytes).unwrap_or_default();
                match self.backup_managed_world(req) {
                    Ok(resp) => match serde_json::to_vec(&resp) {
                        Ok(bytes) => (200, "application/json; charset=utf-8", bytes),
                        Err(e) => (
                            500,
                            "application/json; charset=utf-8",
                            format!("{{\"error\":\"{e}\"}}").into_bytes(),
                        ),
                    },
                    Err(e) => (
                        400,
                        "application/json; charset=utf-8",
                        format!("{{\"error\":\"{e}\"}}").into_bytes(),
                    ),
                }
            }
            ("POST", "/api/engine/server/restore") => {
                let req: RestoreWorldRequestDto = match serde_json::from_slice(body_bytes) {
                    Ok(r) => r,
                    Err(e) => {
                        return (
                            400,
                            "application/json; charset=utf-8",
                            format!("{{\"error\":\"invalid restore request: {e}\"}}").into_bytes(),
                        );
                    }
                };
                match self.restore_managed_world(req) {
                    Ok(resp) => match serde_json::to_vec(&resp) {
                        Ok(bytes) => (200, "application/json; charset=utf-8", bytes),
                        Err(e) => (
                            500,
                            "application/json; charset=utf-8",
                            format!("{{\"error\":\"{e}\"}}").into_bytes(),
                        ),
                    },
                    Err(e) => (
                        400,
                        "application/json; charset=utf-8",
                        format!("{{\"error\":\"{e}\"}}").into_bytes(),
                    ),
                }
            }
            ("GET", "/api/engine/server/status") => match self.get_managed_server_status() {
                Ok(resp) => match serde_json::to_vec(&resp) {
                    Ok(bytes) => (200, "application/json; charset=utf-8", bytes),
                    Err(e) => (
                        500,
                        "application/json; charset=utf-8",
                        format!("{{\"error\":\"{e}\"}}").into_bytes(),
                    ),
                },
                Err(e) => (
                    500,
                    "application/json; charset=utf-8",
                    format!("{{\"error\":\"{e}\"}}").into_bytes(),
                ),
            },
            ("GET", "/api/engine/tailscale/status") => self.http_tailscale_status(),
            ("POST", "/api/engine/tailscale/config") => self.http_tailscale_save_config(body_bytes),
            ("POST", "/api/engine/tailscale/token") => self.http_tailscale_save_token(body_bytes),
            ("DELETE", "/api/engine/tailscale/token") => self.http_tailscale_delete_token(),
            ("POST", "/api/engine/tailscale/start") => self.http_tailscale_start(body_bytes),
            ("POST", "/api/engine/tailscale/stop") => self.http_tailscale_stop(),
            ("POST", "/api/engine/tailscale/invite") => {
                self.http_tailscale_create_invite(body_bytes)
            }
            ("DELETE", "/api/engine/tailscale/invite") => {
                self.http_tailscale_delete_invite(body_bytes)
            }
            ("GET", "/api/engine/radmin/status") => self.http_radmin_status(),
            ("POST", "/api/engine/radmin/config") => self.http_radmin_save_config(body_bytes),
            ("POST", "/api/engine/radmin/copy-password") => self.http_radmin_reveal_password(),
            ("POST", "/api/engine/radmin/start") => self.http_radmin_start(body_bytes),
            ("POST", "/api/engine/radmin/stop") => self.http_radmin_stop(),
            ("GET", "/api/engine/server/settings") => self.http_server_get_settings(),
            ("POST", "/api/engine/server/settings") => self.http_server_patch_settings(body_bytes),
            ("GET", "/api/engine/server/whitelist") => self.http_server_whitelist(),
            ("GET", "/api/engine/server/logs") => self.http_server_logs(),
            ("POST", "/api/engine/server/console") => self.http_server_console(body_bytes),
            ("GET", "/api/engine/server/versions") => self.http_mojang_versions(),
            ("POST", "/api/engine/server/download") => self.http_mojang_download(body_bytes),
            ("GET", "/api/engine/terraria/sources") => self.http_terraria_sources(),
            ("GET", "/api/engine/terraria/worlds") => self.http_terraria_worlds(),
            ("GET", "/api/engine/tmodloader/sources") => self.http_tmodloader_sources(),
            ("GET", "/api/engine/tmodloader/worlds") => self.http_tmodloader_worlds(),
            ("GET", "/api/engine/agent/status") => self.http_agent_status(),
            ("POST", "/api/engine/agent/pair") => self.http_agent_pair(body_bytes),
            ("POST", "/api/engine/agent/unpair") => self.http_agent_unpair(),
            ("POST", "/api/engine/agent/config") => self.http_agent_config(body_bytes),
            ("POST", "/api/engine/agent/approve") => self.http_agent_approve(body_bytes),
            ("GET", "/api/engine/servers") => self.http_servers_list(),
            ("POST", "/api/engine/servers") => self.http_servers_create(body_bytes),
            (m, p) if p.starts_with("/api/engine/servers/") => {
                self.http_servers_dispatch(m, &p["/api/engine/servers/".len()..], body_bytes)
            }
            _ => (
                404,
                "application/json; charset=utf-8",
                b"{\"error\":\"not_found\"}".to_vec(),
            ),
        }
    }

    fn read_terraria_password(&self, slug: &str) -> Option<String> {
        let key = terraria_password_vault_key(slug);
        self.agent_state
            .lock()
            .ok()
            .and_then(|g| g.vault().ok())
            .and_then(|v| v.get_secret(&key).ok().flatten())
            .map(|s| s.expose_secret().to_owned())
            .filter(|s| !s.is_empty())
    }

    fn has_terraria_password(&self, slug: &str) -> bool {
        self.read_terraria_password(slug).is_some()
    }

    fn configure_engine_for_record(&self, rec: &ManagedServerRecord) -> Result<(), String> {
        let needs_reconfigure =
            {
                let inner = self.inner.lock().map_err(|_| "mutex poisoned".to_owned())?;
                let same_profile = inner.active_profile_id == rec.game_profile_id;
                let same_port =
                    inner.lifecycle.target_table().targets().iter().any(|t| {
                        t.mapping_key() == "game" && t.local_addr().port() == rec.local_port
                    });
                !(same_profile && same_port)
            };
        if needs_reconfigure {
            let resp = self.configure_mappings(ConfigureMappingsRequest {
                profile_id: rec.game_profile_id.clone(),
                mappings: vec![MappingTargetInputDto {
                    mapping_key: "game".to_owned(),
                    local_host: "127.0.0.1".to_owned(),
                    local_port: rec.local_port,
                    enabled: true,
                    confirm_non_loopback: false,
                }],
            })?;
            if !resp.ok {
                return Err(format!(
                    "failed to configure engine mappings: {:?}",
                    resp.validation_errors
                ));
            }
        }
        Ok(())
    }

    /// Return `true` if `slug` corresponds to a Terraria or tModLoader managed server (`ADR-025`, `ADR-026`).
    pub fn is_terraria_server(&self, slug: &str) -> bool {
        if let Ok(reg) = self.server_registry.lock() {
            if reg.record(slug).is_some() {
                return reg.is_terraria(slug);
            }
        }
        slug == gtt_engine::TERRARIA_PROFILE_ID || slug == gtt_engine::TMODLOADER_PROFILE_ID
    }

    /// Poll managed server & overlay counters for the background idle-shutdown worker.
    pub fn poll_for_idle_check(&self) -> Option<(gtt_engine::ManagedServerState, u32, u32)> {
        let slug = self.active_server_slug();
        let registry_runtime = self
            .server_registry
            .lock()
            .ok()
            .and_then(|mut reg| reg.poll_runtime_state(&slug));

        let mut inner = self.inner.lock().ok()?;
        let seen = inner.lifecycle.poll_overlay_players_seen();
        if let Some((state, confirmed)) = registry_runtime {
            return Some((state, confirmed, seen.tcp_flows));
        }
        let _ = inner.lifecycle.poll_managed_server();
        let snap = inner.lifecycle.get_status();
        Some((
            snap.managed_server.state,
            snap.confirmed_presence.confirmed_players,
            seen.tcp_flows,
        ))
    }

    /// Snapshot runtime and validated overlay state for outbound host-agent heartbeats (`INV-1`).
    #[allow(clippy::type_complexity)]
    pub fn snapshot_for_heartbeat(
        &self,
    ) -> Result<
        (
            gtt_engine::ManagedServerState,
            SessionConnectivityMode,
            Option<String>,
            Option<String>,
            Option<u16>,
            u32,
        ),
        String,
    > {
        let slug = self.active_server_slug();
        let registry_runtime = self
            .server_registry
            .lock()
            .ok()
            .and_then(|mut reg| reg.poll_runtime_state(&slug));

        let inner = self.inner.lock().map_err(|_| "mutex poisoned".to_owned())?;
        let snap = inner.lifecycle.get_status();
        let mode = inner.lifecycle.connectivity_mode();
        let (overlay_host, dns_name, port) = match mode {
            SessionConnectivityMode::TailscaleNodeShare => {
                let ep = inner.lifecycle.tailscale_share_endpoints().first();
                (
                    ep.map(|e| e.tailscale_ipv4.to_string()),
                    ep.and_then(|e| e.dns_name.clone()),
                    ep.map(|e| e.public_port),
                )
            }
            SessionConnectivityMode::RadminVpnAssisted => {
                let ep = inner.lifecycle.radmin_share_endpoints().first();
                (
                    ep.map(|e| e.radmin_ipv4.to_string()),
                    None,
                    ep.map(|e| e.public_port),
                )
            }
            SessionConnectivityMode::GttRelay => (None, None, None),
        };
        let (srv_state, players) = if let Some((st, confirmed)) = registry_runtime {
            (st, confirmed.max(snap.players_seen.distinct_sources))
        } else {
            let p = if snap.confirmed_presence.enabled {
                snap.confirmed_presence.confirmed_players
            } else {
                snap.players_seen.distinct_sources
            };
            (snap.managed_server.state, p)
        };
        Ok((srv_state, mode, overlay_host, dns_name, port, players))
    }

    /// Start both the managed server (`slug`) and the preferred overlay forwarder (`ADR-024`, `ADR-025`).
    pub fn start_server_and_overlay(&self, slug: &str, transport_pref: &str) -> Result<(), String> {
        if !gtt_engine::is_valid_server_slug(slug) {
            return Err("invalid server slug".to_owned());
        }
        let registry_record = self
            .server_registry
            .lock()
            .map_err(|_| "mutex poisoned".to_owned())?
            .record(slug);

        let (java_major, tailscale_port, radmin_port) = if let Some(ref rec) = registry_record {
            self.configure_engine_for_record(rec)?;
            let pw = if rec.game_profile_id == gtt_engine::TERRARIA_PROFILE_ID {
                self.read_terraria_password(slug)
            } else {
                None
            };
            {
                let mut reg = self
                    .server_registry
                    .lock()
                    .map_err(|_| "mutex poisoned".to_owned())?;
                let already_running = reg
                    .get_server(slug)
                    .map(|d| d.summary.running)
                    .unwrap_or(false);
                if !already_running {
                    let _ = reg.start_server_with_password(slug, pw)?;
                }
            }
            if let Ok(mut guard) = self.agent_state.lock() {
                guard.config.server_slug = slug.to_owned();
                guard.config.tailscale_port = rec.tailscale_port;
                guard.config.radmin_port = rec.radmin_port;
                guard.config.server_version = rec.mc_version.clone();
                let _ = guard.config.save(&guard.data_root);
            }
            (rec.required_java_major, rec.tailscale_port, rec.radmin_port)
        } else {
            self.agent_state
                .lock()
                .map(|g| {
                    (
                        g.config.required_java_major,
                        g.config.tailscale_port,
                        g.config.radmin_port,
                    )
                })
                .unwrap_or((25, 25565, 25566))
        };

        {
            let mut inner = self.inner.lock().map_err(|_| "mutex poisoned".to_owned())?;
            if registry_record.is_none() {
                let already_running = inner
                    .lifecycle
                    .server_supervisor()
                    .is_some_and(gtt_engine::ManagedServerSupervisor::has_running_process);
                if !already_running {
                    let launch = gtt_engine::ServerLaunchSpec::detect_system_java(java_major)
                        .map_err(|e| format!("Java runtime validation failed: {e}"))?;
                    let _ = inner
                        .lifecycle
                        .start_managed_server(slug, launch)
                        .map_err(|e| format!("failed to start server: {e}"))?;
                }
            }
            if (transport_pref == "radmin" || transport_pref == "both")
                && !inner.lifecycle.is_radmin_forwarder_active()
            {
                let detector = gtt_engine::WindowsRadminDetector;
                let _ = inner
                    .lifecycle
                    .start_via_radmin_with_bind_mode(
                        &detector,
                        gtt_engine::RadminBindMode::OverlayInterfaceWithPort {
                            bind_port: radmin_port,
                        },
                    )
                    .map_err(|e| e.to_string())?;
            }
            if (transport_pref == "tailscale" || transport_pref == "both")
                && !inner.lifecycle.is_tailscale_forwarder_active()
            {
                let detector = gtt_engine::CliTailscaleDetector::new();
                let _ = inner
                    .lifecycle
                    .start_via_tailscale_with_bind_mode(
                        &detector,
                        gtt_engine::TailscaleBindMode::TailscaleInterfacePort(tailscale_port),
                    )
                    .map_err(|e| e.to_string())?;
            }
        }
        Ok(())
    }

    /// Stop the active overlay forwarder and gracefully stop the managed server.
    pub fn stop_overlay_and_server(&self, reason: &str) -> Result<(), String> {
        let slug = self.active_server_slug();
        if let Ok(mut reg) = self.server_registry.lock() {
            if reg.record(&slug).is_some() {
                let _ = reg.stop_server(&slug);
            }
        }
        let mut inner = self.inner.lock().map_err(|_| "mutex poisoned".to_owned())?;
        let _ = inner.lifecycle.stop_managed_server(Duration::from_secs(10));
        let _ = inner.lifecycle.stop_tailscale_forwarder();
        let _ = inner.lifecycle.stop_radmin_forwarder();
        if inner.lifecycle.get_status().tunnel_state == EngineSessionState::Active {
            let _ = inner.lifecycle.stop(reason);
        }
        Ok(())
    }

    /// Create a local world backup for a remote `create_backup` operator command (`SRV-008`).
    /// Returns a safe summary (`backup_id`), never a local host filesystem path (`INV-1`).
    pub fn create_operator_backup(&self, slug: &str) -> Result<String, String> {
        if !gtt_engine::is_valid_server_slug(slug) {
            return Err("invalid server slug".to_owned());
        }
        if let Ok(mut reg) = self.server_registry.lock() {
            if reg.record(slug).is_some() {
                let backup_id = reg.create_backup(slug, None)?;
                return Ok(format!("World backup {backup_id} created"));
            }
        }
        let resp = self.backup_managed_world(BackupWorldRequestDto {
            profile_id: Some(slug.to_owned()),
            backup_id: None,
        })?;
        Ok(resp
            .message
            .unwrap_or_else(|| "world backup created".to_owned()))
    }

    /// Read all allow-listed Terraria `serverconfig.txt` values for a remote `fetch_settings`
    /// operator command (`ADR-025`). Never includes password or local filesystem paths.
    pub fn read_terraria_settings_for_operator(
        &self,
        slug: &str,
    ) -> Result<gtt_protocol::TerrariaOperatorSettingsPatch, String> {
        if !gtt_engine::is_valid_server_slug(slug) {
            return Err("invalid server slug".to_owned());
        }
        let settings = {
            let from_reg = self
                .server_registry
                .lock()
                .ok()
                .and_then(|reg| reg.record(slug).map(|_| reg.get_terraria_settings(slug)));
            match from_reg {
                Some(res) => res?,
                None => {
                    let inner = self.inner.lock().map_err(|_| "mutex poisoned".to_owned())?;
                    let sup = inner
                        .lifecycle
                        .server_supervisor()
                        .ok_or_else(|| "server supervisor unavailable".to_owned())?;
                    let dir = sup
                        .server_dir_for_slug(slug)
                        .map_err(|_| "invalid server slug".to_owned())?;
                    gtt_engine::read_terraria_settings(&dir.join("serverconfig.txt"))
                        .map_err(|e| e.to_string())?
                }
            }
        };
        Ok(gtt_protocol::TerrariaOperatorSettingsPatch {
            world_name: Some(settings.world_name),
            world_size: Some(settings.world_size),
            difficulty: Some(settings.difficulty),
            max_players: Some(settings.max_players),
            motd: Some(settings.motd),
            seed: Some(settings.seed),
            secure: Some(settings.secure),
            language: Some(settings.language),
            npc_stream: Some(settings.npc_stream),
            slow_liquids: Some(settings.slow_liquids),
        })
    }

    /// Apply a strictly allow-listed `TerrariaOperatorSettingsPatch` to `serverconfig.txt`
    /// (`ADR-025`, `GAME-008`, `SRV-004`).
    pub fn patch_terraria_settings_for_operator(
        &self,
        slug: &str,
        patch: &gtt_protocol::TerrariaOperatorSettingsPatch,
    ) -> Result<String, String> {
        if !gtt_engine::is_valid_server_slug(slug) {
            return Err("invalid server slug".to_owned());
        }
        patch.validate().map_err(|e| e.to_string())?;

        let mut map = BTreeMap::new();
        if let Some(ref v) = patch.world_name {
            map.insert("worldname".to_owned(), v.clone());
        }
        if let Some(ref v) = patch.world_size {
            map.insert("autocreate".to_owned(), v.clone());
        }
        if let Some(ref v) = patch.difficulty {
            map.insert("difficulty".to_owned(), v.clone());
        }
        if let Some(v) = patch.max_players {
            map.insert("maxplayers".to_owned(), v.to_string());
        }
        if let Some(ref v) = patch.motd {
            map.insert("motd".to_owned(), v.clone());
        }
        if let Some(ref v) = patch.seed {
            map.insert("seed".to_owned(), v.clone());
        }
        if let Some(v) = patch.secure {
            map.insert("secure".to_owned(), if v { "1" } else { "0" }.to_owned());
        }
        if let Some(ref v) = patch.language {
            map.insert("language".to_owned(), v.clone());
        }
        if let Some(v) = patch.npc_stream {
            map.insert("npcstream".to_owned(), v.to_string());
        }
        if let Some(v) = patch.slow_liquids {
            map.insert(
                "slowliquids".to_owned(),
                if v { "1" } else { "0" }.to_owned(),
            );
        }

        let count = map.len();
        let settings = {
            let from_reg = self.server_registry.lock().ok().and_then(|reg| {
                reg.record(slug)
                    .map(|_| reg.patch_terraria_settings(slug, &map))
            });
            match from_reg {
                Some(res) => res?,
                None => {
                    let inner = self.inner.lock().map_err(|_| "mutex poisoned".to_owned())?;
                    let sup = inner
                        .lifecycle
                        .server_supervisor()
                        .ok_or_else(|| "server supervisor unavailable".to_owned())?;
                    let dir = sup
                        .server_dir_for_slug(slug)
                        .map_err(|_| "invalid server slug".to_owned())?;
                    let worlds_dir = dir.join("worlds");
                    let _ = std::fs::create_dir_all(&worlds_dir);
                    gtt_engine::patch_terraria_settings(
                        &dir.join("serverconfig.txt"),
                        &map,
                        &worlds_dir,
                    )
                    .map_err(|e| e.to_string())?
                }
            }
        };
        if let Ok(mut guard) = self.agent_state.lock() {
            guard.config.max_players = settings.max_players;
            let _ = guard.config.save(&guard.data_root);
        }
        Ok(format!("updated {count} allow-listed Terraria setting(s)"))
    }

    /// Read all 27 allow-listed `server.properties` values for a remote `fetch_settings` command.
    pub fn read_server_properties_for_operator(
        &self,
        slug: &str,
    ) -> Result<gtt_protocol::OperatorSettingsPatch, String> {
        if !gtt_engine::is_valid_server_slug(slug) {
            return Err("invalid server slug".to_owned());
        }
        let settings = {
            let inner = self.inner.lock().map_err(|_| "mutex poisoned".to_owned())?;
            let sup = inner
                .lifecycle
                .server_supervisor()
                .ok_or_else(|| "server supervisor unavailable".to_owned())?;
            let dir = sup
                .server_dir_for_slug(slug)
                .map_err(|_| "invalid server slug".to_owned())?;
            gtt_engine::read_minecraft_settings(&dir.join("server.properties"))
                .map_err(|e| e.to_string())?
        };
        Ok(gtt_protocol::OperatorSettingsPatch {
            motd: Some(settings.motd),
            max_players: Some(settings.max_players),
            difficulty: Some(settings.difficulty),
            gamemode: Some(settings.gamemode),
            hardcore: Some(settings.hardcore),
            force_gamemode: Some(settings.force_gamemode),
            pvp: Some(settings.pvp),
            allow_flight: Some(settings.allow_flight),
            enable_command_block: Some(settings.enable_command_block),
            spawn_protection: Some(settings.spawn_protection),
            level_seed: Some(settings.level_seed),
            level_type: Some(settings.level_type),
            generate_structures: Some(settings.generate_structures),
            allow_nether: Some(settings.allow_nether),
            spawn_animals: Some(settings.spawn_animals),
            spawn_monsters: Some(settings.spawn_monsters),
            spawn_npcs: Some(settings.spawn_npcs),
            view_distance: Some(settings.view_distance),
            simulation_distance: Some(settings.simulation_distance),
            entity_broadcast_range_percentage: Some(settings.entity_broadcast_range_percentage),
            player_idle_timeout: Some(settings.player_idle_timeout),
            white_list: Some(settings.white_list),
            enforce_whitelist: Some(settings.enforce_whitelist),
            online_mode: Some(settings.online_mode),
            require_resource_pack: Some(settings.require_resource_pack),
            resource_pack: Some(settings.resource_pack),
            resource_pack_sha1: Some(settings.resource_pack_sha1),
        })
    }

    /// Apply a strictly allow-listed `OperatorSettingsPatch` to `server.properties`
    /// (`GAME-008`, `SRV-004`, `SRV-015`).
    pub fn patch_server_properties_for_operator(
        &self,
        slug: &str,
        patch: &gtt_protocol::OperatorSettingsPatch,
    ) -> Result<String, String> {
        if !gtt_engine::is_valid_server_slug(slug) {
            return Err("invalid server slug".to_owned());
        }
        patch.validate().map_err(|e| e.to_string())?;

        let mut map = BTreeMap::new();
        if let Some(ref motd) = patch.motd {
            map.insert("motd".to_owned(), motd.clone());
        }
        if let Some(max_p) = patch.max_players {
            map.insert("max-players".to_owned(), max_p.to_string());
        }
        if let Some(ref diff) = patch.difficulty {
            map.insert("difficulty".to_owned(), diff.clone());
        }
        if let Some(ref mode) = patch.gamemode {
            map.insert("gamemode".to_owned(), mode.clone());
        }
        if let Some(v) = patch.hardcore {
            map.insert("hardcore".to_owned(), v.to_string());
        }
        if let Some(v) = patch.force_gamemode {
            map.insert("force-gamemode".to_owned(), v.to_string());
        }
        if let Some(pvp) = patch.pvp {
            map.insert("pvp".to_owned(), pvp.to_string());
        }
        if let Some(v) = patch.allow_flight {
            map.insert("allow-flight".to_owned(), v.to_string());
        }
        if let Some(v) = patch.enable_command_block {
            map.insert("enable-command-block".to_owned(), v.to_string());
        }
        if let Some(v) = patch.spawn_protection {
            map.insert("spawn-protection".to_owned(), v.to_string());
        }
        if let Some(ref v) = patch.level_seed {
            map.insert("level-seed".to_owned(), v.clone());
        }
        if let Some(ref v) = patch.level_type {
            map.insert("level-type".to_owned(), v.clone());
        }
        if let Some(v) = patch.generate_structures {
            map.insert("generate-structures".to_owned(), v.to_string());
        }
        if let Some(v) = patch.allow_nether {
            map.insert("allow-nether".to_owned(), v.to_string());
        }
        if let Some(v) = patch.spawn_animals {
            map.insert("spawn-animals".to_owned(), v.to_string());
        }
        if let Some(v) = patch.spawn_monsters {
            map.insert("spawn-monsters".to_owned(), v.to_string());
        }
        if let Some(v) = patch.spawn_npcs {
            map.insert("spawn-npcs".to_owned(), v.to_string());
        }
        if let Some(v) = patch.view_distance {
            map.insert("view-distance".to_owned(), v.to_string());
        }
        if let Some(v) = patch.simulation_distance {
            map.insert("simulation-distance".to_owned(), v.to_string());
        }
        if let Some(v) = patch.entity_broadcast_range_percentage {
            map.insert(
                "entity-broadcast-range-percentage".to_owned(),
                v.to_string(),
            );
        }
        if let Some(v) = patch.player_idle_timeout {
            map.insert("player-idle-timeout".to_owned(), v.to_string());
        }
        if let Some(wl) = patch.white_list {
            map.insert("white-list".to_owned(), wl.to_string());
        }
        if let Some(ewl) = patch.enforce_whitelist {
            map.insert("enforce-whitelist".to_owned(), ewl.to_string());
        }
        if let Some(online) = patch.online_mode {
            map.insert("online-mode".to_owned(), online.to_string());
        }
        if let Some(v) = patch.require_resource_pack {
            map.insert("require-resource-pack".to_owned(), v.to_string());
        }
        if let Some(ref v) = patch.resource_pack {
            map.insert("resource-pack".to_owned(), v.clone());
        }
        if let Some(ref v) = patch.resource_pack_sha1 {
            map.insert("resource-pack-sha1".to_owned(), v.clone());
        }
        let count = map.len();
        let settings = {
            let inner = self.inner.lock().map_err(|_| "mutex poisoned".to_owned())?;
            let sup = inner
                .lifecycle
                .server_supervisor()
                .ok_or_else(|| "server supervisor unavailable".to_owned())?;
            let dir = sup
                .server_dir_for_slug(slug)
                .map_err(|_| "invalid server slug".to_owned())?;
            let _ = std::fs::create_dir_all(&dir);
            gtt_engine::patch_minecraft_settings(&dir.join("server.properties"), &map)
                .map_err(|e| e.to_string())?
        };
        if let Ok(mut guard) = self.agent_state.lock() {
            guard.config.max_players = settings.max_players;
            let _ = guard.config.save(&guard.data_root);
        }
        Ok(format!("updated {count} allow-listed setting(s)"))
    }

    /// Execute a validated `whitelist add|remove <username>` against the running server console.
    pub fn run_whitelist_command(&self, add: bool, username: &str) -> Result<String, String> {
        if !gtt_protocol::is_valid_minecraft_username(username) {
            return Err("invalid Minecraft username".to_owned());
        }
        let action = if add { "add" } else { "remove" };
        let cmd = format!("whitelist {action} {username}");
        let preferred = self.active_server_slug();
        if let Ok(mut reg) = self.server_registry.lock() {
            if let Some(slug) = reg.resolve_console_slug(&preferred) {
                if !reg.is_terraria(&slug) {
                    reg.send_console(&slug, &cmd)?;
                    return Ok(format!("sent {cmd}"));
                }
            }
        }
        let mut inner = self.inner.lock().map_err(|_| "mutex poisoned".to_owned())?;
        let sup = inner
            .lifecycle
            .server_supervisor_mut()
            .ok_or_else(|| "server supervisor unavailable".to_owned())?;
        if !sup.has_running_process() {
            return Err("server_not_running".to_owned());
        }
        sup.send_console_command(&cmd).map_err(|e| e.to_string())?;
        Ok(format!("sent {cmd}"))
    }

    /// Return up to `max_lines` (capped at `MAX_REMOTE_LOG_LINES`) IP-redacted recent log lines.
    pub fn recent_redacted_logs(&self, max_lines: usize) -> Vec<String> {
        let cap = max_lines.clamp(1, gtt_protocol::MAX_REMOTE_LOG_LINES);
        let slug = self.active_server_slug();
        let raw_lines = if let Ok(mut reg) = self.server_registry.lock() {
            if reg.record(&slug).is_some() {
                reg.get_logs(&slug, cap).unwrap_or_default()
            } else {
                drop(reg);
                let Ok(mut inner) = self.inner.lock() else {
                    return Vec::new();
                };
                let _ = inner.lifecycle.poll_managed_server();
                inner
                    .lifecycle
                    .server_supervisor()
                    .map(|s| s.recent_log_lines(cap))
                    .unwrap_or_default()
            }
        } else {
            return Vec::new();
        };
        raw_lines
            .into_iter()
            .map(|line| {
                line.chars()
                    .filter(|c| *c != '\r' && *c != '\n')
                    .take(gtt_protocol::MAX_REMOTE_LOG_LINE_LEN)
                    .collect()
            })
            .collect()
    }

    fn json_ok(val: serde_json::Value) -> (u16, &'static str, Vec<u8>) {
        match serde_json::to_vec(&val) {
            Ok(b) => (200, "application/json; charset=utf-8", b),
            Err(e) => Self::json_err(500, &e.to_string()),
        }
    }

    fn json_err(status: u16, msg: &str) -> (u16, &'static str, Vec<u8>) {
        let body = serde_json::to_vec(&serde_json::json!({ "error": msg }))
            .unwrap_or_else(|_| b"{\"error\":\"internal\"}".to_vec());
        (status, "application/json; charset=utf-8", body)
    }

    fn http_tailscale_status(&self) -> (u16, &'static str, Vec<u8>) {
        let (token_configured, listen_port, active_slug) = self
            .agent_state
            .lock()
            .map(|g| {
                (
                    g.has_tailscale_token(),
                    g.config.tailscale_port,
                    g.config.server_slug.clone(),
                )
            })
            .unwrap_or_else(|_| (false, 25565, "minecraft-java".to_owned()));
        let game_label = if self.is_terraria_server(&active_slug) {
            "Terraria"
        } else {
            "Minecraft: Java Edition"
        };
        let security_note = gtt_engine::tailscale_security_note_for_port(game_label, listen_port);
        let detector = gtt_engine::CliTailscaleDetector::new();
        let (res, forwarder_active, active_endpoints) = match self.inner.lock() {
            Ok(mut inner) => {
                let det = inner
                    .lifecycle
                    .detect_tailscale(&detector)
                    .map_err(|e| e.to_string());
                let active = inner.lifecycle.is_tailscale_forwarder_active();
                let eps: Vec<_> = inner
                    .lifecycle
                    .tailscale_share_endpoints()
                    .iter()
                    .map(|e| {
                        serde_json::json!({
                            "mapping_key": e.mapping_key,
                            "address": e.display_tailscale_ip_address(),
                            "magic_dns": e.display_magic_dns_address(),
                            "port": e.public_port,
                        })
                    })
                    .collect();
                (det, active, eps)
            }
            Err(_) => (Err("mutex poisoned".to_owned()), false, Vec::new()),
        };
        match res {
            Ok(st) => {
                let acl_snippet = st
                    .tailscale_ipv4
                    .map(|ip| gtt_engine::generate_shared_acl_snippet(ip, &[listen_port]));
                Self::json_ok(serde_json::json!({
                    "backend_state": st.backend_state.as_str(),
                    "online": st.online,
                    "node_id": st.node_id,
                    "tailscale_ipv4": st.tailscale_ipv4.map(|ip| ip.to_string()),
                    "dns_name": st.dns_name,
                    "host_name": st.host_name,
                    "listen_port": listen_port,
                    "forwarder_active": forwarder_active,
                    "active_endpoints": active_endpoints,
                    "share_admin_url": st.share_admin_url,
                    "security_note": security_note,
                    "api_token_configured": token_configured,
                    "acl_snippet": acl_snippet,
                }))
            }
            Err(err) => Self::json_ok(serde_json::json!({
                "backend_state": "Unavailable",
                "online": false,
                "error": err,
                "listen_port": listen_port,
                "forwarder_active": forwarder_active,
                "active_endpoints": active_endpoints,
                "share_admin_url": gtt_engine::TAILSCALE_ADMIN_MACHINES_URL,
                "security_note": security_note,
                "api_token_configured": token_configured,
            })),
        }
    }

    fn http_tailscale_save_config(&self, body: &[u8]) -> (u16, &'static str, Vec<u8>) {
        #[derive(Deserialize)]
        struct Req {
            port: u16,
        }
        let Ok(req) = serde_json::from_slice::<Req>(body) else {
            return Self::json_err(400, "port (1024-65535) required");
        };
        let port = match validate_overlay_port(req.port) {
            Ok(p) => p,
            Err(msg) => return Self::json_err(400, msg),
        };
        let Ok(mut guard) = self.agent_state.lock() else {
            return Self::json_err(500, "mutex poisoned");
        };
        guard.config.tailscale_port = port;
        if let Err(e) = guard.config.save(&guard.data_root) {
            return Self::json_err(500, &e);
        }
        Self::json_ok(serde_json::json!({ "ok": true, "listen_port": port }))
    }

    fn http_tailscale_save_token(&self, body: &[u8]) -> (u16, &'static str, Vec<u8>) {
        #[derive(Deserialize)]
        struct Req {
            api_token: String,
        }
        let Ok(req) = serde_json::from_slice::<Req>(body) else {
            return Self::json_err(400, "api_token required");
        };
        let trimmed = req.api_token.trim();
        if trimmed.is_empty()
            || trimmed.len() > 256
            || !trimmed.bytes().all(|b| b.is_ascii_graphic())
        {
            return Self::json_err(400, "api_token must be 1-256 visible ASCII characters");
        }
        let Ok(guard) = self.agent_state.lock() else {
            return Self::json_err(500, "mutex poisoned");
        };
        let Ok(vault) = guard.vault() else {
            return Self::json_err(500, "failed to open encrypted vault");
        };
        if let Err(e) = vault.set_secret(VAULT_KEY_TAILSCALE_TOKEN, &SecretString::new(trimmed)) {
            return Self::json_err(500, &e.to_string());
        }
        Self::json_ok(serde_json::json!({ "ok": true, "api_token_configured": true }))
    }

    fn http_tailscale_delete_token(&self) -> (u16, &'static str, Vec<u8>) {
        let Ok(guard) = self.agent_state.lock() else {
            return Self::json_err(500, "mutex poisoned");
        };
        if let Ok(vault) = guard.vault() {
            let _ = vault.delete_secret(VAULT_KEY_TAILSCALE_TOKEN);
        }
        Self::json_ok(serde_json::json!({ "ok": true, "api_token_configured": false }))
    }

    fn http_tailscale_start(&self, body: &[u8]) -> (u16, &'static str, Vec<u8>) {
        #[derive(Deserialize, Default)]
        struct Req {
            port: Option<u16>,
        }
        let req: Req = serde_json::from_slice(body).unwrap_or_default();
        let port = if let Some(p) = req.port {
            let valid = match validate_overlay_port(p) {
                Ok(v) => v,
                Err(msg) => return Self::json_err(400, msg),
            };
            if let Ok(mut guard) = self.agent_state.lock() {
                guard.config.tailscale_port = valid;
                let _ = guard.config.save(&guard.data_root);
            }
            valid
        } else {
            self.agent_state
                .lock()
                .map(|g| g.config.tailscale_port)
                .unwrap_or(25565)
        };
        let detector = gtt_engine::CliTailscaleDetector::new();
        let Ok(mut inner) = self.inner.lock() else {
            return Self::json_err(500, "mutex poisoned");
        };
        match inner.lifecycle.start_via_tailscale_with_bind_mode(
            &detector,
            gtt_engine::TailscaleBindMode::TailscaleInterfacePort(port),
        ) {
            Ok(eps) => {
                let list: Vec<_> = eps
                    .iter()
                    .map(|e| {
                        serde_json::json!({
                            "mapping_key": e.mapping_key,
                            "address": e.display_tailscale_ip_address(),
                            "magic_dns": e.display_magic_dns_address(),
                            "port": e.public_port,
                        })
                    })
                    .collect();
                Self::json_ok(serde_json::json!({
                    "ok": true,
                    "listen_port": port,
                    "endpoints": list,
                }))
            }
            Err(e) => Self::json_err(400, &e.to_string()),
        }
    }

    fn http_tailscale_stop(&self) -> (u16, &'static str, Vec<u8>) {
        let Ok(mut inner) = self.inner.lock() else {
            return Self::json_err(500, "mutex poisoned");
        };
        let stopped = inner.lifecycle.stop_tailscale_forwarder();
        Self::json_ok(serde_json::json!({ "ok": true, "stopped": stopped }))
    }

    fn http_tailscale_create_invite(&self, body: &[u8]) -> (u16, &'static str, Vec<u8>) {
        #[derive(Deserialize, Default)]
        struct Req {
            #[serde(default)]
            multi_use: bool,
            email: Option<String>,
        }
        let req: Req = serde_json::from_slice(body).unwrap_or_default();
        let token = self
            .agent_state
            .lock()
            .ok()
            .and_then(|g| g.vault().ok())
            .and_then(|v| v.get_secret(VAULT_KEY_TAILSCALE_TOKEN).ok().flatten());
        let Some(token) = token else {
            return Self::json_err(400, "no Tailscale API token saved in encrypted vault");
        };
        let status = match gtt_engine::TailscaleDetector::query_status(
            &gtt_engine::CliTailscaleDetector::new(),
        ) {
            Ok(s) => s,
            Err(e) => return Self::json_err(400, &e.to_string()),
        };
        let Some(node_id) = status.node_id else {
            return Self::json_err(400, "Tailscale Self.ID unavailable; check Tailscale status");
        };
        let Ok(mut client) = gtt_engine::TailscaleApiClient::new(
            gtt_engine::ProcessHttpsTransport::new(),
            token.expose_secret(),
        ) else {
            return Self::json_err(400, "invalid Tailscale API token");
        };
        match client.create_device_invite(&node_id, req.multi_use, req.email.as_deref()) {
            Ok(inv) => Self::json_ok(serde_json::json!({
                "ok": true,
                "invite": inv,
                "note": "allowExitNode is enforced false. Already-accepted peers must be unshared in Tailscale Admin Console."
            })),
            Err(e) => Self::json_err(400, &e.to_string()),
        }
    }

    fn http_tailscale_delete_invite(&self, body: &[u8]) -> (u16, &'static str, Vec<u8>) {
        #[derive(Deserialize)]
        struct Req {
            invite_id: String,
        }
        let Ok(req) = serde_json::from_slice::<Req>(body) else {
            return Self::json_err(400, "invite_id required");
        };
        let token = self
            .agent_state
            .lock()
            .ok()
            .and_then(|g| g.vault().ok())
            .and_then(|v| v.get_secret(VAULT_KEY_TAILSCALE_TOKEN).ok().flatten());
        let Some(token) = token else {
            return Self::json_err(400, "no Tailscale API token saved");
        };
        let Ok(mut client) = gtt_engine::TailscaleApiClient::new(
            gtt_engine::ProcessHttpsTransport::new(),
            token.expose_secret(),
        ) else {
            return Self::json_err(400, "invalid Tailscale API token");
        };
        match client.delete_open_device_invite(&req.invite_id) {
            Ok(()) => Self::json_ok(serde_json::json!({ "ok": true })),
            Err(e) => Self::json_err(400, &e.to_string()),
        }
    }

    fn http_radmin_status(&self) -> (u16, &'static str, Vec<u8>) {
        let (network_name, password_configured, listen_port) = self
            .agent_state
            .lock()
            .map(|g| {
                (
                    g.config.radmin_network_name.clone(),
                    g.has_radmin_password(),
                    g.config.radmin_port,
                )
            })
            .unwrap_or((None, false, 25566));
        let (forwarder_active, active_endpoints) = self
            .inner
            .lock()
            .map(|inner| {
                let active = inner.lifecycle.is_radmin_forwarder_active();
                let eps: Vec<_> = inner
                    .lifecycle
                    .radmin_share_endpoints()
                    .iter()
                    .map(|e| {
                        serde_json::json!({
                            "mapping_key": e.mapping_key,
                            "address": format!("{}:{}", e.radmin_ipv4, e.public_port),
                            "port": e.public_port,
                        })
                    })
                    .collect();
                (active, eps)
            })
            .unwrap_or((false, Vec::new()));
        let detector = gtt_engine::WindowsRadminDetector;
        match gtt_engine::RadminDetector::query_status(&detector) {
            Ok(st) => Self::json_ok(serde_json::json!({
                "supported_os": cfg!(windows),
                "adapter_present": st.adapter_present,
                "adapter_name": st.adapter_name,
                "radmin_ipv4": st.radmin_ipv4.map(|ip| ip.to_string()),
                "listen_port": listen_port,
                "forwarder_active": forwarder_active,
                "active_endpoints": active_endpoints,
                "network_name": network_name,
                "password_configured": password_configured,
                "security_note": st.security_note,
            })),
            Err(err) => Self::json_ok(serde_json::json!({
                "supported_os": cfg!(windows),
                "adapter_present": false,
                "error": err.to_string(),
                "listen_port": listen_port,
                "forwarder_active": forwarder_active,
                "active_endpoints": active_endpoints,
                "network_name": network_name,
                "password_configured": password_configured,
                "security_note": gtt_engine::RADMIN_FLAT_LAN_SECURITY_NOTE,
            })),
        }
    }

    fn http_radmin_save_config(&self, body: &[u8]) -> (u16, &'static str, Vec<u8>) {
        #[derive(Deserialize)]
        struct Req {
            network_name: Option<String>,
            password: Option<String>,
            port: Option<u16>,
        }
        let Ok(req) = serde_json::from_slice::<Req>(body) else {
            return Self::json_err(400, "invalid Radmin config JSON");
        };
        if let Some(ref name) = req.network_name {
            if !name.trim().is_empty() && !gtt_protocol::is_valid_panel_label(name) {
                return Self::json_err(400, "network_name must be 1-64 non-control characters");
            }
        }
        let validated_port = match req.port {
            Some(p) => match validate_overlay_port(p) {
                Ok(v) => Some(v),
                Err(msg) => return Self::json_err(400, msg),
            },
            None => None,
        };
        let Ok(mut guard) = self.agent_state.lock() else {
            return Self::json_err(500, "mutex poisoned");
        };
        if let Some(name) = req.network_name {
            let trimmed = name.trim().to_owned();
            guard.config.radmin_network_name = if trimmed.is_empty() {
                None
            } else {
                Some(trimmed)
            };
        }
        if let Some(p) = validated_port {
            guard.config.radmin_port = p;
        }
        if let Err(e) = guard.config.save(&guard.data_root) {
            return Self::json_err(500, &e);
        }
        if let Some(pw) = req.password {
            if let Ok(vault) = guard.vault() {
                if pw.is_empty() {
                    let _ = vault.delete_secret(VAULT_KEY_RADMIN_PASSWORD);
                } else {
                    let _ = vault.set_secret(VAULT_KEY_RADMIN_PASSWORD, &SecretString::new(pw));
                }
            }
        }
        Self::json_ok(serde_json::json!({
            "ok": true,
            "network_name": guard.config.radmin_network_name,
            "listen_port": guard.config.radmin_port,
            "password_configured": guard.has_radmin_password(),
        }))
    }

    fn http_radmin_reveal_password(&self) -> (u16, &'static str, Vec<u8>) {
        let pw = self
            .agent_state
            .lock()
            .ok()
            .and_then(|g| g.vault().ok())
            .and_then(|v| v.get_secret(VAULT_KEY_RADMIN_PASSWORD).ok().flatten());
        match pw {
            Some(s) => Self::json_ok(serde_json::json!({ "password": s.expose_secret() })),
            None => Self::json_err(404, "no Radmin password saved in encrypted vault"),
        }
    }

    fn http_radmin_start(&self, body: &[u8]) -> (u16, &'static str, Vec<u8>) {
        #[derive(Deserialize, Default)]
        struct Req {
            port: Option<u16>,
        }
        let req: Req = serde_json::from_slice(body).unwrap_or_default();
        let port = if let Some(p) = req.port {
            let valid = match validate_overlay_port(p) {
                Ok(v) => v,
                Err(msg) => return Self::json_err(400, msg),
            };
            if let Ok(mut guard) = self.agent_state.lock() {
                guard.config.radmin_port = valid;
                let _ = guard.config.save(&guard.data_root);
            }
            valid
        } else {
            self.agent_state
                .lock()
                .map(|g| g.config.radmin_port)
                .unwrap_or(25566)
        };
        let detector = gtt_engine::WindowsRadminDetector;
        let Ok(mut inner) = self.inner.lock() else {
            return Self::json_err(500, "mutex poisoned");
        };
        match inner.lifecycle.start_via_radmin_with_bind_mode(
            &detector,
            gtt_engine::RadminBindMode::OverlayInterfaceWithPort { bind_port: port },
        ) {
            Ok(eps) => {
                let list: Vec<_> = eps
                    .iter()
                    .map(|e| {
                        serde_json::json!({
                            "mapping_key": e.mapping_key,
                            "address": format!("{}:{}", e.radmin_ipv4, e.public_port),
                            "port": e.public_port,
                        })
                    })
                    .collect();
                Self::json_ok(serde_json::json!({
                    "ok": true,
                    "listen_port": port,
                    "endpoints": list,
                }))
            }
            Err(e) => Self::json_err(400, &e.to_string()),
        }
    }

    fn http_radmin_stop(&self) -> (u16, &'static str, Vec<u8>) {
        let Ok(mut inner) = self.inner.lock() else {
            return Self::json_err(500, "mutex poisoned");
        };
        let stopped = inner.lifecycle.stop_radmin_forwarder();
        Self::json_ok(serde_json::json!({ "ok": true, "stopped": stopped }))
    }

    fn active_server_slug(&self) -> String {
        self.agent_state
            .lock()
            .map(|g| g.config.server_slug.clone())
            .unwrap_or_else(|_| "minecraft-java".to_owned())
    }

    fn http_server_get_settings(&self) -> (u16, &'static str, Vec<u8>) {
        let slug = self.active_server_slug();
        let Ok(inner) = self.inner.lock() else {
            return Self::json_err(500, "mutex poisoned");
        };
        let Some(sup) = inner.lifecycle.server_supervisor() else {
            return Self::json_err(500, "server supervisor unavailable");
        };
        let Ok(dir) = sup.server_dir_for_slug(&slug) else {
            return Self::json_err(400, "invalid server slug");
        };
        match gtt_engine::read_minecraft_settings(&dir.join("server.properties")) {
            Ok(settings) => {
                Self::json_ok(serde_json::json!({ "ok": true, "slug": slug, "settings": settings }))
            }
            Err(e) => Self::json_err(400, &e.to_string()),
        }
    }

    fn http_server_patch_settings(&self, body: &[u8]) -> (u16, &'static str, Vec<u8>) {
        let Ok(patch) = serde_json::from_slice::<BTreeMap<String, String>>(body) else {
            return Self::json_err(400, "expected JSON object of string key-value settings");
        };
        let slug = self.active_server_slug();
        let updated = {
            let Ok(inner) = self.inner.lock() else {
                return Self::json_err(500, "mutex poisoned");
            };
            let Some(sup) = inner.lifecycle.server_supervisor() else {
                return Self::json_err(500, "server supervisor unavailable");
            };
            let Ok(dir) = sup.server_dir_for_slug(&slug) else {
                return Self::json_err(400, "invalid server slug");
            };
            let _ = std::fs::create_dir_all(&dir);
            gtt_engine::patch_minecraft_settings(&dir.join("server.properties"), &patch)
        };
        match updated {
            Ok(settings) => {
                if let Ok(mut guard) = self.agent_state.lock() {
                    guard.config.max_players = settings.max_players;
                    let _ = guard.config.save(&guard.data_root);
                }
                Self::json_ok(serde_json::json!({ "ok": true, "settings": settings }))
            }
            Err(e) => Self::json_err(400, &e.to_string()),
        }
    }

    fn http_server_whitelist(&self) -> (u16, &'static str, Vec<u8>) {
        let preferred = self.active_server_slug();
        if let Ok(mut reg) = self.server_registry.lock() {
            if let Some(slug) = reg.resolve_console_slug(&preferred) {
                if let Ok(entries) = reg.get_whitelist(&slug) {
                    return Self::json_ok(serde_json::json!({
                        "ok": true,
                        "slug": slug,
                        "entries": entries
                    }));
                }
            }
        }
        let Ok(inner) = self.inner.lock() else {
            return Self::json_err(500, "mutex poisoned");
        };
        let Some(sup) = inner.lifecycle.server_supervisor() else {
            return Self::json_err(500, "server supervisor unavailable");
        };
        let Ok(dir) = sup.server_dir_for_slug(&preferred) else {
            return Self::json_err(400, "invalid server slug");
        };
        match gtt_engine::read_whitelist(&dir.join("whitelist.json")) {
            Ok(entries) => Self::json_ok(serde_json::json!({ "ok": true, "entries": entries })),
            Err(e) => Self::json_err(400, &e.to_string()),
        }
    }

    fn http_server_logs(&self) -> (u16, &'static str, Vec<u8>) {
        let preferred = self.active_server_slug();
        if let Ok(mut reg) = self.server_registry.lock() {
            if let Some(slug) = reg.resolve_console_slug(&preferred) {
                if let Ok(lines) = reg.get_logs(&slug, 200) {
                    return Self::json_ok(serde_json::json!({
                        "ok": true,
                        "slug": slug,
                        "lines": lines
                    }));
                }
            }
        }
        let Ok(mut inner) = self.inner.lock() else {
            return Self::json_err(500, "mutex poisoned");
        };
        let _ = inner.lifecycle.poll_managed_server();
        let lines = inner
            .lifecycle
            .server_supervisor()
            .map(|s| s.recent_log_lines(200))
            .unwrap_or_default();
        Self::json_ok(serde_json::json!({ "ok": true, "lines": lines }))
    }

    fn http_server_console(&self, body: &[u8]) -> (u16, &'static str, Vec<u8>) {
        #[derive(Deserialize)]
        struct Req {
            command: String,
        }
        let Ok(req) = serde_json::from_slice::<Req>(body) else {
            return Self::json_err(400, "command required");
        };
        let preferred = self.active_server_slug();
        if let Ok(mut reg) = self.server_registry.lock() {
            if let Some(slug) = reg.resolve_console_slug(&preferred) {
                match reg.send_console(&slug, &req.command) {
                    Ok(()) => {
                        return Self::json_ok(serde_json::json!({ "ok": true, "slug": slug }));
                    }
                    Err(e) => {
                        // Fall through to legacy lifecycle supervisor only if it has a running process.
                        let legacy_running = self
                            .inner
                            .lock()
                            .ok()
                            .and_then(|g| {
                                g.lifecycle
                                    .server_supervisor()
                                    .map(gtt_engine::ManagedServerSupervisor::has_running_process)
                            })
                            .unwrap_or(false);
                        if !legacy_running {
                            return Self::json_err(400, &e);
                        }
                    }
                }
            }
        }
        let Ok(mut inner) = self.inner.lock() else {
            return Self::json_err(500, "mutex poisoned");
        };
        let Some(sup) = inner.lifecycle.server_supervisor_mut() else {
            return Self::json_err(500, "server supervisor unavailable");
        };
        match sup.send_console_command(&req.command) {
            Ok(()) => Self::json_ok(serde_json::json!({ "ok": true })),
            Err(e) => Self::json_err(400, &e.to_string()),
        }
    }

    fn http_mojang_versions(&self) -> (u16, &'static str, Vec<u8>) {
        let mut transport = gtt_engine::ProcessHttpsTransport::new();
        let resp = gtt_engine::HttpTransport::send(
            &mut transport,
            &gtt_engine::HttpRequest {
                method: gtt_engine::HttpMethod::Get,
                url: gtt_engine::MOJANG_VERSION_MANIFEST_URL.to_owned(),
                headers: vec![("Accept".to_owned(), "application/json".to_owned())],
                body: None,
                connect_timeout: Duration::from_secs(5),
                request_timeout: Duration::from_secs(15),
                max_response_body_bytes: gtt_engine::MAX_MANIFEST_BYTES,
            },
        );
        let Ok(resp) = resp else {
            return Self::json_err(502, "failed to reach Mojang version manifest");
        };
        if !(200..300).contains(&resp.status) {
            return Self::json_err(502, "Mojang version manifest returned non-200");
        }
        match gtt_engine::parse_release_manifest(&resp.body, 20) {
            Ok(versions) => Self::json_ok(serde_json::json!({ "ok": true, "versions": versions })),
            Err(e) => Self::json_err(502, &e.to_string()),
        }
    }

    fn http_mojang_download(&self, body: &[u8]) -> (u16, &'static str, Vec<u8>) {
        #[derive(Deserialize)]
        struct Req {
            version_id: String,
            version_url: String,
        }
        let Ok(req) = serde_json::from_slice::<Req>(body) else {
            return Self::json_err(400, "version_id and version_url required");
        };
        if !gtt_engine::is_allowed_mojang_url(&req.version_url) {
            return Self::json_err(400, "version_url is not on allow-listed Mojang HTTPS hosts");
        }
        let mut transport = gtt_engine::ProcessHttpsTransport::new();
        let resp = match gtt_engine::HttpTransport::send(
            &mut transport,
            &gtt_engine::HttpRequest {
                method: gtt_engine::HttpMethod::Get,
                url: req.version_url.clone(),
                headers: vec![("Accept".to_owned(), "application/json".to_owned())],
                body: None,
                connect_timeout: Duration::from_secs(5),
                request_timeout: Duration::from_secs(15),
                max_response_body_bytes: gtt_engine::MAX_VERSION_JSON_BYTES,
            },
        ) {
            Ok(r) if (200..300).contains(&r.status) => r,
            _ => return Self::json_err(502, "failed to fetch Mojang version metadata"),
        };
        let artifact = match gtt_engine::parse_version_server_artifact(&resp.body) {
            Ok(a) => a,
            Err(e) => return Self::json_err(400, &e.to_string()),
        };

        let slug = self.active_server_slug();
        let srv_dir = {
            let Ok(inner) = self.inner.lock() else {
                return Self::json_err(500, "mutex poisoned");
            };
            let Some(sup) = inner.lifecycle.server_supervisor() else {
                return Self::json_err(500, "server supervisor unavailable");
            };
            match sup.server_dir_for_slug(&slug) {
                Ok(d) => d,
                Err(e) => return Self::json_err(400, &e.to_string()),
            }
        };
        let _ = std::fs::create_dir_all(&srv_dir);
        let part_path = srv_dir.join("server.jar.part");
        let dest_path = srv_dir.join("server.jar");

        if let Err(e) = gtt_engine::download_https_to_file(
            &artifact.url,
            &part_path,
            gtt_engine::MAX_SERVER_JAR_BYTES,
            Duration::from_secs(180),
        ) {
            return Self::json_err(502, &e.to_string());
        }
        let verified_sha1 = match gtt_engine::verify_and_install_sha1(
            &part_path,
            &dest_path,
            &artifact.sha1,
            Some(artifact.size),
        ) {
            Ok(h) => h,
            Err(e) => return Self::json_err(400, &e.to_string()),
        };

        if let Ok(mut guard) = self.agent_state.lock() {
            guard.config.required_java_major = artifact.java_major_version;
            guard.config.server_version = Some(req.version_id.clone());
            let _ = guard.config.save(&guard.data_root);
        }

        Self::json_ok(serde_json::json!({
            "ok": true,
            "version_id": req.version_id,
            "sha1": verified_sha1,
            "java_major_version": artifact.java_major_version,
            "verification": "Mojang piston-meta HTTPS + SHA-1 verified (ADR-024)"
        }))
    }

    fn http_agent_status(&self) -> (u16, &'static str, Vec<u8>) {
        let Ok(guard) = self.agent_state.lock() else {
            return Self::json_err(500, "mutex poisoned");
        };
        let dto = HostAgentStatusDto {
            paired: guard.config.control_plane_url.is_some() && guard.has_agent_token(),
            connected: guard.connected,
            control_plane_url: guard.config.control_plane_url.clone(),
            host_agent_id: guard.config.host_agent_id.clone(),
            server_id: guard.config.server_id.clone(),
            server_slug: guard.config.server_slug.clone(),
            preferred_transport: guard.config.preferred_transport.clone(),
            idle_shutdown_enabled: guard.config.idle_shutdown_enabled,
            idle_shutdown_minutes: guard.config.idle_shutdown_minutes,
            idle_seconds_remaining: guard.idle_seconds_remaining,
            last_heartbeat_at: guard.last_heartbeat_at.clone(),
            last_error: guard.last_error.clone(),
            pending_approvals: guard.pending_approvals.clone(),
        };
        match serde_json::to_vec(&dto) {
            Ok(b) => (200, "application/json; charset=utf-8", b),
            Err(e) => Self::json_err(500, &e.to_string()),
        }
    }

    fn http_agent_pair(&self, body: &[u8]) -> (u16, &'static str, Vec<u8>) {
        #[derive(Deserialize)]
        struct Req {
            control_plane_url: String,
            agent_token: String,
            host_agent_id: Option<String>,
            server_id: Option<String>,
            server_slug: Option<String>,
            preferred_transport: Option<String>,
        }
        let Ok(req) = serde_json::from_slice::<Req>(body) else {
            return Self::json_err(400, "control_plane_url and agent_token required");
        };
        let url = match validate_control_plane_url(&req.control_plane_url) {
            Ok(u) => u,
            Err(e) => return Self::json_err(400, e),
        };
        let token = req.agent_token.trim();
        if !token.starts_with(HOST_AGENT_TOKEN_PREFIX) || token.len() > 256 {
            return Self::json_err(400, "agent_token must begin with gtt_ha_");
        }
        let validated_slug = if let Some(ref raw) = req.server_slug {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                None
            } else if !gtt_engine::is_valid_server_slug(trimmed) {
                return Self::json_err(400, "server_slug must match ^[a-z][a-z0-9-]{0,31}$");
            } else {
                Some(trimmed.to_owned())
            }
        } else {
            None
        };
        let validated_tr = if let Some(ref raw) = req.preferred_transport {
            let tr = raw.trim();
            if tr.is_empty() {
                None
            } else if tr != "tailscale" && tr != "radmin" && tr != "both" && tr != "relay" {
                return Self::json_err(
                    400,
                    "preferred_transport must be 'tailscale', 'radmin', 'both', or 'relay'",
                );
            } else {
                Some(tr.to_owned())
            }
        } else {
            None
        };
        let Ok(mut guard) = self.agent_state.lock() else {
            return Self::json_err(500, "mutex poisoned");
        };
        let Ok(vault) = guard.vault() else {
            return Self::json_err(500, "failed to open encrypted vault");
        };
        if let Err(e) = vault.set_secret(VAULT_KEY_AGENT_TOKEN, &SecretString::new(token)) {
            return Self::json_err(500, &e.to_string());
        }
        guard.config.control_plane_url = Some(url);
        guard.config.host_agent_id = req.host_agent_id.filter(|s| !s.trim().is_empty());
        guard.config.server_id = req.server_id.filter(|s| !s.trim().is_empty());
        if let Some(slug) = validated_slug {
            guard.config.server_slug = slug;
        }
        if let Some(tr) = validated_tr {
            guard.config.preferred_transport = tr;
        }
        if let Err(e) = guard.config.save(&guard.data_root) {
            return Self::json_err(500, &e);
        }
        guard.last_error = None;
        Self::json_ok(serde_json::json!({ "ok": true, "paired": true }))
    }

    fn http_agent_unpair(&self) -> (u16, &'static str, Vec<u8>) {
        let Ok(mut guard) = self.agent_state.lock() else {
            return Self::json_err(500, "mutex poisoned");
        };
        if let Ok(vault) = guard.vault() {
            let _ = vault.delete_secret(VAULT_KEY_AGENT_TOKEN);
        }
        guard.config.control_plane_url = None;
        guard.config.host_agent_id = None;
        guard.config.server_id = None;
        guard.connected = false;
        guard.pending_approvals.clear();
        let _ = guard.config.save(&guard.data_root);
        Self::json_ok(serde_json::json!({ "ok": true, "paired": false }))
    }

    fn http_agent_config(&self, body: &[u8]) -> (u16, &'static str, Vec<u8>) {
        #[derive(Deserialize)]
        struct Req {
            server_id: Option<String>,
            server_slug: Option<String>,
            preferred_transport: Option<String>,
            idle_shutdown_enabled: Option<bool>,
            idle_shutdown_minutes: Option<u16>,
        }
        let Ok(req) = serde_json::from_slice::<Req>(body) else {
            return Self::json_err(400, "invalid agent config JSON");
        };
        let Ok(mut guard) = self.agent_state.lock() else {
            return Self::json_err(500, "mutex poisoned");
        };
        if let Some(slug) = req.server_slug {
            let trimmed = slug.trim();
            if !trimmed.is_empty() {
                if !gtt_engine::is_valid_server_slug(trimmed) {
                    return Self::json_err(400, "server_slug must match ^[a-z][a-z0-9-]{0,31}$");
                }
                guard.config.server_slug = trimmed.to_owned();
            }
        }
        if let Some(tr) = req.preferred_transport {
            if tr != "tailscale" && tr != "radmin" && tr != "both" && tr != "relay" {
                return Self::json_err(
                    400,
                    "preferred_transport must be 'tailscale', 'radmin', 'both', or 'relay'",
                );
            }
            guard.config.preferred_transport = tr;
        }
        if let Some(sid) = req.server_id {
            guard.config.server_id = Some(sid).filter(|s| !s.trim().is_empty());
        }
        if let Some(en) = req.idle_shutdown_enabled {
            guard.config.idle_shutdown_enabled = en;
        }
        if let Some(mins) = req.idle_shutdown_minutes {
            guard.config.idle_shutdown_minutes = mins.clamp(1, 240);
        }
        let idle_cfg = gtt_engine::IdleShutdownConfig::from_minutes(
            guard.config.idle_shutdown_enabled,
            guard.config.idle_shutdown_minutes,
        );
        guard.idle_tracker.set_config(idle_cfg);
        if let Err(e) = guard.config.save(&guard.data_root) {
            return Self::json_err(500, &e);
        }
        Self::json_ok(serde_json::json!({ "ok": true }))
    }

    fn http_agent_approve(&self, body: &[u8]) -> (u16, &'static str, Vec<u8>) {
        #[derive(Deserialize)]
        struct Req {
            command_id: String,
            approve: bool,
        }
        let Ok(req) = serde_json::from_slice::<Req>(body) else {
            return Self::json_err(400, "command_id and approve required");
        };
        let Ok(mut guard) = self.agent_state.lock() else {
            return Self::json_err(500, "mutex poisoned");
        };
        guard.pending_approvals.retain(|c| c.id != req.command_id);
        if req.approve {
            if guard.approved_locally.len() < 32 {
                guard.approved_locally.push(req.command_id);
            }
        } else if guard.denied_locally.len() < 32 {
            guard.denied_locally.push(req.command_id);
        }
        Self::json_ok(serde_json::json!({ "ok": true }))
    }

    /// Run all due once-a-day backups across registered servers for `today_ymd` (`YYYY-MM-DD`).
    pub fn run_due_daily_backups(&self, today_ymd: &str) -> Vec<(String, String)> {
        self.server_registry
            .lock()
            .map(|mut reg| reg.run_due_daily_backups(today_ymd))
            .unwrap_or_default()
    }

    fn http_terraria_sources(&self) -> (u16, &'static str, Vec<u8>) {
        let releases = gtt_engine::pinned_terraria_releases();
        let local_installs = gtt_engine::detect_local_terraria_installs();
        Self::json_ok(serde_json::json!({
            "ok": true,
            "releases": releases,
            "local_installs": local_installs,
        }))
    }

    fn http_terraria_worlds(&self) -> (u16, &'static str, Vec<u8>) {
        let worlds = gtt_engine::detect_local_terraria_worlds();
        Self::json_ok(serde_json::json!({
            "ok": true,
            "worlds": worlds,
        }))
    }

    fn http_tmodloader_sources(&self) -> (u16, &'static str, Vec<u8>) {
        let local_installs = gtt_engine::detect_local_tmodloader_installs();
        let system_dotnet = gtt_engine::detect_system_dotnet().map(|(path, major)| {
            serde_json::json!({
                "path": gtt_engine::format_terraria_config_path(&path),
                "major": major,
            })
        });
        let modpacks = gtt_engine::detect_local_tmodloader_modpacks();
        let available_mods = gtt_engine::detect_local_tmodloader_mods();
        Self::json_ok(serde_json::json!({
            "ok": true,
            "required_dotnet_major": gtt_engine::TMODLOADER_REQUIRED_DOTNET_MAJOR,
            "local_installs": local_installs,
            "system_dotnet": system_dotnet,
            "modpacks": modpacks,
            "available_mods": available_mods,
        }))
    }

    fn http_tmodloader_worlds(&self) -> (u16, &'static str, Vec<u8>) {
        let worlds = gtt_engine::detect_local_tmodloader_worlds();
        Self::json_ok(serde_json::json!({
            "ok": true,
            "worlds": worlds,
        }))
    }

    fn enrich_server_json(&self, val: &mut serde_json::Value) {
        let slug = val.get("slug").and_then(|v| v.as_str()).map(str::to_owned);
        if let (Some(slug), Some(obj)) = (slug, val.as_object_mut()) {
            obj.insert(
                "has_terraria_password".to_owned(),
                serde_json::Value::Bool(self.has_terraria_password(&slug)),
            );
        }
    }

    fn http_servers_list(&self) -> (u16, &'static str, Vec<u8>) {
        let servers = {
            let Ok(mut reg) = self.server_registry.lock() else {
                return Self::json_err(500, "mutex poisoned");
            };
            reg.list_servers()
        };
        let mut items = Vec::with_capacity(servers.len());
        for s in servers {
            if let Ok(mut v) = serde_json::to_value(s) {
                self.enrich_server_json(&mut v);
                items.push(v);
            }
        }
        Self::json_ok(serde_json::json!({ "ok": true, "servers": items }))
    }

    fn http_servers_create(&self, body: &[u8]) -> (u16, &'static str, Vec<u8>) {
        let Ok(req) = serde_json::from_slice::<CreateLocalServerRequest>(body) else {
            return Self::json_err(400, "invalid create server JSON payload");
        };
        let created = {
            let Ok(mut reg) = self.server_registry.lock() else {
                return Self::json_err(500, "mutex poisoned");
            };
            reg.create_server(req)
        };
        match created {
            Ok(detail) => {
                let Ok(mut v) = serde_json::to_value(detail) else {
                    return Self::json_err(500, "serialization failed");
                };
                self.enrich_server_json(&mut v);
                Self::json_ok(serde_json::json!({ "ok": true, "server": v }))
            }
            Err(e) => Self::json_err(400, &e),
        }
    }

    fn http_server_terraria_set_password(
        &self,
        slug: &str,
        body: &[u8],
    ) -> (u16, &'static str, Vec<u8>) {
        #[derive(Deserialize)]
        struct Req {
            password: String,
        }
        let Ok(req) = serde_json::from_slice::<Req>(body) else {
            return Self::json_err(400, "password string required (empty string clears)");
        };
        if !self.is_terraria_server(slug) {
            return Self::json_err(
                400,
                "Terraria join password is only valid for Terraria servers",
            );
        }
        let trimmed = req.password.trim();
        if trimmed.len() > 64 || trimmed.chars().any(char::is_control) {
            return Self::json_err(400, "password must be 0-64 non-control characters");
        }
        let key = terraria_password_vault_key(slug);
        let Ok(guard) = self.agent_state.lock() else {
            return Self::json_err(500, "mutex poisoned");
        };
        let Ok(vault) = guard.vault() else {
            return Self::json_err(500, "failed to open encrypted vault");
        };
        if trimmed.is_empty() {
            let _ = vault.delete_secret(&key);
            Self::json_ok(serde_json::json!({ "ok": true, "has_terraria_password": false }))
        } else {
            if let Err(e) = vault.set_secret(&key, &SecretString::new(trimmed)) {
                return Self::json_err(500, &e.to_string());
            }
            Self::json_ok(serde_json::json!({ "ok": true, "has_terraria_password": true }))
        }
    }

    fn http_server_terraria_copy_password(&self, slug: &str) -> (u16, &'static str, Vec<u8>) {
        if !self.is_terraria_server(slug) {
            return Self::json_err(
                400,
                "Terraria join password is only valid for Terraria servers",
            );
        }
        match self.read_terraria_password(slug) {
            Some(pw) => Self::json_ok(serde_json::json!({ "ok": true, "password": pw })),
            None => Self::json_err(404, "no Terraria password saved in encrypted vault"),
        }
    }

    fn http_server_expose(&self, slug: &str, body: &[u8]) -> (u16, &'static str, Vec<u8>) {
        #[derive(Deserialize)]
        struct Req {
            transport: String,
            #[serde(default)]
            action: Option<String>,
        }
        let Ok(req) = serde_json::from_slice::<Req>(body) else {
            return Self::json_err(400, "transport ('tailscale', 'radmin', or 'both') required");
        };
        let tr = req.transport.trim().to_ascii_lowercase();
        if tr != "tailscale" && tr != "radmin" && tr != "both" {
            return Self::json_err(400, "transport must be 'tailscale', 'radmin', or 'both'");
        }
        let action = req
            .action
            .as_deref()
            .unwrap_or("start")
            .trim()
            .to_ascii_lowercase();

        let rec = {
            let Ok(reg) = self.server_registry.lock() else {
                return Self::json_err(500, "mutex poisoned");
            };
            let Some(r) = reg.record(slug) else {
                return Self::json_err(404, &format!("server '{slug}' not found"));
            };
            r
        };

        if action == "stop" {
            let Ok(mut inner) = self.inner.lock() else {
                return Self::json_err(500, "mutex poisoned");
            };
            let mut stopped = false;
            if tr == "tailscale" || tr == "both" {
                stopped |= inner.lifecycle.stop_tailscale_forwarder();
            }
            if tr == "radmin" || tr == "both" {
                stopped |= inner.lifecycle.stop_radmin_forwarder();
            }
            return Self::json_ok(serde_json::json!({
                "ok": true,
                "slug": slug,
                "transport": tr,
                "stopped": stopped,
            }));
        }

        if let Err(e) = self.configure_engine_for_record(&rec) {
            return Self::json_err(400, &e);
        }

        if let Ok(mut guard) = self.agent_state.lock() {
            guard.config.server_slug = rec.slug.clone();
            guard.config.tailscale_port = rec.tailscale_port;
            guard.config.radmin_port = rec.radmin_port;
            guard.config.server_version = rec.mc_version.clone();
            let _ = guard.config.save(&guard.data_root);
        }

        let Ok(mut inner) = self.inner.lock() else {
            return Self::json_err(500, "mutex poisoned");
        };

        let mut tailscale_endpoints = Vec::new();
        let mut radmin_endpoints = Vec::new();

        if tr == "tailscale" || tr == "both" {
            let detector = gtt_engine::CliTailscaleDetector::new();
            match inner.lifecycle.start_via_tailscale_with_bind_mode(
                &detector,
                gtt_engine::TailscaleBindMode::TailscaleInterfacePort(rec.tailscale_port),
            ) {
                Ok(eps) => {
                    for e in eps {
                        tailscale_endpoints.push(serde_json::json!({
                            "mapping_key": e.mapping_key,
                            "address": e.display_tailscale_ip_address(),
                            "magic_dns": e.display_magic_dns_address(),
                            "port": e.public_port,
                        }));
                    }
                }
                Err(e) => return Self::json_err(400, &e.to_string()),
            }
        }

        if tr == "radmin" || tr == "both" {
            let detector = gtt_engine::WindowsRadminDetector;
            match inner.lifecycle.start_via_radmin_with_bind_mode(
                &detector,
                gtt_engine::RadminBindMode::OverlayInterfaceWithPort {
                    bind_port: rec.radmin_port,
                },
            ) {
                Ok(eps) => {
                    for e in eps {
                        radmin_endpoints.push(serde_json::json!({
                            "mapping_key": e.mapping_key,
                            "address": format!("{}:{}", e.radmin_ipv4, e.public_port),
                            "port": e.public_port,
                        }));
                    }
                }
                Err(e) => return Self::json_err(400, &e.to_string()),
            }
        }

        Self::json_ok(serde_json::json!({
            "ok": true,
            "slug": slug,
            "game_profile_id": rec.game_profile_id,
            "local_port": rec.local_port,
            "tailscale_port": rec.tailscale_port,
            "radmin_port": rec.radmin_port,
            "tailscale_endpoints": tailscale_endpoints,
            "radmin_endpoints": radmin_endpoints,
        }))
    }

    fn http_servers_dispatch(
        &self,
        method: &str,
        rest: &str,
        body: &[u8],
    ) -> (u16, &'static str, Vec<u8>) {
        let parts: Vec<&str> = rest.split('/').filter(|s| !s.is_empty()).collect();
        let Some(&slug) = parts.first() else {
            return Self::json_err(404, "not_found");
        };
        if !gtt_engine::is_valid_server_slug(slug) {
            return Self::json_err(400, "invalid server slug");
        }
        let sub = parts.get(1).copied();
        let sub2 = parts.get(2).copied();
        let sub3 = parts.get(3).copied();

        // Routes that coordinate across vault / engine lifecycle without nesting locks:
        match (method, sub, sub2, sub3) {
            ("POST", Some("terraria"), Some("password"), None) => {
                return self.http_server_terraria_set_password(slug, body);
            }
            ("POST", Some("terraria"), Some("copy-password"), None) => {
                return self.http_server_terraria_copy_password(slug);
            }
            ("POST", Some("expose"), None, None) => {
                return self.http_server_expose(slug, body);
            }
            ("POST", Some("start"), None, None) => {
                let terraria_pw = if self.is_terraria_server(slug) {
                    self.read_terraria_password(slug)
                } else {
                    None
                };
                let res = {
                    let Ok(mut reg) = self.server_registry.lock() else {
                        return Self::json_err(500, "mutex poisoned");
                    };
                    reg.start_server_with_password(slug, terraria_pw)
                };
                return match res {
                    Ok(summary) => {
                        let Ok(mut v) = serde_json::to_value(summary) else {
                            return Self::json_err(500, "serialization failed");
                        };
                        self.enrich_server_json(&mut v);
                        Self::json_ok(serde_json::json!({ "ok": true, "server": v }))
                    }
                    Err(e) => Self::json_err(400, &e),
                };
            }
            ("GET", None, None, None) => {
                let res = {
                    let Ok(mut reg) = self.server_registry.lock() else {
                        return Self::json_err(500, "mutex poisoned");
                    };
                    reg.get_server(slug)
                };
                return match res {
                    Ok(detail) => {
                        let Ok(mut v) = serde_json::to_value(detail) else {
                            return Self::json_err(500, "serialization failed");
                        };
                        self.enrich_server_json(&mut v);
                        Self::json_ok(serde_json::json!({ "ok": true, "server": v }))
                    }
                    Err(e) => Self::json_err(404, &e),
                };
            }
            ("DELETE", None, None, None) => {
                #[derive(Deserialize, Default)]
                struct Req {
                    #[serde(default)]
                    delete_files: bool,
                }
                let req: Req = serde_json::from_slice(body).unwrap_or_default();
                let res = {
                    let Ok(mut reg) = self.server_registry.lock() else {
                        return Self::json_err(500, "mutex poisoned");
                    };
                    reg.delete_server(slug, req.delete_files)
                };
                if res.is_ok() {
                    if let Ok(guard) = self.agent_state.lock() {
                        if let Ok(vault) = guard.vault() {
                            let _ = vault.delete_secret(&terraria_password_vault_key(slug));
                        }
                    }
                }
                return match res {
                    Ok(()) => Self::json_ok(serde_json::json!({ "ok": true })),
                    Err(e) => Self::json_err(400, &e),
                };
            }
            _ => {}
        }

        let Ok(mut reg) = self.server_registry.lock() else {
            return Self::json_err(500, "mutex poisoned");
        };

        if sub3.is_some() {
            return match (method, sub, sub2, sub3) {
                ("POST", Some("terraria"), Some("world"), Some("import")) => {
                    #[derive(Deserialize)]
                    struct Req {
                        source_path: String,
                        #[serde(default = "default_true_flag")]
                        link_sync: bool,
                        world_name: Option<String>,
                    }
                    const fn default_true_flag() -> bool {
                        true
                    }
                    let Ok(req) = serde_json::from_slice::<Req>(body) else {
                        return Self::json_err(400, "source_path (.wld file path) required");
                    };
                    match reg.import_terraria_world(
                        slug,
                        &req.source_path,
                        req.link_sync,
                        req.world_name.as_deref(),
                    ) {
                        Ok(imported) => Self::json_ok(serde_json::json!({
                            "ok": true,
                            "imported": imported,
                            "linked_world_sync": req.link_sync,
                        })),
                        Err(e) => Self::json_err(400, &e),
                    }
                }
                ("POST", Some("terraria"), Some("world"), Some("sync")) => {
                    #[derive(Deserialize, Default)]
                    struct Req {
                        direction: Option<String>,
                    }
                    let req: Req = serde_json::from_slice(body).unwrap_or_default();
                    let dir = match req
                        .direction
                        .as_deref()
                        .unwrap_or("auto")
                        .trim()
                        .to_ascii_lowercase()
                        .as_str()
                    {
                        "pull" => gtt_engine::TerrariaSyncDirection::PullFromSource,
                        "push" => gtt_engine::TerrariaSyncDirection::PushToSource,
                        "pull_if_newer" => gtt_engine::TerrariaSyncDirection::PullIfNewer,
                        _ => gtt_engine::TerrariaSyncDirection::AutoByMtime,
                    };
                    match reg.sync_terraria_world(slug, dir) {
                        Ok(res) => Self::json_ok(serde_json::json!({
                            "ok": true,
                            "sync": res,
                        })),
                        Err(e) => Self::json_err(400, &e),
                    }
                }
                ("POST", Some("terraria"), Some("world"), Some("unlink")) => {
                    match reg.unlink_terraria_world(slug) {
                        Ok(detail) => {
                            Self::json_ok(serde_json::json!({ "ok": true, "server": detail }))
                        }
                        Err(e) => Self::json_err(400, &e),
                    }
                }
                ("POST", Some("tmodloader"), Some("mods"), Some("import-pack")) => {
                    #[derive(Deserialize)]
                    struct Req {
                        pack_path: String,
                    }
                    let Ok(req) = serde_json::from_slice::<Req>(body) else {
                        return Self::json_err(400, "pack_path (ModPack directory) required");
                    };
                    match reg.import_tmodloader_modpack(slug, &req.pack_path) {
                        Ok(result) => Self::json_ok(serde_json::json!({
                            "ok": true,
                            "result": result,
                        })),
                        Err(e) => Self::json_err(400, &e),
                    }
                }
                ("POST", Some("tmodloader"), Some("mods"), Some("import")) => {
                    #[derive(Deserialize)]
                    struct Req {
                        source_path: String,
                        #[serde(default = "default_enable_true")]
                        enable: bool,
                    }
                    const fn default_enable_true() -> bool {
                        true
                    }
                    let Ok(req) = serde_json::from_slice::<Req>(body) else {
                        return Self::json_err(400, "source_path (.tmod file path) required");
                    };
                    match reg.import_tmodloader_mod(slug, &req.source_path, req.enable) {
                        Ok(installed) => Self::json_ok(serde_json::json!({
                            "ok": true,
                            "mod": installed,
                        })),
                        Err(e) => Self::json_err(400, &e),
                    }
                }
                ("POST", Some("tmodloader"), Some("mods"), Some("toggle")) => {
                    #[derive(Deserialize)]
                    struct Req {
                        mod_name: String,
                        enabled: bool,
                    }
                    let Ok(req) = serde_json::from_slice::<Req>(body) else {
                        return Self::json_err(400, "mod_name and enabled boolean required");
                    };
                    match reg.toggle_tmodloader_mod(slug, &req.mod_name, req.enabled) {
                        Ok(status) => Self::json_ok(serde_json::json!({
                            "ok": true,
                            "mods": status,
                        })),
                        Err(e) => Self::json_err(400, &e),
                    }
                }
                ("POST", Some("tmodloader"), Some("mods"), Some("resync")) => {
                    #[derive(Deserialize, Default)]
                    struct Req {
                        #[serde(default)]
                        reenable_disabled: bool,
                    }
                    let req: Req = serde_json::from_slice(body).unwrap_or_default();
                    match reg.resync_tmodloader_mods(slug, req.reenable_disabled) {
                        Ok(result) => {
                            let mods = reg.get_tmodloader_mods(slug).ok();
                            Self::json_ok(serde_json::json!({
                                "ok": true,
                                "result": result,
                                "mods": mods,
                            }))
                        }
                        Err(e) => Self::json_err(400, &e),
                    }
                }
                _ => Self::json_err(404, "not_found"),
            };
        }

        match (method, sub, sub2) {
            ("POST", Some("meta"), None) => {
                let Ok(req) = serde_json::from_slice::<UpdateServerMetaRequest>(body) else {
                    return Self::json_err(400, "invalid server metadata JSON");
                };
                match reg.update_meta(slug, req) {
                    Ok(detail) => {
                        Self::json_ok(serde_json::json!({ "ok": true, "server": detail }))
                    }
                    Err(e) => Self::json_err(400, &e),
                }
            }
            ("POST", Some("eula"), None) => {
                #[derive(Deserialize)]
                struct Req {
                    accepted: bool,
                }
                let Ok(req) = serde_json::from_slice::<Req>(body) else {
                    return Self::json_err(400, "accepted boolean required");
                };
                match reg.set_eula(slug, req.accepted) {
                    Ok(detail) => {
                        Self::json_ok(serde_json::json!({ "ok": true, "server": detail }))
                    }
                    Err(e) => Self::json_err(400, &e),
                }
            }
            ("POST", Some("download"), None) => {
                #[derive(Deserialize)]
                struct Req {
                    version_id: String,
                    version_url: String,
                }
                let Ok(req) = serde_json::from_slice::<Req>(body) else {
                    return Self::json_err(400, "version_id and version_url required");
                };
                match reg.download_mojang_jar(slug, &req.version_id, &req.version_url) {
                    Ok((sha1, java_major)) => Self::json_ok(serde_json::json!({
                        "ok": true,
                        "version_id": req.version_id,
                        "sha1": sha1,
                        "java_major_version": java_major,
                    })),
                    Err(e) => Self::json_err(400, &e),
                }
            }
            ("POST", Some("terraria"), Some("install")) => {
                #[derive(Deserialize)]
                struct Req {
                    mode: String,
                    local_path: Option<String>,
                    version_digits: Option<String>,
                    expected_sha256: Option<String>,
                }
                let Ok(req) = serde_json::from_slice::<Req>(body) else {
                    return Self::json_err(
                        400,
                        "mode ('local' or 'official_zip') required for Terraria install",
                    );
                };
                match req.mode.trim().to_ascii_lowercase().as_str() {
                    "local" => {
                        let Some(path) = req
                            .local_path
                            .as_deref()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                        else {
                            return Self::json_err(
                                400,
                                "local_path to TerrariaServer.exe required",
                            );
                        };
                        match reg.install_terraria_from_local(slug, path) {
                            Ok((sha256, files_installed)) => Self::json_ok(serde_json::json!({
                                "ok": true,
                                "mode": "local",
                                "sha256": sha256,
                                "files_installed": files_installed,
                            })),
                            Err(e) => Self::json_err(400, &e),
                        }
                    }
                    "official_zip" => {
                        let Some(ver) = req
                            .version_digits
                            .as_deref()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                        else {
                            return Self::json_err(
                                400,
                                "version_digits (e.g. '1462' or '1.4.6.2') required",
                            );
                        };
                        match reg.download_terraria_zip(slug, ver, req.expected_sha256.as_deref()) {
                            Ok((version_label, sha256, files_installed)) => {
                                Self::json_ok(serde_json::json!({
                                    "ok": true,
                                    "mode": "official_zip",
                                    "version_label": version_label,
                                    "sha256": sha256,
                                    "files_installed": files_installed,
                                }))
                            }
                            Err(e) => Self::json_err(400, &e),
                        }
                    }
                    _ => Self::json_err(400, "mode must be 'local' or 'official_zip'"),
                }
            }
            ("POST", Some("tmodloader"), Some("install")) => {
                #[derive(Deserialize)]
                struct Req {
                    mode: String,
                    install_dir: Option<String>,
                    release_tag: Option<String>,
                    expected_sha256: Option<String>,
                }
                let Ok(req) = serde_json::from_slice::<Req>(body) else {
                    return Self::json_err(
                        400,
                        "mode ('local_link' or 'github_zip') required for tModLoader install",
                    );
                };
                match req.mode.trim().to_ascii_lowercase().as_str() {
                    "local_link" => {
                        let Some(dir) = req
                            .install_dir
                            .as_deref()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                        else {
                            return Self::json_err(
                                400,
                                "install_dir pointing to tModLoader folder (containing tModLoader.dll) required",
                            );
                        };
                        match reg.link_local_tmodloader(slug, dir) {
                            Ok((install_dir, dotnet_path, dotnet_major)) => {
                                Self::json_ok(serde_json::json!({
                                    "ok": true,
                                    "mode": "local_link",
                                    "install_dir": install_dir,
                                    "dotnet_path": dotnet_path,
                                    "dotnet_major": dotnet_major,
                                }))
                            }
                            Err(e) => Self::json_err(400, &e),
                        }
                    }
                    "github_zip" => {
                        let Some(tag) = req
                            .release_tag
                            .as_deref()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                        else {
                            return Self::json_err(
                                400,
                                "release_tag (e.g. '2025.06.3.0') required",
                            );
                        };
                        let Some(sha) = req
                            .expected_sha256
                            .as_deref()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                        else {
                            return Self::json_err(
                                400,
                                "expected_sha256 (64 hex chars) required for tModLoader GitHub ZIP verification (SRV-002)",
                            );
                        };
                        match reg.download_tmodloader_zip(slug, tag, sha) {
                            Ok((version_label, sha256, files_installed)) => {
                                Self::json_ok(serde_json::json!({
                                    "ok": true,
                                    "mode": "github_zip",
                                    "version_label": version_label,
                                    "sha256": sha256,
                                    "files_installed": files_installed,
                                }))
                            }
                            Err(e) => Self::json_err(400, &e),
                        }
                    }
                    _ => Self::json_err(400, "mode must be 'local_link' or 'github_zip'"),
                }
            }
            ("GET", Some("tmodloader"), Some("mods")) => match reg.get_tmodloader_mods(slug) {
                Ok(status) => Self::json_ok(serde_json::json!({
                    "ok": true,
                    "mods": status,
                })),
                Err(e) => Self::json_err(400, &e),
            },
            ("DELETE", Some("tmodloader"), Some("mods")) => {
                #[derive(Deserialize)]
                struct Req {
                    mod_name: String,
                }
                let Ok(req) = serde_json::from_slice::<Req>(body) else {
                    return Self::json_err(400, "mod_name required");
                };
                match reg.remove_tmodloader_mod(slug, &req.mod_name) {
                    Ok(status) => Self::json_ok(serde_json::json!({
                        "ok": true,
                        "mods": status,
                    })),
                    Err(e) => Self::json_err(400, &e),
                }
            }
            ("POST", Some("stop"), None) => match reg.stop_server(slug) {
                Ok(summary) => Self::json_ok(serde_json::json!({ "ok": true, "server": summary })),
                Err(e) => Self::json_err(400, &e),
            },
            ("GET", Some("settings"), None) => {
                if reg.is_terraria(slug) {
                    let profile_id = if reg.is_tmodloader(slug) {
                        gtt_engine::TMODLOADER_PROFILE_ID
                    } else {
                        gtt_engine::TERRARIA_PROFILE_ID
                    };
                    match reg.get_terraria_settings(slug) {
                        Ok(settings) => Self::json_ok(serde_json::json!({
                            "ok": true,
                            "slug": slug,
                            "game_profile_id": profile_id,
                            "settings": settings,
                        })),
                        Err(e) => Self::json_err(400, &e),
                    }
                } else {
                    match reg.get_settings(slug) {
                        Ok(settings) => Self::json_ok(serde_json::json!({
                            "ok": true,
                            "slug": slug,
                            "game_profile_id": gtt_engine::MINECRAFT_JAVA_PROFILE_ID,
                            "settings": settings,
                        })),
                        Err(e) => Self::json_err(400, &e),
                    }
                }
            }
            ("POST", Some("settings"), None) => {
                let Ok(patch) = serde_json::from_slice::<BTreeMap<String, String>>(body) else {
                    return Self::json_err(
                        400,
                        "expected JSON object of string key-value settings",
                    );
                };
                if reg.is_terraria(slug) {
                    let profile_id = if reg.is_tmodloader(slug) {
                        gtt_engine::TMODLOADER_PROFILE_ID
                    } else {
                        gtt_engine::TERRARIA_PROFILE_ID
                    };
                    match reg.patch_terraria_settings(slug, &patch) {
                        Ok(settings) => Self::json_ok(serde_json::json!({
                            "ok": true,
                            "game_profile_id": profile_id,
                            "settings": settings,
                        })),
                        Err(e) => Self::json_err(400, &e),
                    }
                } else {
                    match reg.patch_settings(slug, &patch) {
                        Ok(settings) => Self::json_ok(serde_json::json!({
                            "ok": true,
                            "game_profile_id": gtt_engine::MINECRAFT_JAVA_PROFILE_ID,
                            "settings": settings,
                        })),
                        Err(e) => Self::json_err(400, &e),
                    }
                }
            }
            ("GET", Some("whitelist"), None) => match reg.get_whitelist(slug) {
                Ok(entries) => Self::json_ok(serde_json::json!({ "ok": true, "entries": entries })),
                Err(e) => Self::json_err(400, &e),
            },
            ("GET", Some("banlist"), None) => match reg.get_banlist(slug) {
                Ok(entries) => Self::json_ok(serde_json::json!({ "ok": true, "entries": entries })),
                Err(e) => Self::json_err(400, &e),
            },
            ("GET", Some("logs"), None) => match reg.get_logs(slug, 200) {
                Ok(lines) => Self::json_ok(serde_json::json!({ "ok": true, "lines": lines })),
                Err(e) => Self::json_err(400, &e),
            },
            ("POST", Some("console"), None) => {
                #[derive(Deserialize)]
                struct Req {
                    command: String,
                }
                let Ok(req) = serde_json::from_slice::<Req>(body) else {
                    return Self::json_err(400, "command required");
                };
                match reg.send_console(slug, &req.command) {
                    Ok(()) => Self::json_ok(serde_json::json!({ "ok": true })),
                    Err(e) => Self::json_err(400, &e),
                }
            }
            ("POST", Some("backups"), None) => {
                #[derive(Deserialize, Default)]
                struct Req {
                    label: Option<String>,
                }
                let req: Req = serde_json::from_slice(body).unwrap_or_default();
                match reg.create_backup(slug, req.label.as_deref()) {
                    Ok(backup_id) => {
                        Self::json_ok(serde_json::json!({ "ok": true, "backup_id": backup_id }))
                    }
                    Err(e) => Self::json_err(400, &e),
                }
            }
            ("POST", Some("backups"), Some("restore")) => {
                #[derive(Deserialize)]
                struct Req {
                    backup_id: String,
                }
                let Ok(req) = serde_json::from_slice::<Req>(body) else {
                    return Self::json_err(400, "backup_id required");
                };
                match reg.restore_backup(slug, &req.backup_id) {
                    Ok(()) => Self::json_ok(serde_json::json!({ "ok": true })),
                    Err(e) => Self::json_err(400, &e),
                }
            }
            ("POST", Some("backups"), Some("policy")) => {
                #[derive(Deserialize)]
                struct Req {
                    daily_backup_enabled: bool,
                    daily_backup_retention: Option<u16>,
                }
                let Ok(req) = serde_json::from_slice::<Req>(body) else {
                    return Self::json_err(400, "daily_backup_enabled boolean required");
                };
                match reg.set_daily_backup_policy(
                    slug,
                    req.daily_backup_enabled,
                    req.daily_backup_retention,
                ) {
                    Ok(detail) => {
                        Self::json_ok(serde_json::json!({ "ok": true, "server": detail }))
                    }
                    Err(e) => Self::json_err(400, &e),
                }
            }
            ("POST", Some("backups"), Some("run-daily")) => {
                #[derive(Deserialize, Default)]
                struct Req {
                    date: Option<String>,
                    #[serde(default)]
                    force: bool,
                }
                let req: Req = serde_json::from_slice(body).unwrap_or_default();
                let date_str = req
                    .date
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| chrono::Local::now().format("%Y-%m-%d").to_string());
                match reg.run_daily_backup_for_server(slug, &date_str, req.force) {
                    Ok(Some(backup_id)) => Self::json_ok(serde_json::json!({
                        "ok": true,
                        "created": true,
                        "backup_id": backup_id,
                    })),
                    Ok(None) => Self::json_ok(serde_json::json!({
                        "ok": true,
                        "created": false,
                    })),
                    Err(e) => Self::json_err(400, &e),
                }
            }
            _ => Self::json_err(404, "not_found"),
        }
    }

    /// Invoke any `/api/engine/*` handler directly in-process without opening a TCP socket.
    ///
    /// Used by the native `eframe`/`egui` desktop UI so all backend operations run directly in
    /// Rust memory with zero localhost HTTP server or HTML layer.
    pub fn invoke_json(
        &self,
        method: &str,
        path: &str,
        body: Option<&serde_json::Value>,
    ) -> Result<serde_json::Value, String> {
        let payload = match body {
            Some(v) => serde_json::to_vec(v)
                .map_err(|e| format!("failed to serialize request body: {e}"))?,
            None => Vec::new(),
        };
        let (status, _content_type, resp_bytes) = self.handle_http_request(method, path, &payload);
        let parsed: serde_json::Value = if resp_bytes.is_empty() {
            serde_json::json!({ "ok": (200..300).contains(&status) })
        } else {
            serde_json::from_slice(&resp_bytes).unwrap_or_else(|_| {
                serde_json::json!({
                    "raw": String::from_utf8_lossy(&resp_bytes).to_string()
                })
            })
        };
        if (200..300).contains(&status) {
            Ok(parsed)
        } else {
            let msg = parsed
                .get("error")
                .and_then(|v| v.as_str())
                .or_else(|| parsed.get("message").and_then(|v| v.as_str()))
                .map(str::to_owned)
                .unwrap_or_else(|| {
                    format!("engine request {method} {path} failed (HTTP {status})")
                });
            Err(msg)
        }
    }

    /// Return the per-user GTT data directory (`%LOCALAPPDATA%\GTT`).
    pub fn data_root(&self) -> PathBuf {
        self.agent_state
            .lock()
            .map(|g| g.data_root.clone())
            .unwrap_or_else(|_| std::env::temp_dir().join("GTT"))
    }

    /// Return the currently selected game profile identifier.
    pub fn active_profile_id(&self) -> String {
        self.inner
            .lock()
            .map(|g| g.active_profile_id.clone())
            .unwrap_or_else(|_| "minecraft-java".to_owned())
    }

    /// Return all bundled game profiles loaded in the engine registry.
    pub fn list_profiles(&self) -> Vec<Profile> {
        self.inner
            .lock()
            .map(|g| {
                g.registry
                    .ids()
                    .filter_map(|id| g.registry.get(id).cloned())
                    .collect()
            })
            .unwrap_or_default()
    }
}
