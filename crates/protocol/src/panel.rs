//! Shared host-local web panel wire types and validators (`ADR-024`, `PNL-001`–`PNL-008`,
//! `contracts.md` §§5.15–5.19, 7).
//!
//! Every request struct uses `#[serde(deny_unknown_fields)]` and omits every stem in
//! [`crate::validate::FORBIDDEN_LOCAL_TARGET_STEMS`] (`INV-1`).

use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};

use crate::validate::{is_valid_identifier, is_valid_rfc3339_utc, is_valid_uuid, ValidationError};

/// Prefix for host-agent bearer tokens (`gtt_ha_...`, hashed at rest with SHA-256).
pub const HOST_AGENT_TOKEN_PREFIX: &str = "gtt_ha_";

/// Prefix for shared-server panel invite secrets (`gtt_sinv_...`, hashed at rest with SHA-256).
pub const SERVER_INVITE_PREFIX: &str = "gtt_sinv_";

/// Required URL prefix for Tailscale device-share invite URLs (`PNL-002`).
pub const TAILSCALE_INVITE_URL_PREFIX: &str = "https://login.tailscale.com/admin/invite/";

/// Maximum number of server status entries accepted in one host-agent heartbeat.
pub const MAX_HEARTBEAT_SERVERS: usize = 32;

/// Maximum length of a host-agent label, server display name, or Radmin network name.
pub const MAX_PANEL_LABEL_LEN: usize = 64;

/// Maximum length of a status message reported by a host agent.
pub const MAX_STATUS_MESSAGE_LEN: usize = 256;

/// Maximum length of an overlay MagicDNS name.
pub const MAX_OVERLAY_DNS_LEN: usize = 253;

/// Maximum length of a Tailscale invite URL.
pub const MAX_TAILSCALE_INVITE_URL_LEN: usize = 256;

/// Minimum idle auto-stop delay in minutes (`PNL-005`).
pub const MIN_IDLE_SHUTDOWN_MINUTES: u16 = 1;

/// Maximum idle auto-stop delay in minutes (`PNL-005`).
pub const MAX_IDLE_SHUTDOWN_MINUTES: u16 = 240;

/// Default idle auto-stop delay in minutes (`PNL-005`).
pub const DEFAULT_IDLE_SHUTDOWN_MINUTES: u16 = 15;

/// Default maximum players for a newly created shared server.
pub const DEFAULT_MAX_PLAYERS: u16 = 20;

/// Maximum players permitted on a shared server entry.
pub const MAX_SHARED_SERVER_PLAYERS: u16 = 100;

/// Heartbeat staleness threshold in seconds beyond which a host is shown as offline (`PNL-001`).
pub const HOST_HEARTBEAT_STALE_SECS: i64 = 30;

/// Overlay transport selected for a shared host-local server (`ADR-024`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OverlayTransportMode {
    /// Tailscale Node Sharing (`100.64.0.0/10`, primary).
    #[default]
    Tailscale,
    /// Radmin VPN assisted manual mode (`26.0.0.0/8`, Windows-only).
    Radmin,
    /// No overlay exposed yet.
    None,
}

impl OverlayTransportMode {
    /// Wire/database string representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tailscale => "tailscale",
            Self::Radmin => "radmin",
            Self::None => "none",
        }
    }

    /// Parse from a wire/database string.
    pub fn from_wire(raw: &str) -> Option<Self> {
        match raw {
            "tailscale" => Some(Self::Tailscale),
            "radmin" => Some(Self::Radmin),
            "none" => Some(Self::None),
            _ => None,
        }
    }
}

/// Whether remote `start_server` requests require explicit host approval (`PNL-004`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServerApprovalMode {
    /// Host must click Approve in `gtt-desktop` before the server launches (default).
    #[default]
    HostApprovalRequired,
    /// Members with `starter` or `operator` role trigger immediate start on next poll.
    AutoForStarters,
}

impl ServerApprovalMode {
    /// Wire/database string representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HostApprovalRequired => "host_approval_required",
            Self::AutoForStarters => "auto_for_starters",
        }
    }

    /// Parse from a wire/database string.
    pub fn from_wire(raw: &str) -> Option<Self> {
        match raw {
            "host_approval_required" => Some(Self::HostApprovalRequired),
            "auto_for_starters" => Some(Self::AutoForStarters),
            _ => None,
        }
    }
}

/// Role granted to an invited friend on a shared host-local server (`ADR-007` G3).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServerMemberRole {
    /// Can view status and connection instructions, and request a Tailscale invite.
    Viewer,
    /// `Viewer` permissions plus requesting server start/stop.
    #[default]
    Starter,
    /// `Starter` permissions (reserved for elevated trusted friends; cannot delete server).
    Operator,
}

impl ServerMemberRole {
    /// Wire/database string representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Viewer => "viewer",
            Self::Starter => "starter",
            Self::Operator => "operator",
        }
    }

    /// Parse from a wire/database string.
    pub fn from_wire(raw: &str) -> Option<Self> {
        match raw {
            "viewer" => Some(Self::Viewer),
            "starter" => Some(Self::Starter),
            "operator" => Some(Self::Operator),
            _ => None,
        }
    }

    /// True if this role may request `start_server` or `stop_server`.
    pub const fn can_control_power(self) -> bool {
        matches!(self, Self::Starter | Self::Operator)
    }

    /// True if this role may execute operator commands (backups, safe settings, whitelist, logs).
    pub const fn can_operate(self) -> bool {
        matches!(self, Self::Operator)
    }
}

/// Host operating system family recorded for a registered host agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostOsFamily {
    /// Microsoft Windows.
    Windows,
    /// Linux.
    Linux,
    /// Apple macOS.
    Macos,
}

impl HostOsFamily {
    /// Wire/database string representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Windows => "windows",
            Self::Linux => "linux",
            Self::Macos => "macos",
        }
    }

    /// Parse from a wire/database string.
    pub fn from_wire(raw: &str) -> Option<Self> {
        match raw {
            "windows" => Some(Self::Windows),
            "linux" => Some(Self::Linux),
            "macos" => Some(Self::Macos),
            _ => None,
        }
    }
}

/// Runtime state reported by a host agent for one shared server (`PNL-001`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServerRuntimeState {
    /// Server process is stopped while the host PC may be online or offline.
    #[default]
    Offline,
    /// Server process is launching.
    Starting,
    /// Server process is ready and accepting connections.
    Online,
    /// Server process is saving and shutting down.
    Stopping,
    /// Server process failed to start or hit its crash-restart ceiling.
    Failed,
}

impl ServerRuntimeState {
    /// Wire/database string representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Offline => "offline",
            Self::Starting => "starting",
            Self::Online => "online",
            Self::Stopping => "stopping",
            Self::Failed => "failed",
        }
    }

    /// Parse from a wire/database string.
    pub fn from_wire(raw: &str) -> Option<Self> {
        match raw {
            "offline" => Some(Self::Offline),
            "starting" => Some(Self::Starting),
            "online" => Some(Self::Online),
            "stopping" => Some(Self::Stopping),
            "failed" => Some(Self::Failed),
            _ => None,
        }
    }
}

/// Effective state rendered on the web panel, separating stale hosts from stopped servers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EffectiveServerState {
    /// Host agent has not heartbeated within [`HOST_HEARTBEAT_STALE_SECS`].
    HostOffline,
    /// Host is online and the server is stopped.
    Offline,
    /// Server is launching.
    Starting,
    /// Server is running.
    Online,
    /// Server is stopping.
    Stopping,
    /// Server is in a failed state.
    Failed,
}

impl EffectiveServerState {
    /// Derive effective display state from `host_online` and the last reported `runtime_state`.
    pub const fn derive(host_online: bool, runtime_state: ServerRuntimeState) -> Self {
        if !host_online {
            return Self::HostOffline;
        }
        match runtime_state {
            ServerRuntimeState::Offline => Self::Offline,
            ServerRuntimeState::Starting => Self::Starting,
            ServerRuntimeState::Online => Self::Online,
            ServerRuntimeState::Stopping => Self::Stopping,
            ServerRuntimeState::Failed => Self::Failed,
        }
    }
}

/// Maximum redacted log lines returned in one `fetch_logs` operator command completion.
pub const MAX_REMOTE_LOG_LINES: usize = 100;

/// Maximum characters per log line accepted in a `fetch_logs` command completion.
pub const MAX_REMOTE_LOG_LINE_LEN: usize = 512;

/// Remote command kind queued for a host agent (`PNL-004`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServerCommandKind {
    /// Start the managed server and its configured overlay forwarder.
    StartServer,
    /// Stop the overlay forwarder and gracefully stop the managed server.
    StopServer,
    /// Ask the host agent to mint a single-use Tailscale device invite via its local vault token.
    MintTailscaleInvite,
    /// Create a local world backup archive on the host PC (`operator`/host only).
    CreateBackup,
    /// Apply an allow-listed `server.properties` update (`operator`/host only; never RCON/Query/IP/EULA).
    UpdateSettings,
    /// Add a validated Minecraft username to the server whitelist (`operator`/host only).
    WhitelistAdd,
    /// Remove a validated Minecraft username from the server whitelist (`operator`/host only).
    WhitelistRemove,
    /// Fetch bounded, IP-redacted recent server log lines into RAM-only rendezvous storage (`operator`/host only).
    FetchLogs,
    /// Fetch current allow-listed `server.properties` values into RAM-only rendezvous storage (`operator`/host only).
    FetchSettings,
}

impl ServerCommandKind {
    /// Wire/database string representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::StartServer => "start_server",
            Self::StopServer => "stop_server",
            Self::MintTailscaleInvite => "mint_tailscale_invite",
            Self::CreateBackup => "create_backup",
            Self::UpdateSettings => "update_settings",
            Self::WhitelistAdd => "whitelist_add",
            Self::WhitelistRemove => "whitelist_remove",
            Self::FetchLogs => "fetch_logs",
            Self::FetchSettings => "fetch_settings",
        }
    }

    /// Parse from a wire/database string.
    pub fn from_wire(raw: &str) -> Option<Self> {
        match raw {
            "start_server" => Some(Self::StartServer),
            "stop_server" => Some(Self::StopServer),
            "mint_tailscale_invite" => Some(Self::MintTailscaleInvite),
            "create_backup" => Some(Self::CreateBackup),
            "update_settings" => Some(Self::UpdateSettings),
            "whitelist_add" => Some(Self::WhitelistAdd),
            "whitelist_remove" => Some(Self::WhitelistRemove),
            "fetch_logs" => Some(Self::FetchLogs),
            "fetch_settings" => Some(Self::FetchSettings),
            _ => None,
        }
    }

    /// True if this command requires the `operator` role or server ownership (`host`).
    pub const fn requires_operator(self) -> bool {
        matches!(
            self,
            Self::CreateBackup
                | Self::UpdateSettings
                | Self::WhitelistAdd
                | Self::WhitelistRemove
                | Self::FetchLogs
                | Self::FetchSettings
        )
    }
}

/// Lifecycle state of a queued host-agent command.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServerCommandStatus {
    /// Waiting for explicit host approval in `gtt-desktop`.
    PendingApproval,
    /// Ready to be pulled by the host agent.
    Queued,
    /// Claimed by the host agent and currently executing.
    Dispatched,
    /// Completed successfully.
    Succeeded,
    /// Denied by the host owner.
    Rejected,
    /// Execution failed on the host.
    Failed,
    /// Expired before completion.
    Expired,
}

impl ServerCommandStatus {
    /// Wire/database string representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PendingApproval => "pending_approval",
            Self::Queued => "queued",
            Self::Dispatched => "dispatched",
            Self::Succeeded => "succeeded",
            Self::Rejected => "rejected",
            Self::Failed => "failed",
            Self::Expired => "expired",
        }
    }

    /// Parse from a wire/database string.
    pub fn from_wire(raw: &str) -> Option<Self> {
        match raw {
            "pending_approval" => Some(Self::PendingApproval),
            "queued" => Some(Self::Queued),
            "dispatched" => Some(Self::Dispatched),
            "succeeded" => Some(Self::Succeeded),
            "rejected" => Some(Self::Rejected),
            "failed" => Some(Self::Failed),
            "expired" => Some(Self::Expired),
            _ => None,
        }
    }
}

/// Validate an overlay IPv4 address for the specified transport mode (`INV-1`, `ADR-024`).
///
/// Rejects loopback, RFC 1918 LAN, link-local, and arbitrary public addresses so only Tailscale
/// CGNAT (`100.64.0.0/10`) or Radmin (`26.0.0.0/8`) addresses cross the wire.
pub fn is_valid_overlay_host(mode: OverlayTransportMode, host: &str) -> bool {
    let Ok(ip) = host.parse::<Ipv4Addr>() else {
        return false;
    };
    let octets = ip.octets();
    match mode {
        OverlayTransportMode::Tailscale => octets[0] == 100 && (octets[1] & 0b1100_0000) == 64,
        OverlayTransportMode::Radmin => octets[0] == 26,
        OverlayTransportMode::None => false,
    }
}

/// Validate a bounded label (1–64 trimmed chars, no ASCII control characters).
pub fn is_valid_panel_label(raw: &str) -> bool {
    let trimmed = raw.trim();
    let count = trimmed.chars().count();
    (1..=MAX_PANEL_LABEL_LEN).contains(&count) && !trimmed.chars().any(char::is_control)
}

/// Validate a Tailscale device-share invite URL returned by `api.tailscale.com`.
pub fn is_valid_tailscale_invite_url(raw: &str) -> bool {
    if raw.len() <= TAILSCALE_INVITE_URL_PREFIX.len() || raw.len() > MAX_TAILSCALE_INVITE_URL_LEN {
        return false;
    }
    raw.starts_with(TAILSCALE_INVITE_URL_PREFIX) && raw.bytes().all(|b| b.is_ascii_graphic())
}

/// Validate a Minecraft: Java Edition username (`^[A-Za-z0-9_]{3,16}$`).
pub fn is_valid_minecraft_username(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    (3..=16).contains(&bytes.len())
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
}

/// Validate a safe Terraria world name (`1..=32` trimmed ASCII letters, digits, spaces, `_`, `-`).
pub fn is_valid_terraria_world_name(raw: &str) -> bool {
    let trimmed = raw.trim();
    let len = trimmed.len();
    (1..=32).contains(&len)
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b' ' | b'_' | b'-'))
}

/// Validate a DNS name safe for display as an overlay hostname.
pub fn is_valid_overlay_dns_name(raw: &str) -> bool {
    let trimmed = raw.trim().trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > MAX_OVERLAY_DNS_LEN {
        return false;
    }
    trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
}

/// Request body for `POST /v1/host-agents` (`contracts.md` §5.15).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegisterHostAgentRequest {
    /// Human-readable PC label (e.g. `"Chris Gaming PC"`).
    pub label: String,
    /// Host OS family.
    pub os_family: HostOsFamily,
}

impl RegisterHostAgentRequest {
    /// Validate field bounds.
    pub fn validate(&self) -> Result<(), ValidationError> {
        if !is_valid_panel_label(&self.label) {
            return Err(ValidationError::InvalidField {
                field: "label",
                issue: "must be 1-64 non-control characters",
            });
        }
        Ok(())
    }
}

/// Response body for `POST /v1/host-agents` (`agent_token` shown once).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisterHostAgentResponse {
    /// Registered agent UUID.
    pub id: String,
    /// Agent label.
    pub label: String,
    /// Host OS family.
    pub os_family: HostOsFamily,
    /// One-time plaintext `gtt_ha_...` bearer token.
    pub agent_token: String,
    /// RFC 3339 creation timestamp.
    pub created_at: String,
}

/// Request body for `POST /v1/servers` (`contracts.md` §5.16).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateSharedServerRequest {
    /// Registered host agent UUID that owns this server directory.
    pub host_agent_id: String,
    /// Unique per-owner slug (`^[a-z][a-z0-9-]{0,31}$`).
    pub slug: String,
    /// Friendly name shown in the web panel (1–64 chars).
    pub display_name: String,
    /// Profile identifier (e.g. `"minecraft-java"`).
    pub game_profile_id: String,
    /// Initial overlay transport mode (defaults to `tailscale`).
    #[serde(default)]
    pub transport_mode: OverlayTransportMode,
    /// Initial remote-start approval mode (defaults to `host_approval_required`).
    #[serde(default)]
    pub approval_mode: ServerApprovalMode,
    /// Optional Radmin VPN network name created by the host (never a password).
    #[serde(default)]
    pub radmin_network_name: Option<String>,
    /// Maximum players advertised (defaults to 20).
    #[serde(default = "default_max_players")]
    pub max_players: u16,
    /// Idle auto-stop delay in minutes (defaults to 15).
    #[serde(default = "default_idle_minutes")]
    pub idle_shutdown_minutes: u16,
}

const fn default_max_players() -> u16 {
    DEFAULT_MAX_PLAYERS
}

const fn default_idle_minutes() -> u16 {
    DEFAULT_IDLE_SHUTDOWN_MINUTES
}

impl CreateSharedServerRequest {
    /// Validate all fields.
    pub fn validate(&self) -> Result<(), ValidationError> {
        if !is_valid_uuid(&self.host_agent_id) {
            return Err(ValidationError::InvalidField {
                field: "host_agent_id",
                issue: "must be a valid UUID",
            });
        }
        if !is_valid_identifier(&self.slug) {
            return Err(ValidationError::InvalidField {
                field: "slug",
                issue: "must match ^[a-z][a-z0-9-]{0,31}$",
            });
        }
        if !is_valid_panel_label(&self.display_name) {
            return Err(ValidationError::InvalidField {
                field: "display_name",
                issue: "must be 1-64 non-control characters",
            });
        }
        if !is_valid_identifier(&self.game_profile_id) {
            return Err(ValidationError::InvalidField {
                field: "game_profile_id",
                issue: "must match ^[a-z][a-z0-9-]{0,31}$",
            });
        }
        if let Some(name) = &self.radmin_network_name {
            if !is_valid_panel_label(name) {
                return Err(ValidationError::InvalidField {
                    field: "radmin_network_name",
                    issue: "must be 1-64 non-control characters",
                });
            }
        }
        if !(1..=MAX_SHARED_SERVER_PLAYERS).contains(&self.max_players) {
            return Err(ValidationError::InvalidField {
                field: "max_players",
                issue: "must be between 1 and 100",
            });
        }
        if !(MIN_IDLE_SHUTDOWN_MINUTES..=MAX_IDLE_SHUTDOWN_MINUTES)
            .contains(&self.idle_shutdown_minutes)
        {
            return Err(ValidationError::InvalidField {
                field: "idle_shutdown_minutes",
                issue: "must be between 1 and 240",
            });
        }
        Ok(())
    }
}

fn deserialize_double_option<'de, D>(deserializer: D) -> Result<Option<Option<String>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Option::<String>::deserialize(deserializer).map(Some)
}

/// Request body for `PATCH /v1/servers/{id}` (`contracts.md` §5.16).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateSharedServerRequest {
    /// Updated display name.
    pub display_name: Option<String>,
    /// Updated transport mode.
    pub transport_mode: Option<OverlayTransportMode>,
    /// Updated approval mode.
    pub approval_mode: Option<ServerApprovalMode>,
    /// Updated Radmin VPN network name (`None` = unchanged, `Some(None)` = clear, `Some(Some(s))` = set).
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub radmin_network_name: Option<Option<String>>,
    /// Updated max players.
    pub max_players: Option<u16>,
    /// Updated idle auto-stop minutes.
    pub idle_shutdown_minutes: Option<u16>,
}

impl UpdateSharedServerRequest {
    /// Validate supplied patch fields.
    pub fn validate(&self) -> Result<(), ValidationError> {
        if let Some(name) = &self.display_name {
            if !is_valid_panel_label(name) {
                return Err(ValidationError::InvalidField {
                    field: "display_name",
                    issue: "must be 1-64 non-control characters",
                });
            }
        }
        if let Some(Some(radmin)) = &self.radmin_network_name {
            if !is_valid_panel_label(radmin) {
                return Err(ValidationError::InvalidField {
                    field: "radmin_network_name",
                    issue: "must be 1-64 non-control characters",
                });
            }
        }
        if let Some(max_p) = self.max_players {
            if !(1..=MAX_SHARED_SERVER_PLAYERS).contains(&max_p) {
                return Err(ValidationError::InvalidField {
                    field: "max_players",
                    issue: "must be between 1 and 100",
                });
            }
        }
        if let Some(idle) = self.idle_shutdown_minutes {
            if !(MIN_IDLE_SHUTDOWN_MINUTES..=MAX_IDLE_SHUTDOWN_MINUTES).contains(&idle) {
                return Err(ValidationError::InvalidField {
                    field: "idle_shutdown_minutes",
                    issue: "must be between 1 and 240",
                });
            }
        }
        Ok(())
    }
}

/// Overlay connection info surfaced to authorized members of a shared server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharedServerConnectDto {
    /// Active overlay transport mode.
    pub transport_mode: OverlayTransportMode,
    /// Validated overlay IPv4 (`100.x.y.z` or `26.x.y.z`), if running/reported.
    pub overlay_host: Option<String>,
    /// Optional Tailscale MagicDNS hostname.
    pub overlay_dns_name: Option<String>,
    /// Exposed overlay port (1024–65535), if reported.
    pub overlay_port: Option<u16>,
    /// Radmin VPN network name (never a password).
    pub radmin_network_name: Option<String>,
    /// Copy-ready `<overlay_host>:<overlay_port>` string, if both are present.
    pub display_address: Option<String>,
    /// Mandatory honest security disclosure for the active transport.
    pub security_note: String,
}

/// Shared server card / detail payload returned by `/v1/servers*`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharedServerDto {
    /// Server UUID.
    pub id: String,
    /// Owner user UUID.
    pub owner_id: String,
    /// Host agent UUID.
    pub host_agent_id: String,
    /// Host agent display label.
    pub host_label: String,
    /// Host OS family.
    pub host_os_family: HostOsFamily,
    /// Caller's role on this server (`"host"`, `"operator"`, `"starter"`, or `"viewer"`).
    pub caller_role: String,
    /// True if caller may submit `start_server` / `stop_server` commands.
    pub can_control_power: bool,
    /// True if caller may submit operator commands (backups, safe settings, whitelist, logs).
    #[serde(default)]
    pub can_operate: bool,
    /// Unique per-owner slug.
    pub slug: String,
    /// Friendly display name.
    pub display_name: String,
    /// Game profile identifier.
    pub game_profile_id: String,
    /// Game profile version.
    pub profile_version: i32,
    /// Reported server version string (e.g. `"1.21.4"`), if known.
    pub server_version: Option<String>,
    /// Approval policy for friend start requests.
    pub approval_mode: ServerApprovalMode,
    /// Whether the backing host agent heartbeated within [`HOST_HEARTBEAT_STALE_SECS`].
    pub host_online: bool,
    /// Last reported runtime state.
    pub runtime_state: ServerRuntimeState,
    /// Effective display state (overrides stale hosts to `host_offline`).
    pub effective_state: EffectiveServerState,
    /// Last reported player count (observed or confirmed depending on `status_message`).
    pub player_count: i32,
    /// Configured max players.
    pub max_players: i32,
    /// Idle auto-stop timeout in minutes.
    pub idle_shutdown_minutes: i32,
    /// Short honest status note.
    pub status_message: Option<String>,
    /// Last status timestamp (RFC 3339), if any.
    pub last_status_at: Option<String>,
    /// Connection instructions and overlay address.
    pub connect: SharedServerConnectDto,
}

/// Request body for `POST /v1/servers/{id}/invites` (`contracts.md` §5.17).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateServerInviteRequest {
    /// Role assigned to friends who claim this invite.
    #[serde(default)]
    pub granted_role: ServerMemberRole,
    /// Maximum claims (1–50).
    #[serde(default = "default_max_claims")]
    pub max_claims: i32,
    /// Expiry in seconds (60–604800).
    #[serde(default = "default_invite_ttl")]
    pub expires_in_seconds: i64,
}

const fn default_max_claims() -> i32 {
    10
}

const fn default_invite_ttl() -> i64 {
    86_400
}

impl CreateServerInviteRequest {
    /// Validate invite bounds.
    pub fn validate(&self) -> Result<(), ValidationError> {
        if !(1..=50).contains(&self.max_claims) {
            return Err(ValidationError::InvalidField {
                field: "max_claims",
                issue: "must be between 1 and 50",
            });
        }
        if !(60..=604_800).contains(&self.expires_in_seconds) {
            return Err(ValidationError::InvalidField {
                field: "expires_in_seconds",
                issue: "must be between 60 and 604800",
            });
        }
        Ok(())
    }
}

/// Response body for `POST /v1/servers/{id}/invites` (`secret` shown once).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerInviteResponse {
    /// Invite UUID.
    pub id: String,
    /// Server UUID.
    pub server_id: String,
    /// Plaintext `gtt_sinv_...` secret (returned once).
    pub secret: String,
    /// Role granted upon claim.
    pub granted_role: ServerMemberRole,
    /// Maximum claims.
    pub max_claims: i32,
    /// Expiration timestamp (RFC 3339).
    pub expires_at: String,
}

/// Request body for `POST /v1/server-invites/claim`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClaimServerInviteRequest {
    /// Plaintext `gtt_sinv_...` invite secret.
    pub secret: String,
}

impl ClaimServerInviteRequest {
    /// Validate secret prefix, length, and visible ASCII alphabet.
    pub fn validate(&self) -> Result<(), ValidationError> {
        if !self.secret.starts_with(SERVER_INVITE_PREFIX) {
            return Err(ValidationError::InvalidField {
                field: "secret",
                issue: "must begin with gtt_sinv_",
            });
        }
        let body = self.secret.trim_start_matches(SERVER_INVITE_PREFIX);
        if !(16..=86).contains(&body.len())
            || !body
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(ValidationError::InvalidField {
                field: "secret",
                issue: "invalid server invite format",
            });
        }
        Ok(())
    }
}

/// Request body for `PATCH /v1/servers/{id}/members/{user_id}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateServerMemberRoleRequest {
    /// New role for the member.
    pub role: ServerMemberRole,
}

/// Member record returned by `GET /v1/servers/{id}/members`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerMemberDto {
    /// Membership UUID.
    pub id: String,
    /// Server UUID.
    pub server_id: String,
    /// Member user UUID.
    pub user_id: String,
    /// Member display name, if set.
    pub display_name: Option<String>,
    /// Assigned role.
    pub role: ServerMemberRole,
    /// RFC 3339 creation timestamp.
    pub created_at: String,
}

/// Strictly allow-listed safe `server.properties` fields mutable via an `update_settings`
/// operator command or returned via `fetch_settings` (`GAME-008`, `SRV-004`, `SRV-015`).
///
/// Protected keys (`server-ip`, `server-port`, `enable-rcon`, `enable-query`, `eula`) are
/// structurally unrepresentable and rejected by `#[serde(deny_unknown_fields)]`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperatorSettingsPatch {
    /// Server MOTD (0–59 non-control characters).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub motd: Option<String>,
    /// Maximum concurrent players (`1..=100`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_players: Option<u16>,
    /// Difficulty (`peaceful`, `easy`, `normal`, `hard`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub difficulty: Option<String>,
    /// Default gamemode (`survival`, `creative`, `adventure`, `spectator`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gamemode: Option<String>,
    /// Hardcore mode (spectator on death).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hardcore: Option<bool>,
    /// Force default gamemode on every join.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub force_gamemode: Option<bool>,
    /// Whether player-vs-player damage is enabled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pvp: Option<bool>,
    /// Allow flight in survival mode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_flight: Option<bool>,
    /// Enable command blocks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enable_command_block: Option<bool>,
    /// Spawn protection radius (`0..=64`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spawn_protection: Option<u16>,
    /// World seed (0–128 non-control characters).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub level_seed: Option<String>,
    /// World generator preset (`minecraft:normal`, `minecraft:flat`, etc.).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub level_type: Option<String>,
    /// Generate structures (villages, temples, etc.).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generate_structures: Option<bool>,
    /// Allow travel to the Nether.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_nether: Option<bool>,
    /// Spawn passive animals.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spawn_animals: Option<bool>,
    /// Spawn hostile monsters.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spawn_monsters: Option<bool>,
    /// Spawn villagers/NPCs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spawn_npcs: Option<bool>,
    /// Chunk view distance (`2..=32`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub view_distance: Option<u8>,
    /// Chunk simulation distance (`3..=32`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub simulation_distance: Option<u8>,
    /// Entity broadcast range percentage (`10..=1000`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entity_broadcast_range_percentage: Option<u16>,
    /// Kick idle players after N minutes (`0..=1440`, `0` = disabled).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub player_idle_timeout: Option<u16>,
    /// Whether whitelist filtering is enabled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub white_list: Option<bool>,
    /// Whether whitelist changes immediately disconnect unlisted players.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enforce_whitelist: Option<bool>,
    /// Whether Mojang online-mode verification is enabled (`SRV-013`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub online_mode: Option<bool>,
    /// Require clients to accept the server resource pack.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub require_resource_pack: Option<bool>,
    /// Optional HTTPS resource pack URL (empty string clears it).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_pack: Option<String>,
    /// Optional 40-char hex SHA-1 digest for `resource_pack` (empty string clears it).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_pack_sha1: Option<String>,
}

impl OperatorSettingsPatch {
    /// True if no fields are set in this patch.
    pub fn is_empty(&self) -> bool {
        self.motd.is_none()
            && self.max_players.is_none()
            && self.difficulty.is_none()
            && self.gamemode.is_none()
            && self.hardcore.is_none()
            && self.force_gamemode.is_none()
            && self.pvp.is_none()
            && self.allow_flight.is_none()
            && self.enable_command_block.is_none()
            && self.spawn_protection.is_none()
            && self.level_seed.is_none()
            && self.level_type.is_none()
            && self.generate_structures.is_none()
            && self.allow_nether.is_none()
            && self.spawn_animals.is_none()
            && self.spawn_monsters.is_none()
            && self.spawn_npcs.is_none()
            && self.view_distance.is_none()
            && self.simulation_distance.is_none()
            && self.entity_broadcast_range_percentage.is_none()
            && self.player_idle_timeout.is_none()
            && self.white_list.is_none()
            && self.enforce_whitelist.is_none()
            && self.online_mode.is_none()
            && self.require_resource_pack.is_none()
            && self.resource_pack.is_none()
            && self.resource_pack_sha1.is_none()
    }

    /// Validate all supplied allow-listed settings values.
    pub fn validate(&self) -> Result<(), ValidationError> {
        if self.is_empty() {
            return Err(ValidationError::InvalidField {
                field: "payload.settings",
                issue: "must specify at least one allow-listed setting",
            });
        }
        if let Some(motd) = &self.motd {
            let count = motd.chars().count();
            if count > 59 || motd.chars().any(char::is_control) {
                return Err(ValidationError::InvalidField {
                    field: "payload.settings.motd",
                    issue: "must be 0-59 non-control characters",
                });
            }
        }
        if let Some(max_p) = self.max_players {
            if !(1..=MAX_SHARED_SERVER_PLAYERS).contains(&max_p) {
                return Err(ValidationError::InvalidField {
                    field: "payload.settings.max_players",
                    issue: "must be between 1 and 100",
                });
            }
        }
        if let Some(diff) = &self.difficulty {
            if !matches!(diff.as_str(), "peaceful" | "easy" | "normal" | "hard") {
                return Err(ValidationError::InvalidField {
                    field: "payload.settings.difficulty",
                    issue: "must be peaceful, easy, normal, or hard",
                });
            }
        }
        if let Some(mode) = &self.gamemode {
            if !matches!(
                mode.as_str(),
                "survival" | "creative" | "adventure" | "spectator"
            ) {
                return Err(ValidationError::InvalidField {
                    field: "payload.settings.gamemode",
                    issue: "must be survival, creative, adventure, or spectator",
                });
            }
        }
        if let Some(sp) = self.spawn_protection {
            if sp > 64 {
                return Err(ValidationError::InvalidField {
                    field: "payload.settings.spawn_protection",
                    issue: "must be between 0 and 64",
                });
            }
        }
        if let Some(seed) = &self.level_seed {
            if seed.chars().count() > 128 || seed.chars().any(char::is_control) {
                return Err(ValidationError::InvalidField {
                    field: "payload.settings.level_seed",
                    issue: "must be at most 128 non-control characters",
                });
            }
        }
        if let Some(lt) = &self.level_type {
            if !matches!(
                lt.as_str(),
                "minecraft:normal"
                    | "minecraft:flat"
                    | "minecraft:large_biomes"
                    | "minecraft:amplified"
                    | "minecraft:single_biome_surface"
            ) {
                return Err(ValidationError::InvalidField {
                    field: "payload.settings.level_type",
                    issue: "must be a valid minecraft:* level type",
                });
            }
        }
        if let Some(vd) = self.view_distance {
            if !(2..=32).contains(&vd) {
                return Err(ValidationError::InvalidField {
                    field: "payload.settings.view_distance",
                    issue: "must be between 2 and 32",
                });
            }
        }
        if let Some(sd) = self.simulation_distance {
            if !(3..=32).contains(&sd) {
                return Err(ValidationError::InvalidField {
                    field: "payload.settings.simulation_distance",
                    issue: "must be between 3 and 32",
                });
            }
        }
        if let Some(ebr) = self.entity_broadcast_range_percentage {
            if !(10..=1000).contains(&ebr) {
                return Err(ValidationError::InvalidField {
                    field: "payload.settings.entity_broadcast_range_percentage",
                    issue: "must be between 10 and 1000",
                });
            }
        }
        if let Some(idle) = self.player_idle_timeout {
            if idle > 1440 {
                return Err(ValidationError::InvalidField {
                    field: "payload.settings.player_idle_timeout",
                    issue: "must be between 0 and 1440",
                });
            }
        }
        if let Some(rp) = &self.resource_pack {
            if !rp.is_empty()
                && (!rp.starts_with("https://")
                    || rp.len() <= "https://".len()
                    || rp.len() > 256
                    || !rp.bytes().all(|b| b.is_ascii_graphic()))
            {
                return Err(ValidationError::InvalidField {
                    field: "payload.settings.resource_pack",
                    issue: "must be empty or an https:// URL up to 256 ASCII characters",
                });
            }
        }
        if let Some(sha1) = &self.resource_pack_sha1 {
            if !sha1.is_empty()
                && (sha1.len() != 40 || !sha1.bytes().all(|b| b.is_ascii_hexdigit()))
            {
                return Err(ValidationError::InvalidField {
                    field: "payload.settings.resource_pack_sha1",
                    issue: "must be empty or a 40-character hex SHA-1 digest",
                });
            }
        }
        Ok(())
    }
}

/// Strictly allow-listed safe Terraria `serverconfig.txt` fields mutable via an `update_settings`
/// operator command or returned via `fetch_settings` (`ADR-025`, `SRV-004`, `SRV-005`, `SRV-010`).
///
/// Protected keys (`ip`, `port`, `upnp`, `world`, `worldpath`, `banlist`, `password`) are
/// structurally unrepresentable and rejected by `#[serde(deny_unknown_fields)]`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TerrariaOperatorSettingsPatch {
    /// Server MOTD (0–128 non-control characters).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub motd: Option<String>,
    /// Maximum concurrent players (`1..=100`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_players: Option<u16>,
    /// Safe world display name (`1..=32` ASCII letters, digits, spaces, `_`, `-`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub world_name: Option<String>,
    /// World size for auto-creation (`"small"`, `"medium"`, `"large"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub world_size: Option<String>,
    /// World difficulty (`"classic"`, `"expert"`, `"master"`, `"journey"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub difficulty: Option<String>,
    /// Optional world seed (0–128 non-control characters).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seed: Option<String>,
    /// Enable Terraria built-in cheat protection (`secure=1`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secure: Option<bool>,
    /// Terraria server localization code (`en-US`, `de-DE`, `it-IT`, `fr-FR`, `es-ES`, `ru-RU`, `zh-Hans`, `pt-BR`, `pl-PL`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub language: Option<String>,
    /// NPC stream packet reduction (`0..=60`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub npc_stream: Option<u8>,
    /// Slow liquid settling mode (`slowliquids=1`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slow_liquids: Option<bool>,
}

impl TerrariaOperatorSettingsPatch {
    /// True if no fields are set in this patch.
    pub fn is_empty(&self) -> bool {
        self.motd.is_none()
            && self.max_players.is_none()
            && self.world_name.is_none()
            && self.world_size.is_none()
            && self.difficulty.is_none()
            && self.seed.is_none()
            && self.secure.is_none()
            && self.language.is_none()
            && self.npc_stream.is_none()
            && self.slow_liquids.is_none()
    }

    /// Validate all supplied allow-listed Terraria settings values.
    pub fn validate(&self) -> Result<(), ValidationError> {
        if self.is_empty() {
            return Err(ValidationError::InvalidField {
                field: "payload.terraria_settings",
                issue: "must specify at least one allow-listed Terraria setting",
            });
        }
        if let Some(motd) = &self.motd {
            if motd.chars().count() > 128 || motd.chars().any(char::is_control) {
                return Err(ValidationError::InvalidField {
                    field: "payload.terraria_settings.motd",
                    issue: "must be 0-128 non-control characters",
                });
            }
        }
        if let Some(max_p) = self.max_players {
            if !(1..=MAX_SHARED_SERVER_PLAYERS).contains(&max_p) {
                return Err(ValidationError::InvalidField {
                    field: "payload.terraria_settings.max_players",
                    issue: "must be between 1 and 100",
                });
            }
        }
        if let Some(name) = &self.world_name {
            if !is_valid_terraria_world_name(name) {
                return Err(ValidationError::InvalidField {
                    field: "payload.terraria_settings.world_name",
                    issue: "must be 1-32 ASCII letters, digits, spaces, underscores, or hyphens",
                });
            }
        }
        if let Some(size) = &self.world_size {
            if !matches!(size.as_str(), "small" | "medium" | "large") {
                return Err(ValidationError::InvalidField {
                    field: "payload.terraria_settings.world_size",
                    issue: "must be small, medium, or large",
                });
            }
        }
        if let Some(diff) = &self.difficulty {
            if !matches!(diff.as_str(), "classic" | "expert" | "master" | "journey") {
                return Err(ValidationError::InvalidField {
                    field: "payload.terraria_settings.difficulty",
                    issue: "must be classic, expert, master, or journey",
                });
            }
        }
        if let Some(seed) = &self.seed {
            if seed.chars().count() > 128 || seed.chars().any(char::is_control) {
                return Err(ValidationError::InvalidField {
                    field: "payload.terraria_settings.seed",
                    issue: "must be 0-128 non-control characters",
                });
            }
        }
        if let Some(lang) = &self.language {
            if !matches!(
                lang.as_str(),
                "en-US"
                    | "de-DE"
                    | "it-IT"
                    | "fr-FR"
                    | "es-ES"
                    | "ru-RU"
                    | "zh-Hans"
                    | "pt-BR"
                    | "pl-PL"
            ) {
                return Err(ValidationError::InvalidField {
                    field: "payload.terraria_settings.language",
                    issue: "must be a supported Terraria locale (e.g. en-US)",
                });
            }
        }
        if let Some(npc) = self.npc_stream {
            if npc > 60 {
                return Err(ValidationError::InvalidField {
                    field: "payload.terraria_settings.npc_stream",
                    issue: "must be between 0 and 60",
                });
            }
        }
        Ok(())
    }
}

/// Optional typed parameters attached to an operator [`CreateServerCommandRequest`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerCommandPayload {
    /// Allow-listed Minecraft `server.properties` patch for `update_settings`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settings: Option<OperatorSettingsPatch>,
    /// Allow-listed Terraria `serverconfig.txt` patch for `update_settings` (`ADR-025`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terraria_settings: Option<TerrariaOperatorSettingsPatch>,
    /// Minecraft username (`^[A-Za-z0-9_]{3,16}$`) for `whitelist_add` / `whitelist_remove`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// Maximum redacted log lines (`1..=100`) for `fetch_logs`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_lines: Option<u16>,
}

/// Request body for `POST /v1/servers/{id}/commands` (`contracts.md` §5.19).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateServerCommandRequest {
    /// Command kind.
    pub kind: ServerCommandKind,
    /// Optional typed command payload (required for `update_settings`, `whitelist_add`, `whitelist_remove`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload: Option<ServerCommandPayload>,
}

impl CreateServerCommandRequest {
    /// Validate that `payload` matches `kind` and satisfies all field bounds.
    pub fn validate(&self) -> Result<(), ValidationError> {
        match self.kind {
            ServerCommandKind::StartServer
            | ServerCommandKind::StopServer
            | ServerCommandKind::MintTailscaleInvite
            | ServerCommandKind::CreateBackup
            | ServerCommandKind::FetchSettings => {
                if self.payload.is_some() {
                    return Err(ValidationError::InvalidField {
                        field: "payload",
                        issue: "must be omitted for this command kind",
                    });
                }
            }
            ServerCommandKind::UpdateSettings => {
                let Some(payload) = &self.payload else {
                    return Err(ValidationError::InvalidField {
                        field: "payload",
                        issue: "payload.settings or payload.terraria_settings is required for update_settings",
                    });
                };
                if payload.username.is_some() || payload.max_lines.is_some() {
                    return Err(ValidationError::InvalidField {
                        field: "payload",
                        issue: "only settings or terraria_settings is allowed for update_settings",
                    });
                }
                match (&payload.settings, &payload.terraria_settings) {
                    (Some(settings), None) => settings.validate()?,
                    (None, Some(terraria_settings)) => terraria_settings.validate()?,
                    (Some(_), Some(_)) => {
                        return Err(ValidationError::InvalidField {
                            field: "payload",
                            issue: "cannot specify both settings and terraria_settings",
                        });
                    }
                    (None, None) => {
                        return Err(ValidationError::InvalidField {
                            field: "payload.settings",
                            issue: "settings or terraria_settings is required for update_settings",
                        });
                    }
                }
            }
            ServerCommandKind::WhitelistAdd | ServerCommandKind::WhitelistRemove => {
                let Some(payload) = &self.payload else {
                    return Err(ValidationError::InvalidField {
                        field: "payload",
                        issue: "payload.username is required for whitelist commands",
                    });
                };
                if payload.settings.is_some()
                    || payload.terraria_settings.is_some()
                    || payload.max_lines.is_some()
                {
                    return Err(ValidationError::InvalidField {
                        field: "payload",
                        issue: "only payload.username is allowed for whitelist commands",
                    });
                }
                let Some(username) = &payload.username else {
                    return Err(ValidationError::InvalidField {
                        field: "payload.username",
                        issue: "required for whitelist commands",
                    });
                };
                if !is_valid_minecraft_username(username) {
                    return Err(ValidationError::InvalidField {
                        field: "payload.username",
                        issue: "must match ^[A-Za-z0-9_]{3,16}$",
                    });
                }
            }
            ServerCommandKind::FetchLogs => {
                if let Some(payload) = &self.payload {
                    if payload.settings.is_some()
                        || payload.terraria_settings.is_some()
                        || payload.username.is_some()
                    {
                        return Err(ValidationError::InvalidField {
                            field: "payload",
                            issue: "only payload.max_lines is allowed for fetch_logs",
                        });
                    }
                    if let Some(lines) = payload.max_lines {
                        if !(1..=100).contains(&lines) {
                            return Err(ValidationError::InvalidField {
                                field: "payload.max_lines",
                                issue: "must be between 1 and 100",
                            });
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

/// Request body for `POST /v1/servers/{id}/commands/{cmd_id}/decision`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerCommandDecisionRequest {
    /// `true` to approve (move `pending_approval -> queued`), `false` to reject.
    pub approve: bool,
}

/// Command DTO returned by `/v1/servers/{id}/commands*` and `/internal/v1/host-agents/commands/next`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerCommandDto {
    /// Command UUID.
    pub id: String,
    /// Server UUID.
    pub server_id: String,
    /// Server slug (for host agent dispatch).
    pub server_slug: String,
    /// User UUID who requested the command.
    pub requested_by: String,
    /// Command kind.
    pub kind: ServerCommandKind,
    /// Current command status.
    pub status: ServerCommandStatus,
    /// Optional typed payload for operator commands (`update_settings`, `whitelist_*`, `fetch_logs`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload: Option<ServerCommandPayload>,
    /// Optional short machine-readable result code.
    pub result_code: Option<String>,
    /// One-shot ephemeral Tailscale invite URL (returned once strictly to `requested_by`, never persisted).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ephemeral_tailscale_invite_url: Option<String>,
    /// Optional RAM-only summary (e.g. backup archive label/size; never persisted in PostgreSQL).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ephemeral_summary: Option<String>,
    /// Optional RAM-only IP-redacted log lines returned once to `requested_by` for `fetch_logs`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ephemeral_log_lines: Option<Vec<String>>,
    /// Optional RAM-only allow-listed `server.properties` snapshot returned once for `fetch_settings`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ephemeral_settings: Option<OperatorSettingsPatch>,
    /// Optional RAM-only allow-listed Terraria `serverconfig.txt` snapshot returned once for `fetch_settings`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ephemeral_terraria_settings: Option<TerrariaOperatorSettingsPatch>,
    /// Creation timestamp (RFC 3339).
    pub created_at: String,
    /// Last update timestamp (RFC 3339).
    pub updated_at: String,
    /// Expiration timestamp (RFC 3339).
    pub expires_at: String,
}

/// Single server status entry inside [`HostAgentHeartbeatRequest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostAgentServerReport {
    /// Shared server UUID.
    pub server_id: String,
    /// Current runtime state.
    pub runtime_state: ServerRuntimeState,
    /// Active overlay transport mode.
    pub transport_mode: OverlayTransportMode,
    /// Optional server version string.
    #[serde(default)]
    pub server_version: Option<String>,
    /// Optional validated overlay IPv4 (`100.64.0.0/10` or `26.0.0.0/8`).
    #[serde(default)]
    pub overlay_host: Option<String>,
    /// Optional Tailscale MagicDNS hostname.
    #[serde(default)]
    pub overlay_dns_name: Option<String>,
    /// Optional exposed overlay TCP port (1024–65535).
    #[serde(default)]
    pub overlay_port: Option<u16>,
    /// Optional Radmin network name (never a password).
    #[serde(default)]
    pub radmin_network_name: Option<String>,
    /// Current player count.
    pub player_count: u16,
    /// Configured max players.
    pub max_players: u16,
    /// Optional short honest status note.
    #[serde(default)]
    pub status_message: Option<String>,
}

impl HostAgentServerReport {
    /// Validate overlay fields and bounds (`INV-1`).
    pub fn validate(&self) -> Result<(), ValidationError> {
        if !is_valid_uuid(&self.server_id) {
            return Err(ValidationError::InvalidField {
                field: "server_id",
                issue: "must be a valid UUID",
            });
        }
        if let Some(ver) = &self.server_version {
            if ver.len() > MAX_PANEL_LABEL_LEN || ver.chars().any(char::is_control) {
                return Err(ValidationError::InvalidField {
                    field: "server_version",
                    issue: "must be <= 64 non-control characters",
                });
            }
        }
        if let Some(host) = &self.overlay_host {
            if !is_valid_overlay_host(self.transport_mode, host) {
                return Err(ValidationError::InvalidField {
                    field: "overlay_host",
                    issue: "must be a valid overlay IPv4 for transport_mode (100.64.0.0/10 or 26.0.0.0/8)",
                });
            }
        }
        if let Some(dns) = &self.overlay_dns_name {
            if !is_valid_overlay_dns_name(dns) {
                return Err(ValidationError::InvalidField {
                    field: "overlay_dns_name",
                    issue: "invalid DNS hostname",
                });
            }
        }
        if let Some(port) = self.overlay_port {
            if port < 1024 {
                return Err(ValidationError::InvalidField {
                    field: "overlay_port",
                    issue: "must be between 1024 and 65535",
                });
            }
        }
        if let Some(radmin) = &self.radmin_network_name {
            if !is_valid_panel_label(radmin) {
                return Err(ValidationError::InvalidField {
                    field: "radmin_network_name",
                    issue: "must be 1-64 non-control characters",
                });
            }
        }
        if !(1..=MAX_SHARED_SERVER_PLAYERS).contains(&self.max_players) {
            return Err(ValidationError::InvalidField {
                field: "max_players",
                issue: "must be between 1 and 100",
            });
        }
        if let Some(msg) = &self.status_message {
            if msg.chars().count() > MAX_STATUS_MESSAGE_LEN || msg.chars().any(char::is_control) {
                return Err(ValidationError::InvalidField {
                    field: "status_message",
                    issue: "must be <= 256 non-control characters",
                });
            }
        }
        Ok(())
    }
}

/// Request body for `POST /internal/v1/host-agents/heartbeat` (`contracts.md` §7).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostAgentHeartbeatRequest {
    /// Up to [`MAX_HEARTBEAT_SERVERS`] server status reports.
    pub servers: Vec<HostAgentServerReport>,
}

impl HostAgentHeartbeatRequest {
    /// Validate heartbeat payload.
    pub fn validate(&self) -> Result<(), ValidationError> {
        if self.servers.len() > MAX_HEARTBEAT_SERVERS {
            return Err(ValidationError::InvalidField {
                field: "servers",
                issue: "exceeds maximum of 32 servers per heartbeat",
            });
        }
        for srv in &self.servers {
            srv.validate()?;
        }
        Ok(())
    }
}

/// Response body for `POST /internal/v1/host-agents/heartbeat`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostAgentHeartbeatResponse {
    /// Server timestamp recorded for the heartbeat (RFC 3339).
    pub recorded_at: String,
    /// Number of server rows updated.
    pub updated_servers: usize,
}

/// Response body for `GET /internal/v1/host-agents/commands/next`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostAgentCommandsResponse {
    /// Queued (newly dispatched) and pending-approval commands for this agent.
    pub commands: Vec<ServerCommandDto>,
}

/// Request body for `POST /internal/v1/host-agents/commands/{id}/complete`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompleteServerCommandRequest {
    /// `true` if the command succeeded, `false` if it failed.
    pub succeeded: bool,
    /// Optional short machine-readable result code (e.g. `"manual_invite_required"`).
    #[serde(default)]
    pub result_code: Option<String>,
    /// Optional ephemeral Tailscale invite URL for `mint_tailscale_invite` (never stored in DB).
    #[serde(default)]
    pub invite_url: Option<String>,
    /// Optional bounded human-readable result summary (held in RAM only, never stored in DB).
    #[serde(default)]
    pub result_summary: Option<String>,
    /// Optional IP-redacted log lines for `fetch_logs` (held in RAM only, returned once).
    #[serde(default)]
    pub log_lines: Option<Vec<String>>,
    /// Optional allow-listed `server.properties` snapshot for `fetch_settings` (held in RAM only).
    #[serde(default)]
    pub settings: Option<OperatorSettingsPatch>,
    /// Optional allow-listed Terraria `serverconfig.txt` snapshot for `fetch_settings` (held in RAM only).
    #[serde(default)]
    pub terraria_settings: Option<TerrariaOperatorSettingsPatch>,
}

impl CompleteServerCommandRequest {
    /// Validate result code, optional Tailscale invite URL, summary, log lines, and settings snapshot.
    pub fn validate(&self) -> Result<(), ValidationError> {
        if let Some(code) = &self.result_code {
            if code.is_empty()
                || code.len() > 64
                || !code
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
            {
                return Err(ValidationError::InvalidField {
                    field: "result_code",
                    issue: "must be 1-64 lowercase alphanumeric/_/- characters",
                });
            }
        }
        if let Some(url) = &self.invite_url {
            if !is_valid_tailscale_invite_url(url) {
                return Err(ValidationError::InvalidField {
                    field: "invite_url",
                    issue: "must be a valid https://login.tailscale.com/admin/invite/... URL",
                });
            }
        }
        if let Some(summary) = &self.result_summary {
            if summary.chars().count() > MAX_STATUS_MESSAGE_LEN
                || summary.chars().any(char::is_control)
            {
                return Err(ValidationError::InvalidField {
                    field: "result_summary",
                    issue: "must be <= 256 non-control characters",
                });
            }
        }
        if let Some(lines) = &self.log_lines {
            if lines.len() > MAX_REMOTE_LOG_LINES {
                return Err(ValidationError::InvalidField {
                    field: "log_lines",
                    issue: "exceeds maximum of 100 log lines",
                });
            }
            for line in lines {
                if line.chars().count() > MAX_REMOTE_LOG_LINE_LEN
                    || line.contains('\n')
                    || line.contains('\r')
                {
                    return Err(ValidationError::InvalidField {
                        field: "log_lines",
                        issue: "each log line must be <= 512 single-line characters",
                    });
                }
            }
        }
        if let Some(settings) = &self.settings {
            settings.validate()?;
        }
        if let Some(terraria_settings) = &self.terraria_settings {
            terraria_settings.validate()?;
        }
        Ok(())
    }
}

/// Convenience helper validating an optional RFC 3339 timestamp string.
pub fn is_valid_optional_timestamp(ts: Option<&str>) -> bool {
    ts.is_none_or(is_valid_rfc3339_utc)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::validate::scan_json_for_local_target;

    #[test]
    fn overlay_host_validation_enforces_transport_cidr() {
        assert!(is_valid_overlay_host(
            OverlayTransportMode::Tailscale,
            "100.64.0.1"
        ));
        assert!(is_valid_overlay_host(
            OverlayTransportMode::Tailscale,
            "100.127.255.254"
        ));
        assert!(!is_valid_overlay_host(
            OverlayTransportMode::Tailscale,
            "192.168.1.5"
        ));
        assert!(!is_valid_overlay_host(
            OverlayTransportMode::Tailscale,
            "127.0.0.1"
        ));
        assert!(!is_valid_overlay_host(
            OverlayTransportMode::Tailscale,
            "26.1.2.3"
        ));

        assert!(is_valid_overlay_host(
            OverlayTransportMode::Radmin,
            "26.12.34.56"
        ));
        assert!(!is_valid_overlay_host(
            OverlayTransportMode::Radmin,
            "100.64.0.1"
        ));
        assert!(!is_valid_overlay_host(
            OverlayTransportMode::Radmin,
            "127.0.0.1"
        ));
        assert!(!is_valid_overlay_host(
            OverlayTransportMode::None,
            "100.64.0.1"
        ));
    }

    #[test]
    fn serialized_panel_dtos_contain_no_inv1_forbidden_stems() {
        let req = CreateSharedServerRequest {
            host_agent_id: "550e8400-e29b-41d4-a716-446655440000".to_owned(),
            slug: "survival-smp".to_owned(),
            display_name: "Chris SMP".to_owned(),
            game_profile_id: "minecraft-java".to_owned(),
            transport_mode: OverlayTransportMode::Tailscale,
            approval_mode: ServerApprovalMode::HostApprovalRequired,
            radmin_network_name: Some("chris-lan".to_owned()),
            max_players: 10,
            idle_shutdown_minutes: 15,
        };
        assert!(req.validate().is_ok());
        if let Ok(val) = serde_json::to_value(&req) {
            assert!(scan_json_for_local_target(&val).is_ok());
        }

        let hb = HostAgentHeartbeatRequest {
            servers: vec![HostAgentServerReport {
                server_id: "550e8400-e29b-41d4-a716-446655440001".to_owned(),
                runtime_state: ServerRuntimeState::Online,
                transport_mode: OverlayTransportMode::Radmin,
                server_version: Some("1.21.4".to_owned()),
                overlay_host: Some("26.10.20.30".to_owned()),
                overlay_dns_name: None,
                overlay_port: Some(25565),
                radmin_network_name: Some("chris-lan".to_owned()),
                player_count: 2,
                max_players: 10,
                status_message: Some("Ready".to_owned()),
            }],
        };
        assert!(hb.validate().is_ok());
        if let Ok(val) = serde_json::to_value(&hb) {
            assert!(scan_json_for_local_target(&val).is_ok());
        }
    }

    #[test]
    fn tailscale_invite_url_validation_rejects_non_tailscale_and_whitespace() {
        assert!(is_valid_tailscale_invite_url(
            "https://login.tailscale.com/admin/invite/abcDEF123"
        ));
        assert!(!is_valid_tailscale_invite_url(
            "https://evil.example/admin/invite/abc"
        ));
        assert!(!is_valid_tailscale_invite_url(
            "https://login.tailscale.com/admin/invite/"
        ));
        assert!(!is_valid_tailscale_invite_url(
            "https://login.tailscale.com/admin/invite/abc def"
        ));
    }

    #[test]
    fn rejects_invalid_claim_secret_and_complete_result_code() {
        let bad = ClaimServerInviteRequest {
            secret: "gtt_inv_wrong_prefix_1234567890".to_owned(),
        };
        assert!(bad.validate().is_err());

        let good = ClaimServerInviteRequest {
            secret: "gtt_sinv_AbCdEfGhIjKlMnOpQrStUv".to_owned(),
        };
        assert!(good.validate().is_ok());

        let bad_complete = CompleteServerCommandRequest {
            succeeded: false,
            result_code: Some("UPPER CASE!".to_owned()),
            invite_url: None,
            result_summary: None,
            log_lines: None,
            settings: None,
            terraria_settings: None,
        };
        assert!(bad_complete.validate().is_err());
    }

    #[test]
    fn operator_command_payload_validation_enforces_allowlist_and_bounds() {
        let ok_settings = CreateServerCommandRequest {
            kind: ServerCommandKind::UpdateSettings,
            payload: Some(ServerCommandPayload {
                settings: Some(OperatorSettingsPatch {
                    motd: Some("Friday Survival".to_owned()),
                    max_players: Some(12),
                    difficulty: Some("normal".to_owned()),
                    gamemode: Some("survival".to_owned()),
                    hardcore: Some(false),
                    view_distance: Some(12),
                    simulation_distance: Some(8),
                    level_type: Some("minecraft:normal".to_owned()),
                    pvp: Some(true),
                    white_list: Some(true),
                    enforce_whitelist: Some(true),
                    online_mode: Some(true),
                    ..OperatorSettingsPatch::default()
                }),
                terraria_settings: None,
                username: None,
                max_lines: None,
            }),
        };
        assert!(ok_settings.validate().is_ok());

        let ok_terraria = CreateServerCommandRequest {
            kind: ServerCommandKind::UpdateSettings,
            payload: Some(ServerCommandPayload {
                settings: None,
                terraria_settings: Some(TerrariaOperatorSettingsPatch {
                    motd: Some("Friday Terraria Co-op".to_owned()),
                    max_players: Some(8),
                    world_name: Some("Crimson Realm".to_owned()),
                    world_size: Some("medium".to_owned()),
                    difficulty: Some("expert".to_owned()),
                    seed: Some("for the worthy".to_owned()),
                    secure: Some(true),
                    language: Some("en-US".to_owned()),
                    npc_stream: Some(60),
                    slow_liquids: Some(false),
                }),
                username: None,
                max_lines: None,
            }),
        };
        assert!(ok_terraria.validate().is_ok());

        // Specifying both Minecraft and Terraria settings in one command must fail.
        let both_settings = CreateServerCommandRequest {
            kind: ServerCommandKind::UpdateSettings,
            payload: Some(ServerCommandPayload {
                settings: Some(OperatorSettingsPatch {
                    motd: Some("MC".to_owned()),
                    ..OperatorSettingsPatch::default()
                }),
                terraria_settings: Some(TerrariaOperatorSettingsPatch {
                    motd: Some("TR".to_owned()),
                    ..TerrariaOperatorSettingsPatch::default()
                }),
                username: None,
                max_lines: None,
            }),
        };
        assert!(both_settings.validate().is_err());

        // Protected Terraria keys (upnp, ip, port, password, worldpath) must fail deserialization.
        for bad_json in [
            r#"{"kind":"update_settings","payload":{"terraria_settings":{"upnp":1}}}"#,
            r#"{"kind":"update_settings","payload":{"terraria_settings":{"ip":"0.0.0.0"}}}"#,
            r#"{"kind":"update_settings","payload":{"terraria_settings":{"port":7777}}}"#,
            r#"{"kind":"update_settings","payload":{"terraria_settings":{"password":"secret"}}}"#,
            r#"{"kind":"update_settings","payload":{"terraria_settings":{"worldpath":"C:\\Windows"}}}"#,
        ] {
            let parsed: Result<CreateServerCommandRequest, _> = serde_json::from_str(bad_json);
            assert!(parsed.is_err(), "expected rejection for {bad_json}");
        }

        let ok_fetch_settings = CreateServerCommandRequest {
            kind: ServerCommandKind::FetchSettings,
            payload: None,
        };
        assert!(ok_fetch_settings.validate().is_ok());

        // Insecure http:// resource_pack must fail validation.
        let bad_rp = OperatorSettingsPatch {
            resource_pack: Some("http://insecure.example/pack.zip".to_owned()),
            ..OperatorSettingsPatch::default()
        };
        assert!(bad_rp.validate().is_err());

        // Unknown / protected keys like enable_rcon must fail deserialization.
        let bad_rcon: Result<CreateServerCommandRequest, _> = serde_json::from_str(
            r#"{"kind":"update_settings","payload":{"settings":{"enable_rcon":true}}}"#,
        );
        assert!(bad_rcon.is_err());

        // Invalid Minecraft username rejected.
        let bad_user = CreateServerCommandRequest {
            kind: ServerCommandKind::WhitelistAdd,
            payload: Some(ServerCommandPayload {
                settings: None,
                terraria_settings: None,
                username: Some("bad user!".to_owned()),
                max_lines: None,
            }),
        };
        assert!(bad_user.validate().is_err());

        // Valid whitelist add & fetch logs accepted.
        let ok_user = CreateServerCommandRequest {
            kind: ServerCommandKind::WhitelistAdd,
            payload: Some(ServerCommandPayload {
                settings: None,
                terraria_settings: None,
                username: Some("Steve_01".to_owned()),
                max_lines: None,
            }),
        };
        assert!(ok_user.validate().is_ok());

        let ok_logs = CreateServerCommandRequest {
            kind: ServerCommandKind::FetchLogs,
            payload: Some(ServerCommandPayload {
                settings: None,
                terraria_settings: None,
                username: None,
                max_lines: Some(50),
            }),
        };
        assert!(ok_logs.validate().is_ok());

        // Payload on create_backup is rejected.
        let bad_backup = CreateServerCommandRequest {
            kind: ServerCommandKind::CreateBackup,
            payload: Some(ServerCommandPayload {
                settings: None,
                terraria_settings: None,
                username: Some("Steve".to_owned()),
                max_lines: None,
            }),
        };
        assert!(bad_backup.validate().is_err());
    }

    #[test]
    fn effective_state_overrides_stale_host_to_host_offline() {
        assert_eq!(
            EffectiveServerState::derive(false, ServerRuntimeState::Online),
            EffectiveServerState::HostOffline
        );
        assert_eq!(
            EffectiveServerState::derive(true, ServerRuntimeState::Online),
            EffectiveServerState::Online
        );
    }

    #[test]
    fn update_request_distinguishes_omitted_null_and_set_radmin_name() {
        let omitted: Result<UpdateSharedServerRequest, _> = serde_json::from_str("{}");
        assert!(omitted
            .as_ref()
            .is_ok_and(|u| u.radmin_network_name.is_none()));

        let cleared: Result<UpdateSharedServerRequest, _> =
            serde_json::from_str(r#"{"radmin_network_name": null}"#);
        assert_eq!(cleared.ok().and_then(|u| u.radmin_network_name), Some(None));

        let set: Result<UpdateSharedServerRequest, _> =
            serde_json::from_str(r#"{"radmin_network_name": "friends-room"}"#);
        assert_eq!(
            set.ok().and_then(|u| u.radmin_network_name),
            Some(Some("friends-room".to_owned()))
        );
    }
}
