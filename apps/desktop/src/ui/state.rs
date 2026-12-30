//! Headless-testable state model, error catalog, verbatim privacy disclosures, and validation
//! rules for the native `gtt-desktop` application (`T-080`–`T-088`, `T-134`, `DESIGN.md`).

use std::collections::BTreeMap;
use std::time::Instant;

use gtt_profiles::Profile;

use crate::engine_bridge::{EngineStatusSnapshotDto, ManagedServerActionResponseDto};
use crate::ui::commands::{extract_settings_map, tmodloader_list_mods_cmd};
use crate::ui::theme::ThemeMode;
use crate::ui::worker::{OverviewBundle, ServerLiveBundle, WorkerCommand};

/// Verbatim onboarding encryption disclosure required by `docs/privacy-notice.md` §5.1
/// (`PRIV-005`, `SEC-011`).
pub const ONBOARDING_ENCRYPTION_DISCLOSURE: &str = "\
How Your Game Traffic is Handled\n\n\
We connect your friends to your game server through high-speed relay servers so you don't have to \
configure your home router or expose your home IP address.\n\n\
What you should know:\n\
- Encrypted Tunnel: The connection between your computer and our relay is fully encrypted (TLS 1.3).\n\
- Game Traffic Visibility: Because standard game clients (like Minecraft and Terraria) connect \
without tunnel encryption, game traffic is visible to the relay while in transit. This is not \
end-to-end encrypted.\n\
- Privacy Guarantee: We never see or store your local IP address or port, guest IP addresses are \
masked, and we never sell or log your gameplay.";

/// Verbatim sharing callout from `docs/privacy-notice.md` §5.2 (`PRIV-005`, `SEC-011`).
pub const SHARING_PRIVACY_NOTE: &str = "\
Guests connect to a public relay address using an invitation link. Traffic between guests and the \
relay uses standard game networking. Do not enter passwords or sensitive personal details in \
in-game chat while using public relays.";

/// Verbatim retention summary from `docs/privacy-notice.md` §5.3 (`PRIV-003`, `PRIV-005`).
pub const RETENTION_POLICY_SUMMARY: &str = "\
- Guest Connections: Kept for 24 hours after leaving, then permanently deleted.\n\
- Tunnel History: Automatically purged 30 days after stopping.\n\
- Zero Tracking: No tracking cookies, advertising IDs, or behavioral analytics are collected.";

/// Official Minecraft EULA URL (`SRV-015`).
pub const MINECRAFT_EULA_URL: &str = "https://aka.ms/MinecraftEULA";

/// All primary navigation views in the desktop shell.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NavView {
    /// First-run onboarding & encryption disclosure (`UX-001`, `FR-001`).
    Onboarding,
    /// Multi-server hub & per-server manager (`ADR-024`, `ADR-025`, `ADR-026`).
    MyServers,
    /// Managed game server provisioning & 4th indicator (`T-088`, `SRV-001..SRV-018`).
    ManagedServer,
    /// Minecraft `server.properties` & Terraria `serverconfig.txt` editor.
    ServerProperties,
    /// Live redacted server console & whitelist manager (`SRV-011`).
    ServerConsole,
    /// Game profile selection & local port mappings (`T-082`, `FR-002`, `GAME-008`).
    LocalConfig,
    /// Dual overlay network: Tailscale Node Sharing & Radmin VPN Assisted Mode (`ADR-022`, `ADR-024`).
    OverlayNetwork,
    /// Control-plane remote Web Panel pairing & start approval queue (`ADR-024`).
    WebPanel,
    /// 3-part independent status Relay Tunnel dashboard (`T-083`, `UX-002`, `UX-006`).
    RelayTunnel,
    /// Scoped expiring invitations & guest admissions (`T-084`).
    Invitations,
    /// Guided diagnostic checks, plain-language error catalog, redacted diagnostics (`T-085`).
    Troubleshooter,
    /// Account sign-in/sign-out, privacy disclosure, and theme settings (`T-081`, `UX-007`).
    AccountPrivacy,
}

impl NavView {
    /// Ordered sidebar navigation entries (excluding the first-run onboarding gate).
    pub const SIDEBAR_ORDER: &'static [Self] = &[
        Self::MyServers,
        Self::ManagedServer,
        Self::ServerProperties,
        Self::ServerConsole,
        Self::LocalConfig,
        Self::OverlayNetwork,
        Self::WebPanel,
        Self::RelayTunnel,
        Self::Invitations,
        Self::Troubleshooter,
        Self::AccountPrivacy,
    ];

    /// Display title for the sidebar and top bar.
    pub const fn title(self) -> &'static str {
        match self {
            Self::Onboarding => "Welcome to Game Tunnel",
            Self::MyServers => "My Servers",
            Self::ManagedServer => "Managed Server",
            Self::ServerProperties => "Server Properties",
            Self::ServerConsole => "Whitelist & Console",
            Self::LocalConfig => "Game & Ports",
            Self::OverlayNetwork => "Overlay Network",
            Self::WebPanel => "Web Panel",
            Self::RelayTunnel => "Relay Tunnel",
            Self::Invitations => "Invitations",
            Self::Troubleshooter => "Troubleshooter",
            Self::AccountPrivacy => "Account & Privacy",
        }
    }

    /// Compact icon/prefix shown when the sidebar collapses below 900 px (`DESIGN.md` §5).
    pub const fn short_icon(self) -> &'static str {
        match self {
            Self::Onboarding => "★",
            Self::MyServers => "⊞",
            Self::ManagedServer => "⚙",
            Self::ServerProperties => "☰",
            Self::ServerConsole => ">_",
            Self::LocalConfig => "⇄",
            Self::OverlayNetwork => "◎",
            Self::WebPanel => "▢",
            Self::RelayTunnel => "⇵",
            Self::Invitations => "✉",
            Self::Troubleshooter => "?",
            Self::AccountPrivacy => "☺",
        }
    }

    /// Section grouping shown in the left sidebar.
    pub const fn section(self) -> &'static str {
        match self {
            Self::Onboarding => "Start",
            Self::MyServers
            | Self::ManagedServer
            | Self::ServerProperties
            | Self::ServerConsole
            | Self::LocalConfig => "SERVER",
            Self::OverlayNetwork | Self::WebPanel | Self::RelayTunnel => "NETWORKING",
            Self::Invitations => "SHARING",
            Self::Troubleshooter | Self::AccountPrivacy => "SYSTEM",
        }
    }
}

/// Active sub-tab inside the per-server manager on [`NavView::MyServers`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ServerDetailTab {
    /// Overview, quick controls, and overlay expose actions.
    #[default]
    Overview,
    /// Binary setup / Mojang version download / Terraria & tModLoader installation.
    Setup,
    /// Per-server `server.properties` or `serverconfig.txt`.
    Properties,
    /// Live console, whitelist, and banlist.
    Console,
    /// World backups, restore, and daily backup policy.
    Backups,
    /// tModLoader mods and modpack management (`ADR-026`).
    Mods,
}

/// Active transport tab inside [`NavView::OverlayNetwork`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OverlayTab {
    /// Tailscale Tailnet Node Sharing (`ADR-022`).
    #[default]
    Tailscale,
    /// Radmin VPN Assisted Manual Mode (`ADR-024`).
    Radmin,
}

/// Plain-language error guidance entry (`T-085`, `contracts.md` §3, `FR-015`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ErrorGuidance {
    /// Canonical lowercase error code.
    pub code: &'static str,
    /// Category (`"api"` or `"engine"`).
    pub category: &'static str,
    /// Optional HTTP status code.
    pub http_status: Option<u16>,
    /// Plain-language headline.
    pub title: &'static str,
    /// Plain-language root cause.
    pub cause: &'static str,
    /// Concrete next action for the host.
    pub action: &'static str,
    /// Primary action button label.
    pub action_label: &'static str,
}

/// All 12 required contract error codes (`contracts.md` §3).
pub const REQUIRED_CONTRACT_ERROR_CODES: &[&str] = &[
    "unauthenticated",
    "forbidden",
    "not_found",
    "validation_failed",
    "conflict",
    "idempotency_mismatch",
    "rate_limited",
    "quota_exceeded",
    "invitation_invalid",
    "relay_unavailable",
    "client_upgrade_required",
    "internal",
];

/// All 13 required engine and managed-server failure classes (`T-085`, `T-088`).
pub const REQUIRED_ENGINE_FAILURE_CLASSES: &[&str] = &[
    "udp_blocked",
    "local_server_down",
    "local_server_wrong_bind",
    "optional_port_disabled",
    "token_expired",
    "handshake_failed",
    "grace_period_expired",
    "srv_download_failed",
    "srv_verification_failed",
    "srv_terms_not_accepted",
    "srv_disk_space_insufficient",
    "srv_process_crashed",
    "srv_restart_limit_reached",
];

/// Complete plain-language error guidance catalog (`T-085`).
pub const ERROR_CATALOG: &[ErrorGuidance] = &[
    ErrorGuidance {
        code: "unauthenticated",
        category: "api",
        http_status: Some(401),
        title: "Sign-in required or session expired",
        cause: "Your sign-in session has expired or was signed out on another device.",
        action: "Sign in again through your system web browser to continue hosting.",
        action_label: "Sign In Again",
    },
    ErrorGuidance {
        code: "forbidden",
        category: "api",
        http_status: Some(403),
        title: "This account can't create or run tunnels",
        cause: "Your account is currently suspended or restricted from starting relay sessions.",
        action: "Contact support with your request ID if you believe this restriction was applied in error.",
        action_label: "Contact Support",
    },
    ErrorGuidance {
        code: "not_found",
        category: "api",
        http_status: Some(404),
        title: "Tunnel or invitation no longer exists",
        cause: "The requested tunnel, invitation, or admission was stopped, deleted, or belongs to another account.",
        action: "Refresh your tunnel list or create a new tunnel from Game & Ports.",
        action_label: "Refresh Workspace",
    },
    ErrorGuidance {
        code: "validation_failed",
        category: "api",
        http_status: Some(400),
        title: "Configuration settings need attention",
        cause: "One or more fields (such as port range, host address, or invitation expiry) did not pass validation.",
        action: "Review the highlighted fields, enter a valid port (1-65535) or loopback address (127.0.0.1), and save again.",
        action_label: "Review Fields",
    },
    ErrorGuidance {
        code: "conflict",
        category: "api",
        http_status: Some(409),
        title: "Action conflicts with current tunnel state",
        cause: "The tunnel is already stopping, stopped, or in a state that does not allow this operation right now.",
        action: "Wait for the current state transition to finish, or start a fresh tunnel session.",
        action_label: "Reload Tunnel State",
    },
    ErrorGuidance {
        code: "idempotency_mismatch",
        category: "api",
        http_status: Some(422),
        title: "Duplicate request had different settings",
        cause: "A retry reused an existing operation key while changing the tunnel or invitation parameters.",
        action: "Submit the action again as a new request without modifying settings mid-flight.",
        action_label: "Retry Clean Request",
    },
    ErrorGuidance {
        code: "rate_limited",
        category: "api",
        http_status: Some(429),
        title: "Too many requests in a short time",
        cause: "You or a guest sent requests faster than the rate limit allows.",
        action: "Wait a moment for the cooldown timer to finish, then try again.",
        action_label: "Wait & Retry",
    },
    ErrorGuidance {
        code: "quota_exceeded",
        category: "api",
        http_status: Some(403),
        title: "You've reached your active tunnel or data limit",
        cause: "Your account has reached its maximum concurrent tunnels or monthly relay egress allowance.",
        action: "Stop an existing active tunnel or wait for your quota cycle to reset before starting another.",
        action_label: "Manage Active Tunnels",
    },
    ErrorGuidance {
        code: "invitation_invalid",
        category: "api",
        http_status: Some(400),
        title: "This invitation isn't valid",
        cause: "The invitation link has expired, was revoked by the host, reached its maximum claims, or was mistyped.",
        action: "Ask the host to generate and share a fresh invitation link.",
        action_label: "Create New Invitation",
    },
    ErrorGuidance {
        code: "relay_unavailable",
        category: "api",
        http_status: Some(503),
        title: "We can't reach a connection server right now",
        cause: "No healthy relay server with available port capacity is reachable in your region.",
        action: "Click Retry to request another relay allocation, or use Overlay Network (Tailscale/Radmin).",
        action_label: "Retry Connection",
    },
    ErrorGuidance {
        code: "client_upgrade_required",
        category: "api",
        http_status: Some(426),
        title: "App update required to connect",
        cause: "This version of the desktop app is older than the minimum protocol version supported by the relay.",
        action: "Download and verify the latest signed release, then restart the app.",
        action_label: "Check for Updates",
    },
    ErrorGuidance {
        code: "internal",
        category: "api",
        http_status: Some(500),
        title: "Something went wrong on our side",
        cause: "The control plane encountered an unexpected server error while processing your request.",
        action: "Try the action again in a few seconds. If it continues, export a redacted diagnostics bundle.",
        action_label: "Export Diagnostics",
    },
    ErrorGuidance {
        code: "udp_blocked",
        category: "engine",
        http_status: None,
        title: "Your network is blocking outbound UDP traffic",
        cause: "A local firewall, campus network, or router blocked the outbound QUIC/UDP connection to the relay.",
        action: "Allow outbound UDP port 4433 in Windows Defender Firewall, or switch to a less restrictive network.",
        action_label: "Run Troubleshooter",
    },
    ErrorGuidance {
        code: "local_server_down",
        category: "engine",
        http_status: None,
        title: "Nothing is answering at your local server port",
        cause: "The L0 probe could not connect to your configured local game server address and port.",
        action: "Start your dedicated game server first, verify its port matches Game & Ports, and click Probe Again.",
        action_label: "Check Server Again",
    },
    ErrorGuidance {
        code: "local_server_wrong_bind",
        category: "engine",
        http_status: None,
        title: "Game server may be listening on a different address",
        cause: "Loopback (127.0.0.1) refused the connection because the game server is bound to a specific LAN interface.",
        action: "Set server-ip to blank or 127.0.0.1 in your server config, or update Local Host and confirm.",
        action_label: "Edit Local Target",
    },
    ErrorGuidance {
        code: "optional_port_disabled",
        category: "engine",
        http_status: None,
        title: "Optional Query or RCON port is off by default",
        cause: "Optional administrative and status ports (RCON, Query, SourceTV) stay disabled by default for security.",
        action: "Open Game & Ports and explicitly enable the optional mapping only if you intend to expose it.",
        action_label: "Configure Mappings",
    },
    ErrorGuidance {
        code: "token_expired",
        category: "engine",
        http_status: None,
        title: "Relay allocation token expired",
        cause: "The short-lived allocation token expired while your computer was asleep or disconnected.",
        action: "Click Start Tunnel to request a fresh allocation token and reconnect.",
        action_label: "Reconnect Tunnel",
    },
    ErrorGuidance {
        code: "handshake_failed",
        category: "engine",
        http_status: None,
        title: "Encrypted relay handshake timed out",
        cause: "The TLS 1.3 / QUIC handshake with the relay did not complete within the connection timeout.",
        action: "Check your internet connection and system clock accuracy, then click Retry.",
        action_label: "Retry Handshake",
    },
    ErrorGuidance {
        code: "grace_period_expired",
        category: "engine",
        http_status: None,
        title: "Network interruption exceeded the reconnect window",
        cause: "Your connection was offline longer than the 30-second relay grace period, so the public port was released.",
        action: "Start the tunnel again and share the new public address with your guests if the port changed.",
        action_label: "Start Tunnel Again",
    },
    ErrorGuidance {
        code: "srv_download_failed",
        category: "engine",
        http_status: None,
        title: "Managed server download could not complete",
        cause: "The official server archive or Java runtime download was interrupted before completion.",
        action: "Check your internet connection and retry provisioning from a clean download.",
        action_label: "Retry Provisioning",
    },
    ErrorGuidance {
        code: "srv_verification_failed",
        category: "engine",
        http_status: None,
        title: "Downloaded server file failed cryptographic verification",
        cause: "The downloaded artifact's hash did not match the pinned official manifest. The file was discarded and never executed.",
        action: "Do not run unverified binaries. Fetch a fresh copy from the official release channel.",
        action_label: "Discard & Retry",
    },
    ErrorGuidance {
        code: "srv_terms_not_accepted",
        category: "engine",
        http_status: None,
        title: "Game server EULA confirmation is required",
        cause: "The app cannot accept the Minecraft End User License Agreement on your behalf.",
        action: "Review the official EULA link and check the host confirmation box before provisioning.",
        action_label: "Confirm EULA Terms",
    },
    ErrorGuidance {
        code: "srv_disk_space_insufficient",
        category: "engine",
        http_status: None,
        title: "Not enough free disk space for managed server",
        cause: "The per-user server directory requires at least 500 MB free for the runtime, jar, and world backups.",
        action: "Free up disk space on your local drive and retry provisioning.",
        action_label: "Retry After Freeing Space",
    },
    ErrorGuidance {
        code: "srv_process_crashed",
        category: "engine",
        http_status: None,
        title: "Managed game server exited unexpectedly",
        cause: "The local server process terminated with a non-zero exit code. Bounded automatic recovery is attempting a restart.",
        action: "Inspect the redacted console log or restore the latest world backup if world data was corrupted.",
        action_label: "Inspect Crash Log",
    },
    ErrorGuidance {
        code: "srv_restart_limit_reached",
        category: "engine",
        http_status: None,
        title: "Managed server stopped after repeated crashes",
        cause: "The server crashed 3 times in a row, reaching the bounded automatic restart limit.",
        action: "Review the server log excerpt, restore a known-good world backup, and start the server again.",
        action_label: "Show Log & Start Again",
    },
];

const INTERNAL_FALLBACK_GUIDANCE: ErrorGuidance = ErrorGuidance {
    code: "internal",
    category: "api",
    http_status: Some(500),
    title: "Something went wrong on our side",
    cause: "The control plane encountered an unexpected server error while processing your request.",
    action: "Try the action again in a few seconds. If it continues, export a redacted diagnostics bundle.",
    action_label: "Export Diagnostics",
};

/// Look up plain-language guidance for any contract error code or engine failure class (`T-085`).
pub fn lookup_error_guidance(code: &str) -> &'static ErrorGuidance {
    let normalized = code.trim().to_ascii_lowercase();
    for entry in ERROR_CATALOG {
        if entry.code == normalized {
            return entry;
        }
    }
    &INTERNAL_FALLBACK_GUIDANCE
}

/// Sensitive local service ports blocked unless explicitly declared by the profile (`SEC-006`).
pub const SENSITIVE_LOCAL_PORTS: &[u16] = &[22, 23, 80, 135, 139, 443, 445, 3389, 5432, 5985, 5986];

/// Editable local target row in [`NavView::LocalConfig`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MappingEditRow {
    /// Profile mapping key (e.g. `"game"`, `"query"`, `"rcon"`).
    pub mapping_key: String,
    /// Protocol label (`"TCP"`, `"UDP"`, `"TCP+UDP"`).
    pub protocol: String,
    /// Whether the mapping is optional/default-off (`GAME-008`).
    pub optional: bool,
    /// Whether the mapping is enabled by the host.
    pub enabled: bool,
    /// Local host address (defaults to `"127.0.0.1"`).
    pub local_host: String,
    /// Local port text buffer (never cleared on error, `DESIGN.md` §7).
    pub local_port_text: String,
    /// Explicit host confirmation for non-loopback LAN addresses (`FR-003`, `SEC-006`).
    pub confirm_non_loopback: bool,
    /// Validation error text if invalid.
    pub validation_error: Option<String>,
}

/// Check if an address string is strictly loopback (`127.0.0.1`, `localhost`, `::1`).
pub fn is_loopback_host(host: &str) -> bool {
    let h = host.trim().to_ascii_lowercase();
    h == "127.0.0.1" || h == "localhost" || h == "::1"
}

/// Validate one mapping edit row against `contracts.md` §13 and `SEC-006`.
pub fn validate_mapping_row(row: &MappingEditRow) -> Result<u16, String> {
    let port: u16 = row
        .local_port_text
        .trim()
        .parse()
        .map_err(|_| "Enter a port between 1 and 65535.".to_owned())?;
    if port == 0 {
        return Err("Enter a port between 1 and 65535.".to_owned());
    }
    if !row.enabled {
        return Ok(port);
    }
    let host = row.local_host.trim();
    if host.is_empty() || host.chars().any(char::is_whitespace) {
        return Err("Enter a valid local IP address such as 127.0.0.1.".to_owned());
    }
    if SENSITIVE_LOCAL_PORTS.contains(&port) {
        return Err(format!(
            "Port {port} is a sensitive system port and cannot be exposed through a game tunnel."
        ));
    }
    if !is_loopback_host(host) && !row.confirm_non_loopback {
        return Err(
            "This address is not loopback. Use 127.0.0.1 or check 'Confirm non-loopback LAN target'."
                .to_owned(),
        );
    }
    Ok(port)
}

/// Scoped invitation record managed in [`NavView::Invitations`] (`T-084`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvitationEntry {
    /// Unique invitation identifier.
    pub id: String,
    /// Human-readable label/note.
    pub label: String,
    /// Expiry duration in minutes.
    pub ttl_minutes: u32,
    /// Maximum claims permitted.
    pub max_claims: u32,
    /// Current claim count.
    pub claims_used: u32,
    /// Whether revoked by the host.
    pub revoked: bool,
    /// Creation timestamp label.
    pub created_at: String,
}

/// Guest admission record with masked IP (`PRIV-002`, `T-084`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuestAdmissionEntry {
    /// Unique admission identifier.
    pub id: String,
    /// Parent invitation identifier.
    pub invitation_id: String,
    /// Masked guest subnet (`a.b.c.0/24` or `/48`, never raw IP).
    pub masked_subnet: String,
    /// Whether revoked by the host.
    pub revoked: bool,
}

/// Modal confirmation request enforcing `DESIGN.md` §7 and `UX-006`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfirmDialogState {
    /// Confirm stopping an active tunnel while guest traffic is observed (`UX-006`).
    StopTunnelWithGuests {
        /// Number of observed guest sources.
        players_seen: u32,
    },
    /// Confirm revoking an active invitation (`T-084`).
    RevokeInvitation {
        /// Invitation ID.
        invitation_id: String,
        /// Display label.
        label: String,
    },
    /// Confirm revoking an admitted guest (`T-084`).
    RevokeAdmission {
        /// Admission ID.
        admission_id: String,
        /// Masked subnet label.
        masked_subnet: String,
    },
    /// Confirm enabling an optional/default-off mapping like Query or RCON (`GAME-008`).
    EnableOptionalMapping {
        /// Mapping key.
        mapping_key: String,
        /// Risk warning shown to the host.
        risk_warning: String,
    },
    /// Confirm updating a managed server while a tunnel is active (`DESIGN.md` §7).
    UpdateManagedServer {
        /// Target server version.
        target_version: String,
        /// Active observed guests that will be disconnected.
        players_seen: u32,
    },
    /// Confirm deleting a local managed server (`My Servers`).
    DeleteLocalServer {
        /// Server slug.
        slug: String,
        /// Display name.
        display_name: String,
        /// Whether to permanently delete world files, configs, and backups from disk.
        delete_files: bool,
    },
}

/// Transient confirmation toast (`DESIGN.md` §7 — never the only place an error appears).
#[derive(Debug, Clone)]
pub struct ToastNotice {
    /// Plain-language confirmation text.
    pub message: String,
    /// Whether this represents an error tone.
    pub is_error: bool,
    /// Creation time for auto-expiry.
    pub created_at: Instant,
}

/// Managed server form & provisioning state (`T-088`, `SRV-015`).
#[derive(Debug, Clone, Default)]
pub struct ManagedServerDraft {
    /// Explicit host acceptance of the Minecraft EULA (never auto-accepted, `SRV-015`).
    pub eula_accepted: bool,
    /// Custom local `server.jar` path input.
    pub custom_jar_path: String,
    /// Expected SHA-256 hex digest (optional for local override).
    pub expected_sha256: String,
    /// Selected Mojang release version id to download.
    pub selected_mojang_version: String,
    /// Selected Mojang release manifest URL corresponding to `selected_mojang_version`.
    pub selected_mojang_version_url: String,
    /// Available Mojang versions loaded from `piston-meta`.
    pub mojang_versions: Vec<serde_json::Value>,
    /// Optional backup label input.
    pub backup_label: String,
    /// Selected backup ID to restore.
    pub selected_backup_id: String,
    /// Known backup IDs.
    pub backup_ids: Vec<String>,
    /// Optional available update version string for update workflow.
    pub available_update_version: String,
}

/// Create-server form draft in [`NavView::MyServers`].
#[derive(Debug, Clone)]
pub struct CreateServerDraft {
    /// Display name (e.g. `"Weekend SMP"`).
    pub display_name: String,
    /// Game profile (`"minecraft-java"`, `"terraria"`, `"tmodloader"`).
    pub game_profile_id: String,
    /// Local port text (empty = auto-assign).
    pub local_port: String,
    /// Optional Tailscale overlay listen port.
    pub tailscale_port: String,
    /// Optional Radmin overlay listen port.
    pub radmin_port: String,
    /// JVM memory MiB text (Minecraft only).
    pub memory_mb: String,
    /// Max players override (optional).
    pub max_players: String,
    /// Preset name (`"smp"`, `"creative"`, `"hardcore"`, `"classic-coop"`, `"expert-coop"`, etc.).
    pub preset: String,
    /// Terraria/tModLoader world name.
    pub world_name: String,
    /// Terraria/tModLoader world size (`"small"`, `"medium"`, `"large"`).
    pub world_size: String,
    /// Optional Terraria/tModLoader seed.
    pub seed: String,
    /// Optional local Steam tModLoader directory.
    pub tmodloader_dir: String,
}

impl Default for CreateServerDraft {
    fn default() -> Self {
        Self {
            display_name: String::new(),
            game_profile_id: "minecraft-java".to_owned(),
            local_port: String::new(),
            tailscale_port: String::new(),
            radmin_port: String::new(),
            memory_mb: "2048".to_owned(),
            max_players: String::new(),
            preset: "smp".to_owned(),
            world_name: "GTTWorld".to_owned(),
            world_size: "medium".to_owned(),
            seed: String::new(),
            tmodloader_dir: String::new(),
        }
    }
}

/// Per-server editable metadata, backup policy, and Terraria/tModLoader setup drafts.
#[derive(Debug, Clone)]
pub struct ServerManageDraft {
    /// Editable display name (`POST /meta`).
    pub meta_display_name: String,
    /// Editable local loopback port (`POST /meta`).
    pub meta_local_port: String,
    /// Editable Tailscale listen port (`POST /meta`).
    pub meta_tailscale_port: String,
    /// Editable Radmin listen port (`POST /meta`).
    pub meta_radmin_port: String,
    /// Editable JVM RAM MiB (`POST /meta`, Minecraft only).
    pub meta_memory_mb: String,
    /// Daily automatic backup toggle (`POST /backups/policy`).
    pub daily_backup_enabled: bool,
    /// Daily backup retention count 1–30 (`POST /backups/policy`).
    pub daily_backup_retention: String,
    /// Selected Terraria pinned ZIP version digits (`"1462"`, `"1458"`, `"1449"`, or custom).
    pub terraria_zip_version: String,
    /// Optional expected SHA-256 for custom Terraria official ZIP.
    pub terraria_zip_sha256: String,
    /// tModLoader GitHub release tag (e.g. `"2025.06.3.0"`).
    pub tmod_release_tag: String,
    /// Required SHA-256 for tModLoader GitHub ZIP (`SRV-002`).
    pub tmod_zip_sha256: String,
    /// Manual ModPack directory path input.
    pub modpack_path_input: String,
    /// Whether `resync` should also re-enable disabled mods.
    pub resync_reenable_disabled: bool,
    /// Filter query for detected Steam/local `.tmod` mods.
    pub available_mods_filter: String,
    /// Temporarily revealed Terraria vault password for the selected server.
    pub revealed_terraria_password: Option<String>,
    /// Last overlay expose response for the selected server.
    pub last_expose_result: Option<serde_json::Value>,
}

impl Default for ServerManageDraft {
    fn default() -> Self {
        Self {
            meta_display_name: String::new(),
            meta_local_port: String::new(),
            meta_tailscale_port: String::new(),
            meta_radmin_port: String::new(),
            meta_memory_mb: "2048".to_owned(),
            daily_backup_enabled: true,
            daily_backup_retention: "7".to_owned(),
            terraria_zip_version: "1462".to_owned(),
            terraria_zip_sha256: String::new(),
            tmod_release_tag: String::new(),
            tmod_zip_sha256: String::new(),
            modpack_path_input: String::new(),
            resync_reenable_disabled: false,
            available_mods_filter: String::new(),
            revealed_terraria_password: None,
            last_expose_result: None,
        }
    }
}

/// Overlay network form state (`ADR-022`, `ADR-024`).
#[derive(Debug, Clone, Default)]
pub struct OverlayDraft {
    /// Active overlay tab (Tailscale vs Radmin).
    pub tab: OverlayTab,
    /// Tailscale listen port text.
    pub tailscale_port: String,
    /// Tailscale API v2 token draft (never persisted to plaintext config).
    pub tailscale_token_input: String,
    /// Invite email target (optional).
    pub tailscale_invite_email: String,
    /// Invite multi-use checkbox.
    pub tailscale_invite_multi_use: bool,
    /// Latest created invite URL (ephemeral).
    pub last_tailscale_invite_url: Option<String>,
    /// Created Tailscale device share invites (for copying and revoking via DELETE).
    pub tailscale_invites: Vec<serde_json::Value>,
    /// Radmin network name.
    pub radmin_network_name: String,
    /// Radmin password input (stored in encrypted vault only).
    pub radmin_password_input: String,
    /// Radmin listen port text.
    pub radmin_port: String,
    /// Temporarily revealed Radmin password (cleared on demand).
    pub revealed_radmin_password: Option<String>,
}

/// Web Panel host-agent pairing form state (`ADR-024`).
#[derive(Debug, Clone)]
pub struct WebPanelDraft {
    /// Control-plane base URL (`https://...` or loopback in debug).
    pub control_plane_url: String,
    /// Host-agent bearer token (`gtt_ha_...`, stored in encrypted vault).
    pub agent_token_input: String,
    /// Host-agent UUID (optional).
    pub host_agent_id: String,
    /// Linked server UUID (optional).
    pub server_id: String,
    /// Server slug linked to the panel.
    pub server_slug: String,
    /// Preferred transport (`"tailscale"` or `"radmin"`).
    pub preferred_transport: String,
    /// Idle auto-stop toggle.
    pub idle_shutdown_enabled: bool,
    /// Idle auto-stop minutes text.
    pub idle_shutdown_minutes: String,
}

impl Default for WebPanelDraft {
    fn default() -> Self {
        Self {
            control_plane_url: String::new(),
            agent_token_input: String::new(),
            host_agent_id: String::new(),
            server_id: String::new(),
            server_slug: String::new(),
            preferred_transport: "tailscale".to_owned(),
            idle_shutdown_enabled: true,
            idle_shutdown_minutes: "15".to_owned(),
        }
    }
}

/// Complete application state model for the native desktop GUI.
pub struct DesktopUiState {
    /// Active navigation view.
    pub active_view: NavView,
    /// Theme preference (`System` / `Light` / `Dark`).
    pub theme_mode: ThemeMode,
    /// Whether first-run onboarding has been completed (`UX-001`).
    pub onboarding_completed: bool,
    /// Whether the host is signed in to an operator account (optional for local/overlay mode).
    pub signed_in: bool,
    /// Signed-in host display label.
    pub account_display_name: String,
    /// Global search/filter bar text.
    pub global_filter: String,
    /// Loaded bundled game profiles.
    pub profiles: Vec<Profile>,
    /// Selected game profile ID for Game & Ports / Relay Tunnel.
    pub selected_profile_id: String,
    /// Editable mapping rows for the selected game profile.
    pub mapping_rows: Vec<MappingEditRow>,
    /// Latest 5-layer engine status snapshot from `EngineBridge`.
    pub status: Option<EngineStatusSnapshotDto>,
    /// Latest managed server action response.
    pub managed_status: Option<ManagedServerActionResponseDto>,
    /// Latest local servers list JSON (`GET /api/engine/servers`).
    pub servers: Vec<serde_json::Value>,
    /// Selected server slug in `My Servers` detail panel.
    pub selected_server_slug: Option<String>,
    /// Active sub-tab in per-server detail view.
    pub server_detail_tab: ServerDetailTab,
    /// Whether the "Create New Server" form is expanded.
    pub show_create_server_form: bool,
    /// Create-server form draft.
    pub create_server: CreateServerDraft,
    /// Latest per-server detail JSON (`GET /api/engine/servers/<slug>`).
    pub selected_server_detail: Option<serde_json::Value>,
    /// Latest Minecraft `server.properties` key-value map.
    pub mc_properties: BTreeMap<String, String>,
    /// Latest Terraria `serverconfig.txt` key-value map.
    pub terraria_properties: BTreeMap<String, String>,
    /// Optional Terraria join password draft (stored in encrypted vault).
    pub terraria_password_input: String,
    /// Latest whitelist entries JSON.
    pub whitelist_entries: Vec<serde_json::Value>,
    /// Whitelist add username input.
    pub whitelist_username_input: String,
    /// Latest redacted console log lines.
    pub console_logs: Vec<String>,
    /// Console command input box.
    pub console_command_input: String,
    /// Latest Tailscale overlay status JSON.
    pub tailscale_status: Option<serde_json::Value>,
    /// Latest Radmin overlay status JSON.
    pub radmin_status: Option<serde_json::Value>,
    /// Latest Web Panel host-agent status JSON.
    pub agent_status: Option<serde_json::Value>,
    /// Latest Terraria binary sources JSON.
    pub terraria_sources: Option<serde_json::Value>,
    /// Auto-detected local Vanilla Terraria `.wld` worlds (`GET /api/engine/terraria/worlds`).
    pub terraria_worlds: Vec<serde_json::Value>,
    /// Latest tModLoader binary sources & mods JSON.
    pub tmodloader_sources: Option<serde_json::Value>,
    /// Auto-detected local tModLoader `.wld` worlds (`GET /api/engine/tmodloader/worlds`).
    pub tmodloader_worlds: Vec<serde_json::Value>,
    /// Latest per-server tModLoader installed mods JSON.
    pub server_mods: Option<serde_json::Value>,
    /// Latest per-server Terraria banlist entries (`GET /api/engine/servers/{slug}/banlist`).
    pub server_banlist: Vec<serde_json::Value>,
    /// Per-server metadata, backup policy, and Terraria/tModLoader management drafts.
    pub server_manage: ServerManageDraft,
    /// Local path for importing Terraria/tModLoader binary or `.wld`/`.tmod` file.
    pub import_path_input: String,
    /// Relay tunnel connectivity mode selection (`"GttRelay"` or `"TailscaleNodeShare"`).
    pub relay_start_mode: String,
    /// Managed server provisioning form draft.
    pub managed_draft: ManagedServerDraft,
    /// Overlay network form draft.
    pub overlay_draft: OverlayDraft,
    /// Web Panel pairing form draft.
    pub web_panel_draft: WebPanelDraft,
    /// Active invitations list (`T-084`).
    pub invitations: Vec<InvitationEntry>,
    /// One-time invitation secret banner (cleared on dismiss).
    pub one_time_invitation_secret: Option<String>,
    /// New invitation form fields.
    pub new_invite_label: String,
    /// New invitation TTL in minutes.
    pub new_invite_ttl_minutes: String,
    /// New invitation max claims.
    pub new_invite_max_claims: String,
    /// Active guest admissions (`T-084`).
    pub admissions: Vec<GuestAdmissionEntry>,
    /// Selected error code in the Troubleshooter catalog (`T-085`).
    pub selected_error_code: String,
    /// Latest exported redacted diagnostics text.
    pub last_diagnostics_bundle: Option<String>,
    /// Active blocking confirmation dialog, if any (`DESIGN.md` §7).
    pub confirm_dialog: Option<ConfirmDialogState>,
    /// Persistent top error banner (never disappears silently, `DESIGN.md` §7).
    pub error_banner: Option<String>,
    /// Transient confirmation toasts.
    pub toasts: Vec<ToastNotice>,
    /// Whether a background worker operation is currently in flight.
    pub busy_label: Option<String>,
    /// Last successful backend sync timestamp label.
    pub last_synced_label: String,
    /// One-time hydration guard so persisted Tailscale settings load into form drafts once.
    pub hydrated_tailscale: bool,
    /// One-time hydration guard so persisted Radmin settings load into form drafts once.
    pub hydrated_radmin: bool,
    /// One-time hydration guard so persisted Web Panel settings load into form drafts once.
    pub hydrated_agent: bool,
}

impl DesktopUiState {
    /// Construct initial desktop UI state from loaded profiles and preferences.
    pub fn new(profiles: Vec<Profile>, theme_mode: ThemeMode, onboarding_completed: bool) -> Self {
        let selected_profile_id = "minecraft-java".to_owned();
        let mapping_rows = build_mapping_rows(&profiles, &selected_profile_id);
        let active_view = if onboarding_completed {
            NavView::MyServers
        } else {
            NavView::Onboarding
        };
        let overlay_draft = OverlayDraft {
            tailscale_port: "25565".to_owned(),
            radmin_port: "25566".to_owned(),
            ..OverlayDraft::default()
        };

        let host_label = std::env::var("COMPUTERNAME")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "This PC".to_owned());

        Self {
            active_view,
            theme_mode,
            onboarding_completed,
            signed_in: false,
            account_display_name: host_label,
            global_filter: String::new(),
            profiles,
            selected_profile_id,
            mapping_rows,
            status: None,
            managed_status: None,
            servers: Vec::new(),
            selected_server_slug: None,
            server_detail_tab: ServerDetailTab::Overview,
            show_create_server_form: false,
            create_server: CreateServerDraft::default(),
            selected_server_detail: None,
            mc_properties: BTreeMap::new(),
            terraria_properties: BTreeMap::new(),
            terraria_password_input: String::new(),
            whitelist_entries: Vec::new(),
            whitelist_username_input: String::new(),
            console_logs: Vec::new(),
            console_command_input: String::new(),
            tailscale_status: None,
            radmin_status: None,
            agent_status: None,
            terraria_sources: None,
            terraria_worlds: Vec::new(),
            tmodloader_sources: None,
            tmodloader_worlds: Vec::new(),
            server_mods: None,
            server_banlist: Vec::new(),
            server_manage: ServerManageDraft::default(),
            import_path_input: String::new(),
            relay_start_mode: "GttRelay".to_owned(),
            managed_draft: ManagedServerDraft::default(),
            overlay_draft,
            web_panel_draft: WebPanelDraft::default(),
            invitations: Vec::new(),
            one_time_invitation_secret: None,
            new_invite_label: String::new(),
            new_invite_ttl_minutes: "120".to_owned(),
            new_invite_max_claims: "5".to_owned(),
            admissions: Vec::new(),
            selected_error_code: "local_server_down".to_owned(),
            last_diagnostics_bundle: None,
            confirm_dialog: None,
            error_banner: None,
            toasts: Vec::new(),
            busy_label: None,
            last_synced_label: "Starting...".to_owned(),
            hydrated_tailscale: false,
            hydrated_radmin: false,
            hydrated_agent: false,
        }
    }

    /// Select a local server to manage, clearing stale per-server caches from any previously
    /// viewed server and hydrating immediate summary fields.
    pub fn select_server(&mut self, srv: serde_json::Value) {
        let slug = srv
            .get("slug")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_owned();
        if self.selected_server_slug.as_deref() != Some(slug.as_str()) {
            self.mc_properties.clear();
            self.terraria_properties.clear();
            self.console_logs.clear();
            self.whitelist_entries.clear();
            self.server_banlist.clear();
            self.server_mods = None;
            self.server_manage.revealed_terraria_password = None;
            self.server_manage.last_expose_result = None;
        }
        self.hydrate_server_drafts(&srv);
        self.selected_server_slug = Some(slug);
        self.server_detail_tab = ServerDetailTab::Overview;
        self.selected_server_detail = Some(srv);
    }

    fn hydrate_server_drafts(&mut self, srv: &serde_json::Value) {
        if let Some(name) = srv.get("display_name").and_then(|v| v.as_str()) {
            self.server_manage.meta_display_name = name.to_owned();
        }
        if let Some(p) = srv.get("local_port").and_then(|v| v.as_u64()) {
            self.server_manage.meta_local_port = p.to_string();
        }
        if let Some(p) = srv.get("tailscale_port").and_then(|v| v.as_u64()) {
            self.server_manage.meta_tailscale_port = p.to_string();
        }
        if let Some(p) = srv.get("radmin_port").and_then(|v| v.as_u64()) {
            self.server_manage.meta_radmin_port = p.to_string();
        }
        if let Some(m) = srv.get("memory_mb").and_then(|v| v.as_u64()) {
            self.server_manage.meta_memory_mb = m.to_string();
        }
        if let Some(en) = srv.get("daily_backup_enabled").and_then(|v| v.as_bool()) {
            self.server_manage.daily_backup_enabled = en;
        }
        if let Some(ret) = srv.get("daily_backup_retention").and_then(|v| v.as_u64()) {
            self.server_manage.daily_backup_retention = ret.to_string();
        }
        if let Some(eula) = srv.get("eula_accepted").and_then(|v| v.as_bool()) {
            self.managed_draft.eula_accepted = eula;
        }
    }

    /// Apply a periodic or manual overview snapshot from the background worker.
    ///
    /// Hydrates persisted overlay/Web Panel form fields on the first snapshot and keeps
    /// `selected_server_detail` synchronized with live state transitions in `servers`.
    pub fn apply_overview(&mut self, bundle: OverviewBundle) {
        if let Some(last_bkp) = bundle
            .status
            .as_ref()
            .and_then(|s| s.managed_server.last_backup_id.as_ref())
        {
            if !self.managed_draft.backup_ids.contains(last_bkp) {
                self.managed_draft.backup_ids.insert(0, last_bkp.clone());
            }
        }
        self.status = bundle.status;
        self.managed_status = bundle.managed;
        self.servers = bundle.servers;

        // Keep the open per-server detail view synced with live state transitions (e.g. Starting -> Running).
        if let Some(ref active_slug) = self.selected_server_slug {
            if let Some(fresh) = self
                .servers
                .iter()
                .find(|s| s.get("slug").and_then(|v| v.as_str()) == Some(active_slug.as_str()))
                .cloned()
            {
                if let Some(existing_obj) = self
                    .selected_server_detail
                    .as_mut()
                    .and_then(|v| v.as_object_mut())
                {
                    if let Some(fresh_obj) = fresh.as_object() {
                        for (k, v) in fresh_obj {
                            if k != "backups" {
                                existing_obj.insert(k.clone(), v.clone());
                            }
                        }
                    }
                } else {
                    self.selected_server_detail = Some(fresh);
                }
            }
        }

        if let Some(ts) = bundle.tailscale {
            if !self.hydrated_tailscale {
                if let Some(port) = ts.get("listen_port").and_then(|v| v.as_u64()) {
                    if port > 0 {
                        self.overlay_draft.tailscale_port = port.to_string();
                    }
                }
                self.hydrated_tailscale = true;
            }
            self.tailscale_status = Some(ts);
        }

        if let Some(rad) = bundle.radmin {
            if !self.hydrated_radmin {
                if let Some(name) = rad.get("network_name").and_then(|v| v.as_str()) {
                    if !name.is_empty() {
                        self.overlay_draft.radmin_network_name = name.to_owned();
                    }
                }
                if let Some(port) = rad.get("listen_port").and_then(|v| v.as_u64()) {
                    if port > 0 {
                        self.overlay_draft.radmin_port = port.to_string();
                    }
                }
                self.hydrated_radmin = true;
            }
            self.radmin_status = Some(rad);
        }

        if let Some(ag) = bundle.agent {
            if !self.hydrated_agent {
                if let Some(url) = ag.get("control_plane_url").and_then(|v| v.as_str()) {
                    if !url.is_empty() {
                        self.web_panel_draft.control_plane_url = url.to_owned();
                    }
                }
                if let Some(id) = ag.get("host_agent_id").and_then(|v| v.as_str()) {
                    if !id.is_empty() {
                        self.web_panel_draft.host_agent_id = id.to_owned();
                    }
                }
                if let Some(id) = ag.get("server_id").and_then(|v| v.as_str()) {
                    if !id.is_empty() {
                        self.web_panel_draft.server_id = id.to_owned();
                    }
                }
                if let Some(slug) = ag.get("server_slug").and_then(|v| v.as_str()) {
                    if !slug.is_empty() {
                        self.web_panel_draft.server_slug = slug.to_owned();
                    }
                }
                if let Some(tr) = ag.get("preferred_transport").and_then(|v| v.as_str()) {
                    if !tr.is_empty() {
                        self.web_panel_draft.preferred_transport = tr.to_owned();
                    }
                }
                if let Some(en) = ag.get("idle_shutdown_enabled").and_then(|v| v.as_bool()) {
                    self.web_panel_draft.idle_shutdown_enabled = en;
                }
                if let Some(mins) = ag.get("idle_shutdown_minutes").and_then(|v| v.as_u64()) {
                    if mins > 0 {
                        self.web_panel_draft.idle_shutdown_minutes = mins.to_string();
                    }
                }
                self.hydrated_agent = true;
            }
            self.agent_status = Some(ag);
        }

        self.busy_label = None;
        self.last_synced_label = chrono::Local::now().format("Synced %H:%M:%S").to_string();
    }

    /// Apply a live console/whitelist snapshot, ignoring stale replies from a different server.
    pub fn apply_server_live(&mut self, live: ServerLiveBundle) {
        match (&live.slug, &self.selected_server_slug) {
            (Some(reply_slug), active) if active.as_deref() != Some(reply_slug.as_str()) => {
                // Ignore stale per-server reply after user switched servers or exited detail view.
                return;
            }
            (None, Some(_)) if self.active_view == NavView::MyServers => {
                // Ignore legacy server reply while inspecting a specific multi-server detail view.
                return;
            }
            _ => {}
        }
        self.console_logs = live.logs;
        self.whitelist_entries = live.whitelist;
    }

    fn matches_selected_slug(&self, slug: &str) -> bool {
        self.selected_server_slug.as_deref() == Some(slug)
    }

    /// Apply a successful JSON worker result and return any follow-up commands to dispatch.
    pub fn apply_json_success(
        &mut self,
        tag: &str,
        payload: serde_json::Value,
    ) -> Vec<WorkerCommand> {
        self.error_banner = None;
        if tag == "mojang_versions" {
            if let Some(arr) = payload.get("versions").and_then(|v| v.as_array()) {
                self.managed_draft.mojang_versions = arr.clone();
                if self.managed_draft.selected_mojang_version.is_empty() {
                    if let Some(first) = arr.first() {
                        if let Some(first_id) = first.get("id").and_then(|s| s.as_str()) {
                            self.managed_draft.selected_mojang_version = first_id.to_owned();
                            if self.managed_draft.available_update_version.is_empty() {
                                self.managed_draft.available_update_version = first_id.to_owned();
                            }
                        }
                        if let Some(first_url) = first.get("url").and_then(|s| s.as_str()) {
                            self.managed_draft.selected_mojang_version_url = first_url.to_owned();
                        }
                    }
                }
                self.push_toast("Loaded official Mojang releases", false);
            }
            return Vec::new();
        }
        if tag == "terraria_sources" {
            self.terraria_sources = Some(payload);
            return Vec::new();
        }
        if tag == "terraria_worlds" {
            self.terraria_worlds = payload
                .get("worlds")
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();
            return Vec::new();
        }
        if tag == "tmodloader_sources" {
            self.tmodloader_sources = Some(payload);
            return Vec::new();
        }
        if tag == "tmodloader_worlds" {
            self.tmodloader_worlds = payload
                .get("worlds")
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();
            return Vec::new();
        }
        if let Some(slug) = tag.strip_prefix("server_banlist:") {
            if self.matches_selected_slug(slug) {
                self.server_banlist = payload
                    .get("entries")
                    .and_then(|v| v.as_array())
                    .cloned()
                    .unwrap_or_default();
            }
            return Vec::new();
        }
        if let Some(slug) = tag.strip_prefix("terraria_reveal_pw:") {
            if self.matches_selected_slug(slug) {
                if let Some(pw) = payload.get("password").and_then(|v| v.as_str()) {
                    self.server_manage.revealed_terraria_password = Some(pw.to_owned());
                }
            }
            return Vec::new();
        }
        if let Some(slug) = tag.strip_prefix("server_expose:") {
            if self.matches_selected_slug(slug) {
                self.server_manage.last_expose_result = Some(payload);
            }
            self.push_toast("Overlay forwarding active", false);
            return vec![WorkerCommand::RefreshOverview];
        }
        if let Some(slug) = tag.strip_prefix("server_expose_stop:") {
            if self.matches_selected_slug(slug) {
                self.server_manage.last_expose_result = None;
            }
            self.push_toast("Stopped overlay forwarding", false);
            return vec![WorkerCommand::RefreshOverview];
        }
        if tag == "server_create" {
            self.show_create_server_form = false;
            self.create_server.display_name.clear();
            self.push_toast("Created local server", false);
            return vec![WorkerCommand::RefreshOverview];
        }
        if let Some(slug) = tag.strip_prefix("server_detail:") {
            if !self.matches_selected_slug(slug) {
                return Vec::new();
            }
            let srv = payload.get("server").cloned().unwrap_or(payload);
            self.hydrate_server_drafts(&srv);
            self.selected_server_detail = Some(srv);
            return Vec::new();
        }
        if let Some(slug) = tag.strip_prefix("server_settings:") {
            if !self.matches_selected_slug(slug) {
                return Vec::new();
            }
            let is_terraria = payload
                .get("game_profile_id")
                .and_then(|v| v.as_str())
                .map(|g| g == "terraria" || g == "tmodloader")
                .unwrap_or(false);
            let map = extract_settings_map(&payload, is_terraria);
            if is_terraria {
                self.terraria_properties = map;
            } else {
                self.mc_properties = map;
            }
            return Vec::new();
        }
        if tag == "legacy_server_settings_get" {
            self.mc_properties = extract_settings_map(&payload, false);
            return Vec::new();
        }
        if let Some(slug) = tag.strip_prefix("server_settings_save:") {
            if self.matches_selected_slug(slug) {
                let is_terraria = payload
                    .get("game_profile_id")
                    .and_then(|v| v.as_str())
                    .map(|g| g == "terraria" || g == "tmodloader")
                    .unwrap_or(false);
                let map = extract_settings_map(&payload, is_terraria);
                if !map.is_empty() {
                    if is_terraria {
                        self.terraria_properties = map;
                    } else {
                        self.mc_properties = map;
                    }
                }
            }
            self.push_toast("Saved server settings", false);
            return vec![WorkerCommand::RefreshOverview];
        }
        if tag == "legacy_server_settings_save" {
            let map = extract_settings_map(&payload, false);
            if !map.is_empty() {
                self.mc_properties = map;
            }
            self.push_toast("Saved server.properties", false);
            return vec![WorkerCommand::RefreshOverview];
        }
        if let Some(slug) = tag
            .strip_prefix("server_mods:")
            .or_else(|| tag.strip_prefix("server_mod_toggle:"))
            .or_else(|| tag.strip_prefix("server_mod_remove:"))
            .or_else(|| tag.strip_prefix("server_mods_resync:"))
        {
            if self.matches_selected_slug(slug) {
                self.server_mods = Some(payload);
            }
            if tag.starts_with("server_mods_resync:") {
                self.push_toast("Resynced tModLoader mods from local sources", false);
            } else if tag.starts_with("server_mod_remove:") {
                self.push_toast("Removed mod from server", false);
            }
            return Vec::new();
        }
        if tag.starts_with("server_mods_import") {
            self.push_toast("Imported mod / ModPack", false);
            if let Some(slug) = self.selected_server_slug.clone() {
                return vec![tmodloader_list_mods_cmd(&slug)];
            }
            return Vec::new();
        }
        if tag == "tailscale_invite_create" {
            if let Some(inv) = payload.get("invite") {
                if let Some(url) = inv
                    .get("invite_url")
                    .or_else(|| inv.get("url"))
                    .and_then(|s| s.as_str())
                {
                    self.overlay_draft.last_tailscale_invite_url = Some(url.to_owned());
                }
                self.overlay_draft.tailscale_invites.insert(0, inv.clone());
            }
            self.push_toast("Created Tailscale device share invite", false);
            return Vec::new();
        }
        if let Some(inv_id) = tag.strip_prefix("tailscale_invite_del:") {
            self.overlay_draft
                .tailscale_invites
                .retain(|i| i.get("id").and_then(|v| v.as_str()) != Some(inv_id));
            self.push_toast("Revoked Tailscale device share invite", false);
            return Vec::new();
        }
        if tag == "radmin_reveal_pw" {
            if let Some(pw) = payload.get("password").and_then(|v| v.as_str()) {
                self.overlay_draft.revealed_radmin_password = Some(pw.to_owned());
            }
            return Vec::new();
        }
        if tag == "managed_backup" {
            if let Some(bid) = payload.get("backup_id").and_then(|v| v.as_str()) {
                self.managed_draft.backup_ids.insert(0, bid.to_owned());
            }
            self.push_toast("World backup created", false);
            return vec![WorkerCommand::RefreshOverview];
        }
        if tag.starts_with("server_delete:") {
            self.selected_server_slug = None;
            self.selected_server_detail = None;
            self.push_toast("Removed local server", false);
            return vec![WorkerCommand::RefreshOverview];
        }
        if tag == "whitelist_cmd" || tag == "legacy_console_cmd" {
            self.push_toast("Command sent to server", false);
            return vec![WorkerCommand::RefreshServerLive { slug: None }];
        }
        if let Some(slug) = tag.strip_prefix("server_console:") {
            self.push_toast("Command sent to server", false);
            return vec![WorkerCommand::RefreshServerLive {
                slug: Some(slug.to_owned()),
            }];
        }

        self.push_toast("Operation completed", false);
        let mut followups = vec![WorkerCommand::RefreshOverview];
        if let Some(slug) = self.selected_server_slug.clone() {
            followups.push(WorkerCommand::InvokeJson {
                tag: format!("server_detail:{slug}"),
                method: "GET",
                path: format!("/api/engine/servers/{slug}"),
                body: None,
            });
        }
        followups
    }

    /// Push a transient confirmation toast (bounded to 4 active toasts).
    pub fn push_toast(&mut self, message: impl Into<String>, is_error: bool) {
        self.toasts.push(ToastNotice {
            message: message.into(),
            is_error,
            created_at: Instant::now(),
        });
        while self.toasts.len() > 4 {
            self.toasts.remove(0);
        }
    }

    /// Remove expired toast notices (> 4 seconds old).
    pub fn prune_toasts(&mut self) {
        self.toasts
            .retain(|t| t.created_at.elapsed().as_secs_f32() < 4.5);
    }

    /// Select a game profile and rebuild its mapping editor rows with optional mappings off by
    /// default (`GAME-008`, `T-082`).
    pub fn select_profile(&mut self, profile_id: &str) {
        self.selected_profile_id = profile_id.to_owned();
        self.mapping_rows = build_mapping_rows(&self.profiles, profile_id);
    }

    /// Request stopping the relay tunnel, enforcing active-guest confirmation (`UX-006`).
    ///
    /// Returns `true` if safe to stop immediately (0 observed guests), or `false` after opening
    /// [`ConfirmDialogState::StopTunnelWithGuests`].
    pub fn request_stop_tunnel(&mut self) -> bool {
        let players = self
            .status
            .as_ref()
            .map(|s| s.players_seen.distinct_sources)
            .unwrap_or(0);
        if players > 0 {
            self.confirm_dialog = Some(ConfirmDialogState::StopTunnelWithGuests {
                players_seen: players,
            });
            false
        } else {
            true
        }
    }

    /// Return `true` only when the host explicitly accepted the EULA (`SRV-015`).
    pub const fn can_provision_managed_server(&self) -> bool {
        self.managed_draft.eula_accepted
    }

    /// Create a scoped invitation and populate the one-time secret banner (`T-084`).
    pub fn create_local_invitation(&mut self) -> Result<String, String> {
        let ttl: u32 = self
            .new_invite_ttl_minutes
            .trim()
            .parse()
            .map_err(|_| "Enter a valid expiry between 5 and 1440 minutes.".to_owned())?;
        if !(5..=1440).contains(&ttl) {
            return Err("Expiry must be between 5 and 1440 minutes.".to_owned());
        }
        let max_claims: u32 = self
            .new_invite_max_claims
            .trim()
            .parse()
            .map_err(|_| "Enter max claims between 1 and 50.".to_owned())?;
        if !(1..=50).contains(&max_claims) {
            return Err("Max claims must be between 1 and 50.".to_owned());
        }
        let id = format!("inv_{}", uuid::Uuid::new_v4().simple());
        let secret = format!(
            "gtt_inv_{}{}",
            uuid::Uuid::new_v4().simple(),
            uuid::Uuid::new_v4().simple()
        );
        let label = if self.new_invite_label.trim().is_empty() {
            "Game invitation".to_owned()
        } else {
            self.new_invite_label.trim().to_owned()
        };
        let created_at = chrono::Local::now().format("%H:%M:%S").to_string();
        self.invitations.insert(
            0,
            InvitationEntry {
                id,
                label,
                ttl_minutes: ttl,
                max_claims,
                claims_used: 0,
                revoked: false,
                created_at,
            },
        );
        self.one_time_invitation_secret = Some(secret.clone());
        Ok(secret)
    }

    /// Dismiss the one-time invitation secret banner (`T-084`).
    pub fn dismiss_one_time_secret(&mut self) {
        self.one_time_invitation_secret = None;
    }

    /// Revoke an invitation by ID (`T-084`).
    pub fn revoke_invitation(&mut self, invitation_id: &str) -> bool {
        for inv in &mut self.invitations {
            if inv.id == invitation_id && !inv.revoked {
                inv.revoked = true;
                return true;
            }
        }
        false
    }

    /// Revoke a guest admission by ID (`T-084`).
    pub fn revoke_admission(&mut self, admission_id: &str) -> bool {
        for adm in &mut self.admissions {
            if adm.id == admission_id && !adm.revoked {
                adm.revoked = true;
                return true;
            }
        }
        false
    }

    /// Request updating a managed server, opening confirmation if the tunnel is active (`DESIGN.md` §7).
    pub fn request_managed_server_update(&mut self, target_version: String) -> bool {
        let tunnel_active = self
            .status
            .as_ref()
            .map(|s| s.tunnel_state == "Connected")
            .unwrap_or(false);
        let players_seen = self
            .status
            .as_ref()
            .map(|s| s.players_seen.distinct_sources)
            .unwrap_or(0);
        if tunnel_active {
            self.confirm_dialog = Some(ConfirmDialogState::UpdateManagedServer {
                target_version,
                players_seen,
            });
            false
        } else {
            true
        }
    }

    /// Dismiss any open modal confirmation dialog (used by Escape key handling, `UX-004`).
    pub fn dismiss_dialog(&mut self) {
        self.confirm_dialog = None;
    }

    /// Evaluate the 6-step guided troubleshooter checklist (`T-085`, `FR-015`, `UX-003`).
    pub fn evaluate_troubleshooter_checks(&self) -> Vec<(&'static str, bool, String)> {
        let primary_valid = self
            .mapping_rows
            .first()
            .map(|r| validate_mapping_row(r).is_ok())
            .unwrap_or(false);
        let local_ok = self
            .status
            .as_ref()
            .map(|s| s.local_server_summary == "Reachable")
            .unwrap_or(false);
        let tunnel_or_overlay_ok = self
            .status
            .as_ref()
            .map(|s| s.tunnel_state == "Connected")
            .unwrap_or(false)
            || self
                .tailscale_status
                .as_ref()
                .and_then(|v| v.get("forwarder_active").and_then(|b| b.as_bool()))
                .unwrap_or(false)
            || self
                .radmin_status
                .as_ref()
                .and_then(|v| v.get("forwarder_active").and_then(|b| b.as_bool()))
                .unwrap_or(false);
        let tailscale_cli_ok = self
            .tailscale_status
            .as_ref()
            .and_then(|v| v.get("online").and_then(|b| b.as_bool()))
            .unwrap_or(false);
        let optional_off = self
            .mapping_rows
            .iter()
            .filter(|r| r.optional)
            .all(|r| !r.enabled);
        let manifest_ok = crate::packaging::verify_manifest_as_invoker(
            crate::packaging::APPLICATION_MANIFEST_XML,
        )
        .is_ok();

        vec![
            (
                "1. Local Target Policy (Loopback & Valid Port)",
                primary_valid,
                if primary_valid {
                    "Primary mapping points to a validated local target.".to_owned()
                } else {
                    "Check Game & Ports for a valid loopback address and port.".to_owned()
                },
            ),
            (
                "2. Optional Ports Off by Default",
                optional_off,
                if optional_off {
                    "RCON/Query optional mappings are disabled.".to_owned()
                } else {
                    "An optional mapping (Query/RCON) is enabled; ensure it is intentional."
                        .to_owned()
                },
            ),
            (
                "3. Local Game Server Reachability",
                local_ok,
                if local_ok {
                    "Game server answered on the configured local port.".to_owned()
                } else {
                    "Start your local game server and click Probe Local Server.".to_owned()
                },
            ),
            (
                "4. Active Sharing Path (Relay or Overlay)",
                tunnel_or_overlay_ok,
                if tunnel_or_overlay_ok {
                    "A relay tunnel or overlay forwarder is active.".to_owned()
                } else {
                    "Start Tailscale/Radmin forwarding or a Relay Tunnel so friends can join."
                        .to_owned()
                },
            ),
            (
                "5. Tailscale CLI Status",
                tailscale_cli_ok,
                if tailscale_cli_ok {
                    "Tailscale client detected and reachable.".to_owned()
                } else {
                    "Tailscale not detected (optional if using Radmin VPN or GTT Relay).".to_owned()
                },
            ),
            (
                "6. Standard User Permissions",
                manifest_ok,
                if manifest_ok {
                    "Embedded Windows manifest runs in standard user mode (no administrator rights required)."
                        .to_owned()
                } else {
                    "Manifest policy verification failed.".to_owned()
                },
            ),
        ]
    }
}

/// Build default mapping editor rows for a profile, keeping optional mappings off (`GAME-008`).
pub fn build_mapping_rows(profiles: &[Profile], profile_id: &str) -> Vec<MappingEditRow> {
    let Some(profile) = profiles.iter().find(|p| p.id == profile_id) else {
        return vec![MappingEditRow {
            mapping_key: "game".to_owned(),
            protocol: "TCP".to_owned(),
            optional: false,
            enabled: true,
            local_host: "127.0.0.1".to_owned(),
            local_port_text: "25565".to_owned(),
            confirm_non_loopback: false,
            validation_error: None,
        }];
    };

    profile
        .mappings
        .iter()
        .map(|m| MappingEditRow {
            mapping_key: m.key.clone(),
            protocol: format!("{:?}", m.protocol).to_uppercase(),
            optional: m.optional,
            enabled: !m.optional,
            local_host: "127.0.0.1".to_owned(),
            local_port_text: m.default_port.to_string(),
            confirm_non_loopback: false,
            validation_error: None,
        })
        .collect()
}
