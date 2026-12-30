//! Tunnel client: control-plane HTTP API client (T-047), QUIC connection, stream and datagram
//! handling, local dialing, and health checks.
//!
//! Implements the control-plane client retry/timeout contract in `contracts.md` §4 (`T-047`),
//! the engine state machine in `contracts.md` §12 (`T-070`), and the local target policy in
//! `contracts.md` §13 (`T-071`).

pub mod api_client;
pub mod diagnostics;
pub mod https_transport;
pub mod lifecycle;
pub mod overlay_forwarder;
pub mod probe;
pub mod radmin;
pub mod session;
pub mod tailscale;
pub mod tailscale_api;
pub mod target_policy;
pub mod tcp;
pub mod udp;

pub use api_client::{
    compute_retry_delay, is_request_retryable, is_status_retryable, parse_retry_after,
    AllocationTokenResponse, ApiClientError, BackoffPolicy, ClientConfig, ControlPlaneClient,
    DeterministicBackoff, ExecutedResponse, HttpMethod, HttpRequest, HttpResponse, HttpTransport,
    IdempotencyKey, NoTokenRefresher, TokenRefreshError, TokenRefresher, TransportError,
    DEFAULT_BASE_BACKOFF, DEFAULT_CONNECT_TIMEOUT, DEFAULT_MAX_BACKOFF,
    DEFAULT_MAX_RESPONSE_BODY_BYTES, DEFAULT_MAX_RETRY_AFTER, DEFAULT_REQUEST_TIMEOUT,
    MAX_ATTEMPTS, MAX_BACKOFF_CEILING, MAX_BASE_URL_LEN, MAX_CONNECT_TIMEOUT,
    MAX_IDEMPOTENCY_KEY_LEN, MAX_REQUEST_TIMEOUT, MAX_RESPONSE_BODY_CEILING,
    MAX_RETRY_AFTER_CEILING, MIN_IDEMPOTENCY_KEY_LEN,
};
pub use diagnostics::{
    redact_diagnostic_text, scan_diagnostics_for_leaks, DiagnosticsBundle,
    DiagnosticsMappingSummary, DiagnosticsProbeSummary, DiagnosticsStatusSummary,
    DIAGNOSTICS_PRIVACY_NOTICE, DIAGNOSTICS_SCHEMA_VERSION, MAX_DIAGNOSTIC_EVENTS,
    MAX_DIAGNOSTIC_LINE_CHARS, MAX_DIAGNOSTIC_LOG_LINES, REDACTED_INVITATION_MARKER,
    REDACTED_IP_MARKER, REDACTED_PAYLOAD_MARKER, REDACTED_SECRET_MARKER, REDACTED_TOKEN_MARKER,
};
pub use gtt_server_manager::{
    active_terraria_world_file, build_terraria_official_url, build_tmodloader_github_url,
    compute_file_sha256, detect_bundled_dotnet, detect_local_terraria_installs,
    detect_local_terraria_worlds, detect_local_tmodloader_installs,
    detect_local_tmodloader_modpacks, detect_local_tmodloader_mods,
    detect_local_tmodloader_mods_for_version, detect_local_tmodloader_worlds, detect_system_dotnet,
    detect_terraria_worlds_in_dirs, detect_tmodloader_dll_version,
    detect_tmodloader_modpacks_in_dirs, detect_tmodloader_mods_in_dirs,
    detect_tmodloader_mods_in_dirs_for_version, find_pinned_terraria_release,
    format_terraria_config_path, import_local_terraria_binary, import_terraria_world,
    import_tmod_file, import_tmodloader_modpack, is_allowed_mojang_url, is_allowed_terraria_url,
    is_allowed_tmodloader_github_url, is_valid_minecraft_username, is_valid_mod_name,
    is_valid_server_slug, is_valid_terraria_world_name, list_installed_mods,
    minecraft_java_acquisition_record, no_window_command, normalize_terraria_config_paths,
    parse_dotnet_dir_major, parse_dotnet_major_versions, parse_dotted_version_key,
    parse_java_major_version, parse_msmp_player_notification, parse_release_manifest,
    parse_steam_library_paths, parse_terraria_player_event, parse_tmodloader_info_version_bytes,
    parse_version_server_artifact, parse_workshop_version_dir, patch_minecraft_settings,
    patch_terraria_settings, pinned_terraria_releases, provisionable_default,
    provisionable_with_minecraft_java, read_enabled_mods, read_minecraft_settings,
    read_terraria_banlist, read_terraria_port, read_terraria_settings, read_tmod_header,
    read_whitelist, redact_log_ips, refresh_installed_mods_from_sources,
    refresh_installed_mods_from_sources_with_mode, remove_installed_mod, rewrite_terraria_port,
    safe_terraria_world_filename, set_mod_enabled, sync_terraria_world,
    terraria_acquisition_record, tmodloader_acquisition_record, validate_java_version_output,
    validate_terraria_zip_entries, validate_tmodloader_install_dir,
    validate_tmodloader_zip_entries, verify_and_extract_terraria_zip,
    verify_and_extract_tmodloader_zip, verify_and_install_sha1, write_baseline_terraria_config,
    write_baseline_tmodloader_config, write_enabled_mods, AcquisitionRecord, ArtifactSource,
    ConfirmedPresenceSnapshot, DataPaths, Digest, GeneratedConfig, IdleDecision,
    IdleShutdownConfig, IdleTracker, ManagedServerError, ManagedServerState,
    ManagedServerStatusSnapshot, ManagedServerSupervisor, MinecraftSettings, MojangError,
    MojangServerArtifact, MojangVersionSummary, MsmpPlayerNotification, ProvisionableSet,
    ServerConfigRequest, ServerLaunchSpec, ServerRuntimeKind, SettingsError, TModHeaderMeta,
    TModLoaderDetectedInstall, TModLoaderDetectedMod, TModLoaderDetectedModPack, TModLoaderError,
    TModLoaderExtractedRuntime, TModLoaderInstalledMod, TModLoaderModPackImportResult,
    TModLoaderModsRefreshResult, TModLoaderServerModsStatus, TModLoaderValidatedInstall,
    TerrariaBanEntry, TerrariaDetectedWorld, TerrariaError, TerrariaImportedWorld,
    TerrariaInstalledBinary, TerrariaPlayerEvent, TerrariaReleaseEntry, TerrariaSettings,
    TerrariaSyncDirection, TerrariaSyncOutcome, TerrariaSyncResult, WhitelistEntry,
    ALLOWED_TERRARIA_LANGUAGES, CONFIRMED_PRESENCE_LABEL, DEFAULT_MAX_CRASH_RESTARTS,
    EDITABLE_TERRARIA_KEYS, MAX_CONSOLE_COMMAND_BYTES, MAX_DETECTED_MODPACKS, MAX_DETECTED_MODS,
    MAX_DETECTED_TERRARIA_WORLDS, MAX_MANIFEST_BYTES, MAX_MODS_PER_SERVER, MAX_SERVER_JAR_BYTES,
    MAX_TERRARIA_BANLIST_ENTRIES, MAX_TERRARIA_EXE_BYTES, MAX_TERRARIA_WORLD_BYTES,
    MAX_TERRARIA_ZIP_BYTES, MAX_TERRARIA_ZIP_ENTRIES, MAX_TMODLOADER_ZIP_BYTES,
    MAX_TMODLOADER_ZIP_ENTRIES, MAX_TMOD_FILE_BYTES, MAX_VERSION_JSON_BYTES,
    MINECRAFT_JAVA_EULA_MARKER, MINECRAFT_JAVA_OFFICIAL_SHA256, MINECRAFT_JAVA_PROFILE_ID,
    MINECRAFT_JAVA_READY_MARKER, MOJANG_VERSION_MANIFEST_URL, PROTECTED_TERRARIA_KEYS,
    TERRARIA_DEFAULT_PORT, TERRARIA_OFFICIAL_DOWNLOAD_PREFIX, TERRARIA_PROFILE_ID,
    TERRARIA_READY_MARKER, TERRARIA_STOP_COMMAND, TMODLOADER_GITHUB_RELEASE_PREFIX,
    TMODLOADER_PROFILE_ID, TMODLOADER_REQUIRED_DOTNET_MAJOR,
};
pub use https_transport::{download_https_to_file, ProcessHttpsTransport};
pub use lifecycle::{
    EngineEvent, EngineLifecycle, EngineStatusSnapshot, PlayersSeenSnapshot,
    ProvisionableProfileEntry, PublicMappingEndpoint, SessionConnectivityMode,
    MAX_BUFFERED_ENGINE_EVENTS, OBSERVED_TRAFFIC_LABEL,
};
pub use overlay_forwarder::{
    BoundOverlayMapping, OverlayBindMode, OverlayForwarderError, OverlayForwarderMetrics,
    OverlayTcpForwarder, MAX_OVERLAY_PEERS_TRACKED,
};
pub use probe::{
    build_mc_java_slp_handshake_and_status_request, build_mc_java_slp_ping_request,
    build_mc_java_slp_status_response, decode_mc_varint, encode_mc_varint,
    parse_mc_java_slp_status_response, probe_local_targets, probe_minecraft_java_slp,
    probe_tcp_connect, probe_udp_mapping, probe_validated_target, LocalProbeResult,
    MinecraftJavaSlpProbeReport, MinecraftJavaStatusPlayers, MinecraftJavaStatusResponse,
    MinecraftJavaStatusVersion, ProbeLevel, ProbeStatus, UdpProbeKind, DEFAULT_PROBE_TIMEOUT,
    MAX_MC_SLP_HOST_BYTES, MAX_MC_SLP_STATUS_BYTES, MC_JAVA_QUERY_HANDSHAKE_REQUEST,
    RAKNET_OFFLINE_MAGIC, SOURCE_A2S_INFO_REQUEST,
};
pub use radmin::{
    is_radmin_ipv4, parse_netsh_ipv4_addresses, RadminBindMode, RadminDetector, RadminError,
    RadminForwarder, RadminNodeStatus, RadminShareEndpoint, StaticRadminDetector,
    WindowsRadminDetector, DEFAULT_RADMIN_CLI_TIMEOUT, MAX_RADMIN_OUTPUT_BYTES,
    RADMIN_FLAT_LAN_SECURITY_NOTE,
};
pub use session::{
    EngineTunnelSession, DEFAULT_DEGRADED_RTT_THRESHOLD_MS, DEFAULT_MAX_RECONNECT_ATTEMPTS,
};
pub use tailscale::{
    generate_shared_acl_snippet, is_tailscale_ipv4, is_tailscale_ipv6, parse_tailscale_status_json,
    tailscale_security_note_for_port, CliTailscaleDetector, StaticTailscaleDetector,
    TailscaleBackendState, TailscaleBindMode, TailscaleDetector, TailscaleError,
    TailscaleForwarderMetrics, TailscaleNodeShareForwarder, TailscaleNodeStatus,
    TailscaleShareEndpoint, DEFAULT_TAILSCALE_CLI_TIMEOUT, MAX_TAILSCALE_PEERS_TRACKED,
    MAX_TAILSCALE_STATUS_JSON_BYTES, TAILSCALE_ADMIN_MACHINES_URL,
    TAILSCALE_NODE_SHARE_SECURITY_NOTE,
};
pub use tailscale_api::{
    TailscaleApiClient, TailscaleApiError, TailscaleDeviceInvite, TAILSCALE_API_BASE_URL,
    TAILSCALE_API_CONNECT_TIMEOUT, TAILSCALE_API_MAX_RESPONSE_BYTES, TAILSCALE_API_REQUEST_TIMEOUT,
};
pub use target_policy::{
    configure_mappings, is_sensitive_local_port, validate_mapping_target, DialRefusalReason,
    MappingTargetInput, MappingValidationFailure, TargetPolicyViolation, ValidatedLocalTargetTable,
    ValidatedMappingTarget, SENSITIVE_LOCAL_PORTS,
};
pub use tcp::{
    bridge_engine_tcp_streams, engine_handle_tcp_stream, EngineTcpError, EngineTcpMetrics,
    EngineTcpSession, LocalMappingConfig, DEFAULT_ENGINE_TCP_IO_TIMEOUT,
    DEFAULT_LOCAL_DIAL_TIMEOUT, ENGINE_TCP_CHUNK_BYTES,
};
pub use udp::{
    EngineUdpDropReason, EngineUdpMetrics, EngineUdpSession, DEFAULT_ENGINE_UDP_FLOW_TIMEOUT_MS,
    DEFAULT_LOCAL_UDP_SOCKET_TIMEOUT,
};
