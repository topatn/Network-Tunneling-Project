//! User / shared web panel HTTP route handlers (`contracts.md` §§5.16–5.19, `ADR-024`,
//! `PNL-001`, `PNL-004`).

use std::time::Instant;

use chrono::{DateTime, Duration, Utc};
use gtt_profiles::Registry;
use gtt_protocol::{
    ApiErrorCode, ClaimServerInviteRequest, CreateServerCommandRequest, CreateServerInviteRequest,
    CreateSharedServerRequest, EffectiveServerState, ErrorDetail, HostOsFamily,
    OverlayTransportMode, ServerApprovalMode, ServerCommandDecisionRequest, ServerCommandDto,
    ServerCommandKind, ServerCommandStatus, ServerInviteResponse, ServerMemberDto,
    ServerMemberRole, ServerRuntimeState, SharedServerConnectDto, SharedServerDto,
    UpdateServerMemberRoleRequest, UpdateSharedServerRequest, HOST_HEARTBEAT_STALE_SECS,
    SERVER_INVITE_PREFIX,
};
use sha2::{Digest as _, Sha256};
use sqlx::PgPool;
use uuid::Uuid;

use crate::db::audit::{AuditAction, AuditMetadata};
use crate::db::entities::ActorType;
use crate::db::ops::{
    append_audit_event, check_idempotency, store_idempotent_response, IdempotencyOutcome,
    IdempotentResponse, NewAuditEvent,
};
use crate::db::panel::{
    claim_server_invite, create_server_command, create_server_invite, create_shared_server,
    decide_server_command, get_owned_host_agent, get_server_command, get_visible_server,
    list_server_members, list_visible_servers, revoke_server_invite, revoke_server_member,
    soft_delete_shared_server, update_server_member_role, update_shared_server, NewSharedServer,
    SharedServerRow,
};
use crate::ephemeral_invites::EphemeralInviteStore;
use crate::policy::{
    decide_panel, Decision, ErrorCode as PolicyErrorCode, PanelActor, PanelOperation, PanelTarget,
};
use crate::routes::auth::sha256_digest;
use crate::routes::host_agents::{
    command_row_to_dto, generate_prefixed_secret, map_policy_error,
    parse_json_without_local_targets,
};
use crate::routes::tunnels::{validate_idempotency_key, ApiFailure, ApiResponse};

const NONE_NOTE: &str = "No overlay transport is active yet. The host can enable Tailscale Node Sharing or Radmin VPN in GTT Desktop.";

/// Build a game- and port-aware security disclosure for a shared server's active overlay transport
/// (`ADR-022`, `ADR-024`, `ADR-025`, `ADR-026`).
pub fn security_note_for(
    game_profile_id: &str,
    transport_mode: OverlayTransportMode,
    overlay_port: Option<u16>,
) -> String {
    match (game_profile_id, transport_mode) {
        ("tmodloader", OverlayTransportMode::Tailscale) => {
            let port = overlay_port.unwrap_or(7777);
            format!(
                "Tailscale node sharing happens at the OS interface level. The host keeps tModLoader bound to 127.0.0.1 with UPnP and Steam networking disabled (-noupnp -nosteam); hosts should restrict shared peers to TCP port {port} in Tailnet ACLs and set a local server password if desired."
            )
        }
        ("tmodloader", OverlayTransportMode::Radmin) => {
            "Radmin VPN creates a flat virtual LAN (26.0.0.0/8) without per-port ACLs. Ask the host directly for the room password and any tModLoader server password (neither is stored on this server). Hosts should enable Windows Firewall rules; tModLoader syncs required mods on join.".to_owned()
        }
        ("terraria", OverlayTransportMode::Tailscale) => {
            let port = overlay_port.unwrap_or(7777);
            format!(
                "Tailscale node sharing happens at the OS interface level. The host keeps Terraria bound to 127.0.0.1 with UPnP disabled; hosts should restrict shared peers to TCP port {port} in Tailnet ACLs and set a local server password if desired."
            )
        }
        ("terraria", OverlayTransportMode::Radmin) => {
            "Radmin VPN creates a flat virtual LAN (26.0.0.0/8) without per-port ACLs. Ask the host directly for the room password and any Terraria server password (neither is stored on this server). Hosts should enable Windows Firewall rules.".to_owned()
        }
        (_, OverlayTransportMode::Tailscale) => {
            let port = overlay_port.unwrap_or(25565);
            format!(
                "Tailscale node sharing happens at the OS interface level. The host keeps Minecraft bound to 127.0.0.1; hosts should restrict shared peers to TCP port {port} in Tailnet ACLs and enable the Minecraft whitelist."
            )
        }
        (_, OverlayTransportMode::Radmin) => {
            "Radmin VPN creates a flat virtual LAN (26.0.0.0/8) without per-port ACLs. Ask the host directly for the room password (never stored on this server). Hosts should enable Windows Firewall rules and the Minecraft whitelist.".to_owned()
        }
        (_, OverlayTransportMode::None) => NONE_NOTE.to_owned(),
    }
}

/// Validate that a remote operator command and payload match the target server's game profile
/// (`ADR-025`, `ADR-026`).
pub fn validate_command_for_game(
    game_profile_id: &str,
    req: &CreateServerCommandRequest,
) -> Result<(), &'static str> {
    if matches!(game_profile_id, "terraria" | "tmodloader") {
        match req.kind {
            ServerCommandKind::WhitelistAdd | ServerCommandKind::WhitelistRemove => {
                return Err("whitelist commands are only supported for Minecraft: Java Edition");
            }
            ServerCommandKind::UpdateSettings => {
                let has_terraria = req
                    .payload
                    .as_ref()
                    .and_then(|p| p.terraria_settings.as_ref())
                    .is_some();
                if !has_terraria {
                    return Err(
                        "Terraria and tModLoader servers require payload.terraria_settings for update_settings",
                    );
                }
            }
            _ => {}
        }
    } else if req.kind == ServerCommandKind::UpdateSettings {
        let has_mc = req
            .payload
            .as_ref()
            .and_then(|p| p.settings.as_ref())
            .is_some();
        if !has_mc {
            return Err("Minecraft servers require payload.settings for update_settings");
        }
    }
    Ok(())
}

const COMMAND_TTL_SECS: i64 = 300;
const ROUTE_CREATE_COMMAND: &str = "POST /v1/servers/{id}/commands";

fn is_host_online(last_heartbeat: Option<DateTime<Utc>>, now: DateTime<Utc>) -> bool {
    last_heartbeat
        .is_some_and(|ts| now.signed_duration_since(ts).num_seconds() <= HOST_HEARTBEAT_STALE_SECS)
}

fn server_row_to_dto(
    row: &SharedServerRow,
    member_role: Option<ServerMemberRole>,
    caller_id: Uuid,
    now: DateTime<Utc>,
) -> SharedServerDto {
    let is_owner = row.owner_id == caller_id;
    let host_online = is_host_online(row.host_last_heartbeat_at, now);
    let transport_mode =
        OverlayTransportMode::from_wire(&row.transport_mode).unwrap_or(OverlayTransportMode::None);
    let approval_mode = ServerApprovalMode::from_wire(&row.approval_mode)
        .unwrap_or(ServerApprovalMode::HostApprovalRequired);
    let runtime_state =
        ServerRuntimeState::from_wire(&row.runtime_state).unwrap_or(ServerRuntimeState::Offline);
    let effective_state = EffectiveServerState::derive(host_online, runtime_state);
    let host_os_family =
        HostOsFamily::from_wire(&row.host_os_family).unwrap_or(HostOsFamily::Windows);

    let (caller_role, can_control_power, can_operate) = if is_owner {
        ("host".to_owned(), true, true)
    } else if let Some(role) = member_role {
        (
            role.as_str().to_owned(),
            role.can_control_power(),
            role.can_operate(),
        )
    } else {
        ("viewer".to_owned(), false, false)
    };

    let overlay_port = row.overlay_port.and_then(|p| u16::try_from(p).ok());
    let display_address = match (&row.overlay_host, overlay_port) {
        (Some(host), Some(port)) => Some(format!("{host}:{port}")),
        _ => None,
    };
    let security_note = security_note_for(&row.game_profile_id, transport_mode, overlay_port);

    SharedServerDto {
        id: row.id.to_string(),
        owner_id: row.owner_id.to_string(),
        host_agent_id: row.host_agent_id.to_string(),
        host_label: row.host_label.clone(),
        host_os_family,
        caller_role,
        can_control_power,
        can_operate,
        slug: row.slug.clone(),
        display_name: row.display_name.clone(),
        game_profile_id: row.game_profile_id.clone(),
        profile_version: row.profile_version,
        server_version: row.server_version.clone(),
        approval_mode,
        host_online,
        runtime_state,
        effective_state,
        player_count: if host_online { row.player_count } else { 0 },
        max_players: row.max_players,
        idle_shutdown_minutes: row.idle_shutdown_minutes,
        status_message: row.status_message.clone(),
        last_status_at: row.last_status_at.map(|t| t.to_rfc3339()),
        connect: SharedServerConnectDto {
            transport_mode,
            overlay_host: row.overlay_host.clone(),
            overlay_dns_name: row.overlay_dns_name.clone(),
            overlay_port,
            radmin_network_name: row.radmin_network_name.clone(),
            display_address,
            security_note,
        },
    }
}

fn require_user_id(actor: PanelActor, request_id: &str) -> Result<Uuid, ApiFailure> {
    match actor {
        PanelActor::User { id, .. } => Ok(id),
        PanelActor::Anonymous => Err(map_policy_error(
            PolicyErrorCode::Unauthenticated,
            request_id,
        )),
        PanelActor::HostAgent { .. } => {
            Err(map_policy_error(PolicyErrorCode::Forbidden, request_id))
        }
    }
}

async fn load_and_authorize_server(
    pool: &PgPool,
    actor: PanelActor,
    server_id: Uuid,
    op: PanelOperation,
    request_id: &str,
) -> Result<(SharedServerRow, Option<ServerMemberRole>), ApiFailure> {
    let caller_id = require_user_id(actor, request_id)?;
    let visible = get_visible_server(pool, server_id, caller_id)
        .await
        .map_err(|_| {
            ApiFailure::new(
                ApiErrorCode::Internal,
                "database error loading server",
                request_id,
                None,
            )
        })?;
    let (owner_ref, role_opt) = match &visible {
        Some((row, role_str)) => (
            Some(&row.owner_id),
            role_str.as_deref().and_then(ServerMemberRole::from_wire),
        ),
        None => (None, None),
    };
    if let Decision::Deny(code) = decide_panel(
        actor,
        op,
        PanelTarget::SharedServer {
            owner: owner_ref,
            member_role: role_opt,
        },
    ) {
        return Err(map_policy_error(code, request_id));
    }
    let Some((row, _)) = visible else {
        return Err(map_policy_error(PolicyErrorCode::NotFound, request_id));
    };
    Ok((row, role_opt))
}

/// `POST /v1/servers` (`contracts.md` §5.16).
pub async fn handle_create_server(
    pool: &PgPool,
    registry: &Registry,
    actor: PanelActor,
    request_id: &str,
    raw_body: &[u8],
) -> Result<ApiResponse<SharedServerDto>, ApiFailure> {
    if let Decision::Deny(code) =
        decide_panel(actor, PanelOperation::CreateServer, PanelTarget::None)
    {
        return Err(map_policy_error(code, request_id));
    }
    let owner_id = require_user_id(actor, request_id)?;
    let req: CreateSharedServerRequest = parse_json_without_local_targets(raw_body, request_id)?;
    req.validate().map_err(|e| {
        ApiFailure::new(
            ApiErrorCode::ValidationFailed,
            "invalid server creation request",
            request_id,
            Some(vec![ErrorDetail {
                field: "body".to_owned(),
                issue: e.to_string(),
            }]),
        )
    })?;

    let Some(profile) = registry.get(&req.game_profile_id) else {
        return Err(ApiFailure::new(
            ApiErrorCode::ValidationFailed,
            "unknown game_profile_id",
            request_id,
            Some(vec![ErrorDetail {
                field: "game_profile_id".to_owned(),
                issue: "profile not found in registry".to_owned(),
            }]),
        ));
    };

    let Ok(agent_id) = Uuid::parse_str(&req.host_agent_id) else {
        return Err(ApiFailure::new(
            ApiErrorCode::ValidationFailed,
            "invalid host_agent_id",
            request_id,
            None,
        ));
    };
    if get_owned_host_agent(pool, owner_id, agent_id)
        .await
        .map_err(|_| {
            ApiFailure::new(
                ApiErrorCode::Internal,
                "database error checking host agent",
                request_id,
                None,
            )
        })?
        .is_none()
    {
        return Err(ApiFailure::new(
            ApiErrorCode::NotFound,
            "host agent not found",
            request_id,
            None,
        ));
    }

    let profile_version = profile.version;
    let new = NewSharedServer {
        owner_id,
        host_agent_id: agent_id,
        slug: &req.slug,
        display_name: req.display_name.trim(),
        game_profile_id: &profile.id,
        profile_version,
        transport_mode: req.transport_mode.as_str(),
        approval_mode: req.approval_mode.as_str(),
        radmin_network_name: req.radmin_network_name.as_deref().map(str::trim),
        max_players: i32::from(req.max_players),
        idle_shutdown_minutes: i32::from(req.idle_shutdown_minutes),
    };
    let row = create_shared_server(pool, &new).await.map_err(|_| {
        ApiFailure::new(
            ApiErrorCode::Conflict,
            "could not create server (slug may already exist for this user)",
            request_id,
            None,
        )
    })?;

    let meta = crate::db::audit::build([
        (
            "profile_id".to_owned(),
            serde_json::Value::String(row.game_profile_id.clone()),
        ),
        (
            "transport_mode".to_owned(),
            serde_json::Value::String(row.transport_mode.clone()),
        ),
    ])
    .unwrap_or_else(|_| AuditMetadata::empty());
    let _ = append_audit_event(
        pool,
        &NewAuditEvent {
            actor_type: ActorType::User,
            actor_id: Some(owner_id),
            action: AuditAction::ServerCreated.as_str(),
            subject_type: "shared_server",
            subject_id: Some(row.id),
            request_id: Some(request_id),
            metadata: &meta,
        },
    )
    .await;

    Ok(ApiResponse {
        status: 201,
        replayed: false,
        body: server_row_to_dto(&row, None, owner_id, Utc::now()),
    })
}

/// `GET /v1/servers` (`contracts.md` §5.16).
pub async fn handle_list_servers(
    pool: &PgPool,
    actor: PanelActor,
    request_id: &str,
) -> Result<ApiResponse<Vec<SharedServerDto>>, ApiFailure> {
    if let Decision::Deny(code) =
        decide_panel(actor, PanelOperation::ListServers, PanelTarget::None)
    {
        return Err(map_policy_error(code, request_id));
    }
    let caller_id = require_user_id(actor, request_id)?;
    let rows = list_visible_servers(pool, caller_id).await.map_err(|_| {
        ApiFailure::new(
            ApiErrorCode::Internal,
            "database error listing servers",
            request_id,
            None,
        )
    })?;
    let now = Utc::now();
    let body = rows
        .iter()
        .map(|(row, role_str)| {
            let role = role_str.as_deref().and_then(ServerMemberRole::from_wire);
            server_row_to_dto(row, role, caller_id, now)
        })
        .collect();
    Ok(ApiResponse {
        status: 200,
        replayed: false,
        body,
    })
}

/// `GET /v1/servers/{id}` (`contracts.md` §5.16).
pub async fn handle_get_server(
    pool: &PgPool,
    actor: PanelActor,
    server_id: Uuid,
    request_id: &str,
) -> Result<ApiResponse<SharedServerDto>, ApiFailure> {
    let caller_id = require_user_id(actor, request_id)?;
    let (row, role) = load_and_authorize_server(
        pool,
        actor,
        server_id,
        PanelOperation::ViewServer,
        request_id,
    )
    .await?;
    Ok(ApiResponse {
        status: 200,
        replayed: false,
        body: server_row_to_dto(&row, role, caller_id, Utc::now()),
    })
}

/// `PATCH /v1/servers/{id}` (`contracts.md` §5.16).
pub async fn handle_update_server(
    pool: &PgPool,
    actor: PanelActor,
    server_id: Uuid,
    request_id: &str,
    raw_body: &[u8],
) -> Result<ApiResponse<SharedServerDto>, ApiFailure> {
    let owner_id = require_user_id(actor, request_id)?;
    let (current, _) = load_and_authorize_server(
        pool,
        actor,
        server_id,
        PanelOperation::ManageServer,
        request_id,
    )
    .await?;
    let req: UpdateSharedServerRequest = parse_json_without_local_targets(raw_body, request_id)?;
    req.validate().map_err(|e| {
        ApiFailure::new(
            ApiErrorCode::ValidationFailed,
            "invalid server update request",
            request_id,
            Some(vec![ErrorDetail {
                field: "body".to_owned(),
                issue: e.to_string(),
            }]),
        )
    })?;

    let display_name = req
        .display_name
        .as_deref()
        .map(str::trim)
        .unwrap_or(&current.display_name);
    let transport_mode = req
        .transport_mode
        .map(OverlayTransportMode::as_str)
        .unwrap_or(&current.transport_mode);
    let approval_mode = req
        .approval_mode
        .map(ServerApprovalMode::as_str)
        .unwrap_or(&current.approval_mode);
    let radmin_network_name: Option<&str> = match &req.radmin_network_name {
        Some(Some(s)) => Some(s.trim()),
        Some(None) => None,
        None => current.radmin_network_name.as_deref(),
    };
    let max_players = req
        .max_players
        .map(i32::from)
        .unwrap_or(current.max_players);
    let idle_minutes = req
        .idle_shutdown_minutes
        .map(i32::from)
        .unwrap_or(current.idle_shutdown_minutes);

    let updated = update_shared_server(
        pool,
        owner_id,
        server_id,
        display_name,
        transport_mode,
        approval_mode,
        radmin_network_name,
        max_players,
        idle_minutes,
    )
    .await
    .map_err(|_| {
        ApiFailure::new(
            ApiErrorCode::Internal,
            "failed to update server",
            request_id,
            None,
        )
    })?
    .ok_or_else(|| map_policy_error(PolicyErrorCode::NotFound, request_id))?;

    let meta = AuditMetadata::empty();
    let _ = append_audit_event(
        pool,
        &NewAuditEvent {
            actor_type: ActorType::User,
            actor_id: Some(owner_id),
            action: AuditAction::ServerUpdated.as_str(),
            subject_type: "shared_server",
            subject_id: Some(server_id),
            request_id: Some(request_id),
            metadata: &meta,
        },
    )
    .await;

    Ok(ApiResponse {
        status: 200,
        replayed: false,
        body: server_row_to_dto(&updated, None, owner_id, Utc::now()),
    })
}

/// `DELETE /v1/servers/{id}` (`contracts.md` §5.16).
pub async fn handle_delete_server(
    pool: &PgPool,
    actor: PanelActor,
    server_id: Uuid,
    request_id: &str,
) -> Result<ApiResponse<()>, ApiFailure> {
    let owner_id = require_user_id(actor, request_id)?;
    let _ = load_and_authorize_server(
        pool,
        actor,
        server_id,
        PanelOperation::ManageServer,
        request_id,
    )
    .await?;
    let _ = soft_delete_shared_server(pool, owner_id, server_id)
        .await
        .map_err(|_| {
            ApiFailure::new(
                ApiErrorCode::Internal,
                "failed to delete server",
                request_id,
                None,
            )
        })?;
    let meta = AuditMetadata::empty();
    let _ = append_audit_event(
        pool,
        &NewAuditEvent {
            actor_type: ActorType::User,
            actor_id: Some(owner_id),
            action: AuditAction::ServerDeleted.as_str(),
            subject_type: "shared_server",
            subject_id: Some(server_id),
            request_id: Some(request_id),
            metadata: &meta,
        },
    )
    .await;
    Ok(ApiResponse {
        status: 204,
        replayed: false,
        body: (),
    })
}

/// `POST /v1/servers/{id}/invites` (`contracts.md` §5.17).
pub async fn handle_create_server_invite(
    pool: &PgPool,
    actor: PanelActor,
    server_id: Uuid,
    request_id: &str,
    raw_body: &[u8],
) -> Result<ApiResponse<ServerInviteResponse>, ApiFailure> {
    let owner_id = require_user_id(actor, request_id)?;
    let _ = load_and_authorize_server(
        pool,
        actor,
        server_id,
        PanelOperation::ManageMembers,
        request_id,
    )
    .await?;
    let req: CreateServerInviteRequest = parse_json_without_local_targets(raw_body, request_id)?;
    req.validate().map_err(|e| {
        ApiFailure::new(
            ApiErrorCode::ValidationFailed,
            "invalid server invite request",
            request_id,
            Some(vec![ErrorDetail {
                field: "body".to_owned(),
                issue: e.to_string(),
            }]),
        )
    })?;

    let secret = generate_prefixed_secret(SERVER_INVITE_PREFIX);
    let hash = sha256_digest(secret.as_bytes());
    let expires_at = Utc::now() + Duration::seconds(req.expires_in_seconds);
    let row = create_server_invite(
        pool,
        server_id,
        owner_id,
        &hash,
        req.granted_role.as_str(),
        req.max_claims,
        expires_at,
    )
    .await
    .map_err(|_| {
        ApiFailure::new(
            ApiErrorCode::Internal,
            "failed to create server invite",
            request_id,
            None,
        )
    })?;

    let meta = crate::db::audit::build([(
        "role".to_owned(),
        serde_json::Value::String(row.granted_role.clone()),
    )])
    .unwrap_or_else(|_| AuditMetadata::empty());
    let _ = append_audit_event(
        pool,
        &NewAuditEvent {
            actor_type: ActorType::User,
            actor_id: Some(owner_id),
            action: AuditAction::ServerInviteCreated.as_str(),
            subject_type: "server_invite",
            subject_id: Some(row.id),
            request_id: Some(request_id),
            metadata: &meta,
        },
    )
    .await;

    Ok(ApiResponse {
        status: 201,
        replayed: false,
        body: ServerInviteResponse {
            id: row.id.to_string(),
            server_id: row.server_id.to_string(),
            secret,
            granted_role: req.granted_role,
            max_claims: row.max_claims,
            expires_at: row.expires_at.to_rfc3339(),
        },
    })
}

/// `DELETE /v1/servers/{id}/invites/{invite_id}` (`contracts.md` §5.17).
pub async fn handle_revoke_server_invite(
    pool: &PgPool,
    actor: PanelActor,
    server_id: Uuid,
    invite_id: Uuid,
    request_id: &str,
) -> Result<ApiResponse<()>, ApiFailure> {
    let owner_id = require_user_id(actor, request_id)?;
    let _ = load_and_authorize_server(
        pool,
        actor,
        server_id,
        PanelOperation::ManageMembers,
        request_id,
    )
    .await?;
    let _ = revoke_server_invite(pool, owner_id, server_id, invite_id)
        .await
        .map_err(|_| {
            ApiFailure::new(
                ApiErrorCode::Internal,
                "failed to revoke server invite",
                request_id,
                None,
            )
        })?;
    Ok(ApiResponse {
        status: 204,
        replayed: false,
        body: (),
    })
}

/// `POST /v1/server-invites/claim` (`contracts.md` §5.17).
pub async fn handle_claim_server_invite(
    pool: &PgPool,
    actor: PanelActor,
    request_id: &str,
    raw_body: &[u8],
) -> Result<ApiResponse<SharedServerDto>, ApiFailure> {
    if let Decision::Deny(code) =
        decide_panel(actor, PanelOperation::ClaimServerInvite, PanelTarget::None)
    {
        return Err(map_policy_error(code, request_id));
    }
    let claimant_id = require_user_id(actor, request_id)?;
    let req: ClaimServerInviteRequest = parse_json_without_local_targets(raw_body, request_id)?;
    req.validate().map_err(|_| {
        ApiFailure::new(
            ApiErrorCode::InvitationInvalid,
            "invitation is invalid, expired, or revoked",
            request_id,
            None,
        )
    })?;

    let hash = sha256_digest(req.secret.as_bytes());
    let now = Utc::now();
    let Some((invite, role_str)) = claim_server_invite(pool, &hash, claimant_id, now)
        .await
        .map_err(|_| {
            ApiFailure::new(
                ApiErrorCode::Internal,
                "failed to claim server invite",
                request_id,
                None,
            )
        })?
    else {
        return Err(ApiFailure::new(
            ApiErrorCode::InvitationInvalid,
            "invitation is invalid, expired, or revoked",
            request_id,
            None,
        ));
    };

    let meta = crate::db::audit::build([(
        "role".to_owned(),
        serde_json::Value::String(role_str.clone()),
    )])
    .unwrap_or_else(|_| AuditMetadata::empty());
    let _ = append_audit_event(
        pool,
        &NewAuditEvent {
            actor_type: ActorType::User,
            actor_id: Some(claimant_id),
            action: AuditAction::ServerInviteClaimed.as_str(),
            subject_type: "server_invite",
            subject_id: Some(invite.id),
            request_id: Some(request_id),
            metadata: &meta,
        },
    )
    .await;

    let Some((server, _)) = get_visible_server(pool, invite.server_id, claimant_id)
        .await
        .map_err(|_| {
            ApiFailure::new(
                ApiErrorCode::Internal,
                "failed to load joined server",
                request_id,
                None,
            )
        })?
    else {
        return Err(map_policy_error(PolicyErrorCode::NotFound, request_id));
    };

    Ok(ApiResponse {
        status: 200,
        replayed: false,
        body: server_row_to_dto(
            &server,
            ServerMemberRole::from_wire(&role_str),
            claimant_id,
            now,
        ),
    })
}

/// `GET /v1/servers/{id}/members` (`contracts.md` §5.18).
pub async fn handle_list_server_members(
    pool: &PgPool,
    actor: PanelActor,
    server_id: Uuid,
    request_id: &str,
) -> Result<ApiResponse<Vec<ServerMemberDto>>, ApiFailure> {
    let _ = load_and_authorize_server(
        pool,
        actor,
        server_id,
        PanelOperation::ManageMembers,
        request_id,
    )
    .await?;
    let rows = list_server_members(pool, server_id).await.map_err(|_| {
        ApiFailure::new(
            ApiErrorCode::Internal,
            "failed to list server members",
            request_id,
            None,
        )
    })?;
    let body = rows
        .into_iter()
        .map(|r| ServerMemberDto {
            id: r.id.to_string(),
            server_id: r.server_id.to_string(),
            user_id: r.user_id.to_string(),
            display_name: r.display_name,
            role: ServerMemberRole::from_wire(&r.role).unwrap_or(ServerMemberRole::Viewer),
            created_at: r.created_at.to_rfc3339(),
        })
        .collect();
    Ok(ApiResponse {
        status: 200,
        replayed: false,
        body,
    })
}

/// `PATCH /v1/servers/{id}/members/{user_id}` (`contracts.md` §5.18).
pub async fn handle_update_server_member(
    pool: &PgPool,
    actor: PanelActor,
    server_id: Uuid,
    member_user_id: Uuid,
    request_id: &str,
    raw_body: &[u8],
) -> Result<ApiResponse<ServerMemberDto>, ApiFailure> {
    let owner_id = require_user_id(actor, request_id)?;
    let _ = load_and_authorize_server(
        pool,
        actor,
        server_id,
        PanelOperation::ManageMembers,
        request_id,
    )
    .await?;
    let req: UpdateServerMemberRoleRequest =
        parse_json_without_local_targets(raw_body, request_id)?;
    let updated = update_server_member_role(pool, server_id, member_user_id, req.role.as_str())
        .await
        .map_err(|_| {
            ApiFailure::new(
                ApiErrorCode::Internal,
                "failed to update member role",
                request_id,
                None,
            )
        })?
        .ok_or_else(|| map_policy_error(PolicyErrorCode::NotFound, request_id))?;

    let meta = crate::db::audit::build([(
        "role".to_owned(),
        serde_json::Value::String(updated.role.clone()),
    )])
    .unwrap_or_else(|_| AuditMetadata::empty());
    let _ = append_audit_event(
        pool,
        &NewAuditEvent {
            actor_type: ActorType::User,
            actor_id: Some(owner_id),
            action: AuditAction::ServerMemberUpdated.as_str(),
            subject_type: "server_membership",
            subject_id: Some(updated.id),
            request_id: Some(request_id),
            metadata: &meta,
        },
    )
    .await;

    Ok(ApiResponse {
        status: 200,
        replayed: false,
        body: ServerMemberDto {
            id: updated.id.to_string(),
            server_id: updated.server_id.to_string(),
            user_id: updated.user_id.to_string(),
            display_name: updated.display_name,
            role: req.role,
            created_at: updated.created_at.to_rfc3339(),
        },
    })
}

/// `DELETE /v1/servers/{id}/members/{user_id}` (`contracts.md` §5.18).
pub async fn handle_revoke_server_member(
    pool: &PgPool,
    actor: PanelActor,
    server_id: Uuid,
    member_user_id: Uuid,
    request_id: &str,
) -> Result<ApiResponse<()>, ApiFailure> {
    let owner_id = require_user_id(actor, request_id)?;
    let _ = load_and_authorize_server(
        pool,
        actor,
        server_id,
        PanelOperation::ManageMembers,
        request_id,
    )
    .await?;
    let _ = revoke_server_member(pool, server_id, member_user_id)
        .await
        .map_err(|_| {
            ApiFailure::new(
                ApiErrorCode::Internal,
                "failed to revoke member",
                request_id,
                None,
            )
        })?;
    let meta = AuditMetadata::empty();
    let _ = append_audit_event(
        pool,
        &NewAuditEvent {
            actor_type: ActorType::User,
            actor_id: Some(owner_id),
            action: AuditAction::ServerMemberRevoked.as_str(),
            subject_type: "server_membership",
            subject_id: Some(member_user_id),
            request_id: Some(request_id),
            metadata: &meta,
        },
    )
    .await;
    Ok(ApiResponse {
        status: 204,
        replayed: false,
        body: (),
    })
}

/// `POST /v1/servers/{id}/commands` (`contracts.md` §5.19).
pub async fn handle_create_server_command(
    pool: &PgPool,
    actor: PanelActor,
    server_id: Uuid,
    idem_key: Option<&str>,
    request_id: &str,
    raw_body: &[u8],
) -> Result<ApiResponse<ServerCommandDto>, ApiFailure> {
    let caller_id = require_user_id(actor, request_id)?;
    let req: CreateServerCommandRequest = parse_json_without_local_targets(raw_body, request_id)?;
    req.validate().map_err(|e| {
        ApiFailure::new(
            ApiErrorCode::ValidationFailed,
            "invalid server command payload",
            request_id,
            Some(vec![ErrorDetail {
                field: "body".to_owned(),
                issue: e.to_string(),
            }]),
        )
    })?;
    let op = match req.kind {
        ServerCommandKind::StartServer => PanelOperation::RequestStartServer,
        ServerCommandKind::StopServer => PanelOperation::RequestStopServer,
        ServerCommandKind::MintTailscaleInvite => PanelOperation::RequestTailscaleInvite,
        ServerCommandKind::CreateBackup
        | ServerCommandKind::UpdateSettings
        | ServerCommandKind::WhitelistAdd
        | ServerCommandKind::WhitelistRemove
        | ServerCommandKind::FetchLogs
        | ServerCommandKind::FetchSettings => PanelOperation::OperateServer,
    };
    let (server, _) = load_and_authorize_server(pool, actor, server_id, op, request_id).await?;
    if let Err(msg) = validate_command_for_game(&server.game_profile_id, &req) {
        return Err(ApiFailure::new(
            ApiErrorCode::ValidationFailed,
            msg,
            request_id,
            Some(vec![ErrorDetail {
                field: "payload".to_owned(),
                issue: msg.to_owned(),
            }]),
        ));
    }
    let payload_val = req
        .payload
        .as_ref()
        .map(serde_json::to_value)
        .transpose()
        .map_err(|_| {
            ApiFailure::new(
                ApiErrorCode::ValidationFailed,
                "failed to serialize command payload",
                request_id,
                None,
            )
        })?;

    let mut req_hash_opt = None;
    if let Some(key) = idem_key {
        if let Err(reason) = validate_idempotency_key(key) {
            return Err(ApiFailure::new(
                ApiErrorCode::ValidationFailed,
                reason,
                request_id,
                None,
            ));
        }
        let mut h = Sha256::new();
        h.update(ROUTE_CREATE_COMMAND.as_bytes());
        h.update(b"\0");
        h.update(server_id.as_bytes());
        h.update(b"\0");
        h.update(req.kind.as_str().as_bytes());
        if let Some(ref pv) = payload_val {
            h.update(b"\0");
            h.update(pv.to_string().as_bytes());
        }
        let digest = h.finalize().to_vec();
        match check_idempotency(pool, caller_id, ROUTE_CREATE_COMMAND, key, &digest).await {
            Ok(IdempotencyOutcome::Replay { status, body }) => {
                if let Ok(dto) = serde_json::from_value::<ServerCommandDto>(body) {
                    return Ok(ApiResponse {
                        status: u16::try_from(status).unwrap_or(202),
                        replayed: true,
                        body: dto,
                    });
                }
            }
            Ok(IdempotencyOutcome::Conflict) => {
                return Err(ApiFailure::new(
                    ApiErrorCode::IdempotencyMismatch,
                    "Idempotency-Key reused with different request payload",
                    request_id,
                    None,
                ));
            }
            Ok(IdempotencyOutcome::Fresh) => {}
            Err(_) => {
                return Err(ApiFailure::new(
                    ApiErrorCode::Internal,
                    "database error checking idempotency",
                    request_id,
                    None,
                ));
            }
        }
        req_hash_opt = Some(digest);
    }

    let now = Utc::now();
    if !is_host_online(server.host_last_heartbeat_at, now) {
        return Err(ApiFailure::new(
            ApiErrorCode::Conflict,
            "host_offline: the host PC is currently offline",
            request_id,
            None,
        ));
    }

    if req.kind == ServerCommandKind::MintTailscaleInvite && server.transport_mode != "tailscale" {
        return Err(ApiFailure::new(
            ApiErrorCode::Conflict,
            "server is not configured for Tailscale Node Sharing",
            request_id,
            None,
        ));
    }

    let is_owner = server.owner_id == caller_id;
    let approval_mode = ServerApprovalMode::from_wire(&server.approval_mode)
        .unwrap_or(ServerApprovalMode::HostApprovalRequired);
    let initial_status = match (req.kind, is_owner, approval_mode) {
        (ServerCommandKind::StartServer, false, ServerApprovalMode::HostApprovalRequired) => {
            ServerCommandStatus::PendingApproval
        }
        _ => ServerCommandStatus::Queued,
    };

    let row = create_server_command(
        pool,
        server_id,
        caller_id,
        req.kind.as_str(),
        initial_status.as_str(),
        payload_val.as_ref(),
        now + Duration::seconds(COMMAND_TTL_SECS),
    )
    .await
    .map_err(|_| {
        ApiFailure::new(
            ApiErrorCode::Internal,
            "failed to enqueue command",
            request_id,
            None,
        )
    })?;

    let dto = command_row_to_dto(&row, None, None);
    if let (Some(key), Some(digest)) = (idem_key, req_hash_opt.as_deref()) {
        if let Ok(val) = serde_json::to_value(&dto) {
            let _ = store_idempotent_response(
                pool,
                &IdempotentResponse {
                    user_id: caller_id,
                    route: ROUTE_CREATE_COMMAND,
                    idem_key: key,
                    request_hash: digest,
                    status: 202,
                    body: &val,
                    expires_at: now + Duration::hours(24),
                },
            )
            .await;
        }
    }

    let meta = crate::db::audit::build([
        (
            "command_kind".to_owned(),
            serde_json::Value::String(row.kind.clone()),
        ),
        (
            "state_after".to_owned(),
            serde_json::Value::String(row.status.clone()),
        ),
    ])
    .unwrap_or_else(|_| AuditMetadata::empty());
    let _ = append_audit_event(
        pool,
        &NewAuditEvent {
            actor_type: ActorType::User,
            actor_id: Some(caller_id),
            action: AuditAction::ServerCommandRequested.as_str(),
            subject_type: "server_command",
            subject_id: Some(row.id),
            request_id: Some(request_id),
            metadata: &meta,
        },
    )
    .await;

    Ok(ApiResponse {
        status: 202,
        replayed: false,
        body: dto,
    })
}

/// `POST /v1/servers/{id}/commands/{cmd_id}/decision` (`contracts.md` §5.19).
pub async fn handle_decide_server_command(
    pool: &PgPool,
    actor: PanelActor,
    server_id: Uuid,
    command_id: Uuid,
    request_id: &str,
    raw_body: &[u8],
) -> Result<ApiResponse<ServerCommandDto>, ApiFailure> {
    let owner_id = require_user_id(actor, request_id)?;
    let _ = load_and_authorize_server(
        pool,
        actor,
        server_id,
        PanelOperation::ApproveCommand,
        request_id,
    )
    .await?;
    let req: ServerCommandDecisionRequest = parse_json_without_local_targets(raw_body, request_id)?;
    let updated = decide_server_command(pool, server_id, command_id, owner_id, req.approve)
        .await
        .map_err(|_| {
            ApiFailure::new(
                ApiErrorCode::Internal,
                "failed to update command approval",
                request_id,
                None,
            )
        })?
        .ok_or_else(|| {
            ApiFailure::new(
                ApiErrorCode::NotFound,
                "pending command not found or already decided",
                request_id,
                None,
            )
        })?;

    let meta = crate::db::audit::build([(
        "state_after".to_owned(),
        serde_json::Value::String(updated.status.clone()),
    )])
    .unwrap_or_else(|_| AuditMetadata::empty());
    let _ = append_audit_event(
        pool,
        &NewAuditEvent {
            actor_type: ActorType::User,
            actor_id: Some(owner_id),
            action: AuditAction::ServerCommandDecided.as_str(),
            subject_type: "server_command",
            subject_id: Some(updated.id),
            request_id: Some(request_id),
            metadata: &meta,
        },
    )
    .await;

    Ok(ApiResponse {
        status: 200,
        replayed: false,
        body: command_row_to_dto(&updated, None, None),
    })
}

/// `GET /v1/servers/{id}/commands/{cmd_id}` (`contracts.md` §5.19).
pub async fn handle_get_server_command(
    pool: &PgPool,
    ephemeral_invites: &EphemeralInviteStore,
    actor: PanelActor,
    server_id: Uuid,
    command_id: Uuid,
    request_id: &str,
) -> Result<ApiResponse<ServerCommandDto>, ApiFailure> {
    let caller_id = require_user_id(actor, request_id)?;
    let (server, _) = load_and_authorize_server(
        pool,
        actor,
        server_id,
        PanelOperation::ViewServer,
        request_id,
    )
    .await?;
    let cmd = get_server_command(pool, server_id, command_id)
        .await
        .map_err(|_| {
            ApiFailure::new(
                ApiErrorCode::Internal,
                "failed to load command",
                request_id,
                None,
            )
        })?;
    let (owner_ref, req_ref) = match &cmd {
        Some(c) => (Some(&server.owner_id), Some(&c.requested_by)),
        None => (None, None),
    };
    if let Decision::Deny(code) = decide_panel(
        actor,
        PanelOperation::ViewCommand,
        PanelTarget::ServerCommand {
            server_owner: owner_ref,
            requested_by: req_ref,
        },
    ) {
        return Err(map_policy_error(code, request_id));
    }
    let Some(cmd) = cmd else {
        return Err(map_policy_error(PolicyErrorCode::NotFound, request_id));
    };

    // Burn-on-first-read: strictly delivered to the user who requested the command.
    let now_inst = Instant::now();
    let one_shot_url = if cmd.requested_by == caller_id
        && cmd.kind == ServerCommandKind::MintTailscaleInvite.as_str()
    {
        ephemeral_invites.take_once(cmd.id, caller_id, now_inst)
    } else {
        None
    };
    let one_shot_output = if cmd.requested_by == caller_id {
        ephemeral_invites.take_output_once(cmd.id, caller_id, now_inst)
    } else {
        None
    };

    Ok(ApiResponse {
        status: 200,
        replayed: false,
        body: command_row_to_dto(&cmd, one_shot_url, one_shot_output),
    })
}
