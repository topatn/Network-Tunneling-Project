//! Host-agent registration (`POST /v1/host-agents`) and outbound internal agent routes
//! (`contracts.md` §§5.15, 7, `ADR-024`).

use std::time::Instant;

use chrono::Utc;
use gtt_protocol::{
    base64url_encode, scan_json_for_local_target, ApiErrorCode, CompleteServerCommandRequest,
    ErrorDetail, HostAgentCommandsResponse, HostAgentHeartbeatRequest, HostAgentHeartbeatResponse,
    HostOsFamily, RegisterHostAgentRequest, RegisterHostAgentResponse, ServerCommandDto,
    ServerCommandKind, ServerCommandPayload, ServerCommandStatus, HOST_AGENT_TOKEN_PREFIX,
};
use sqlx::PgPool;
use uuid::Uuid;

use crate::db::audit::{AuditAction, AuditMetadata};
use crate::db::entities::ActorType;
use crate::db::ops::{append_audit_event, NewAuditEvent};
use crate::db::panel::{
    apply_server_heartbeat, complete_agent_command, create_host_agent,
    get_host_agent_by_token_hash, poll_agent_commands, touch_host_agent_heartbeat,
    HeartbeatServerUpdate, HostAgentRow, ServerCommandRow,
};
use crate::ephemeral_invites::{EphemeralCommandOutput, EphemeralInviteStore};
use crate::policy::{
    decide_panel, Decision, ErrorCode as PolicyErrorCode, PanelActor, PanelOperation, PanelTarget,
};
use crate::redaction::redact_log_line;
use crate::routes::auth::sha256_digest;
use crate::routes::tunnels::{ApiFailure, ApiResponse, MAX_REQUEST_BODY_BYTES};

/// Generate a 256-bit prefixed host-agent bearer token (`gtt_ha_...`).
pub fn generate_prefixed_secret(prefix: &str) -> String {
    let mut entropy = [0u8; 32];
    let u1 = Uuid::new_v4();
    let u2 = Uuid::new_v4();
    for (idx, &b) in u1.as_bytes().iter().enumerate() {
        if let Some(slot) = entropy.get_mut(idx) {
            *slot = b;
        }
    }
    for (idx, &b) in u2.as_bytes().iter().enumerate() {
        if let Some(slot) = entropy.get_mut(idx.saturating_add(16)) {
            *slot = b;
        }
    }
    format!("{prefix}{}", base64url_encode(&entropy))
}

pub(crate) fn map_policy_error(code: PolicyErrorCode, request_id: &str) -> ApiFailure {
    let (api_code, msg) = match code {
        PolicyErrorCode::Unauthenticated => {
            (ApiErrorCode::Unauthenticated, "authentication required")
        }
        PolicyErrorCode::Forbidden => (ApiErrorCode::Forbidden, "operation not permitted"),
        PolicyErrorCode::NotFound => (ApiErrorCode::NotFound, "resource not found"),
        PolicyErrorCode::ValidationFailed => (ApiErrorCode::ValidationFailed, "validation failed"),
        PolicyErrorCode::Conflict => (ApiErrorCode::Conflict, "state conflict"),
    };
    ApiFailure::new(api_code, msg, request_id, None)
}

pub(crate) fn parse_json_without_local_targets<T: serde::de::DeserializeOwned>(
    raw_body: &[u8],
    request_id: &str,
) -> Result<T, ApiFailure> {
    if raw_body.is_empty() || raw_body.len() > MAX_REQUEST_BODY_BYTES {
        return Err(ApiFailure::new(
            ApiErrorCode::ValidationFailed,
            "request body size exceeds allowed bounds",
            request_id,
            None,
        ));
    }
    let value: serde_json::Value = serde_json::from_slice(raw_body).map_err(|e| {
        ApiFailure::new(
            ApiErrorCode::ValidationFailed,
            "invalid JSON payload",
            request_id,
            Some(vec![ErrorDetail {
                field: "body".to_owned(),
                issue: e.to_string(),
            }]),
        )
    })?;
    if let Err(err) = scan_json_for_local_target(&value) {
        return Err(ApiFailure::new(
            ApiErrorCode::ValidationFailed,
            "local-target fields are forbidden on the control plane (INV-1)",
            request_id,
            Some(vec![ErrorDetail {
                field: "body".to_owned(),
                issue: err.to_string(),
            }]),
        ));
    }
    serde_json::from_value(value).map_err(|e| {
        ApiFailure::new(
            ApiErrorCode::ValidationFailed,
            "request schema validation failed",
            request_id,
            Some(vec![ErrorDetail {
                field: "body".to_owned(),
                issue: e.to_string(),
            }]),
        )
    })
}

pub(crate) fn command_row_to_dto(
    row: &ServerCommandRow,
    ephemeral_invite_url: Option<String>,
    ephemeral_output: Option<EphemeralCommandOutput>,
) -> ServerCommandDto {
    let kind = ServerCommandKind::from_wire(&row.kind).unwrap_or(ServerCommandKind::StartServer);
    let status = ServerCommandStatus::from_wire(&row.status).unwrap_or(ServerCommandStatus::Failed);
    let payload = row
        .payload_json
        .as_ref()
        .and_then(|v| serde_json::from_value::<ServerCommandPayload>(v.clone()).ok());
    let (ephemeral_summary, ephemeral_log_lines, ephemeral_settings, ephemeral_terraria_settings) =
        match ephemeral_output {
            Some(out) => (
                out.summary,
                out.log_lines,
                out.settings,
                out.terraria_settings,
            ),
            None => (None, None, None, None),
        };
    ServerCommandDto {
        id: row.id.to_string(),
        server_id: row.server_id.to_string(),
        server_slug: row.server_slug.clone(),
        requested_by: row.requested_by.to_string(),
        kind,
        status,
        payload,
        result_code: row.result_code.clone(),
        ephemeral_tailscale_invite_url: ephemeral_invite_url,
        ephemeral_summary,
        ephemeral_log_lines,
        ephemeral_settings,
        ephemeral_terraria_settings,
        created_at: row.created_at.to_rfc3339(),
        updated_at: row.updated_at.to_rfc3339(),
        expires_at: row.expires_at.to_rfc3339(),
    }
}

/// Authenticate a `gtt_ha_...` bearer token against `host_agents.agent_token_hash`.
pub async fn authenticate_host_agent(
    pool: &PgPool,
    bearer_token: &str,
    request_id: &str,
) -> Result<HostAgentRow, ApiFailure> {
    if !bearer_token.starts_with(HOST_AGENT_TOKEN_PREFIX) {
        return Err(ApiFailure::new(
            ApiErrorCode::Unauthenticated,
            "invalid host agent token",
            request_id,
            None,
        ));
    }
    let hash = sha256_digest(bearer_token.as_bytes());
    get_host_agent_by_token_hash(pool, &hash)
        .await
        .map_err(|_| {
            ApiFailure::new(
                ApiErrorCode::Internal,
                "database error authenticating host agent",
                request_id,
                None,
            )
        })?
        .ok_or_else(|| {
            ApiFailure::new(
                ApiErrorCode::Unauthenticated,
                "unknown or revoked host agent token",
                request_id,
                None,
            )
        })
}

/// `POST /v1/host-agents` (`contracts.md` §5.15).
pub async fn handle_register_host_agent(
    pool: &PgPool,
    actor: PanelActor,
    request_id: &str,
    raw_body: &[u8],
) -> Result<ApiResponse<RegisterHostAgentResponse>, ApiFailure> {
    if let Decision::Deny(code) =
        decide_panel(actor, PanelOperation::RegisterHostAgent, PanelTarget::None)
    {
        return Err(map_policy_error(code, request_id));
    }
    let PanelActor::User { id: owner_id, .. } = actor else {
        return Err(map_policy_error(PolicyErrorCode::Forbidden, request_id));
    };

    let req: RegisterHostAgentRequest = parse_json_without_local_targets(raw_body, request_id)?;
    req.validate().map_err(|e| {
        ApiFailure::new(
            ApiErrorCode::ValidationFailed,
            "invalid host agent registration request",
            request_id,
            Some(vec![ErrorDetail {
                field: "body".to_owned(),
                issue: e.to_string(),
            }]),
        )
    })?;

    let token = generate_prefixed_secret(HOST_AGENT_TOKEN_PREFIX);
    let token_hash = sha256_digest(token.as_bytes());
    let row = create_host_agent(
        pool,
        owner_id,
        req.label.trim(),
        req.os_family.as_str(),
        &token_hash,
    )
    .await
    .map_err(|_| {
        ApiFailure::new(
            ApiErrorCode::Internal,
            "failed to register host agent",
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
            action: AuditAction::HostAgentRegistered.as_str(),
            subject_type: "host_agent",
            subject_id: Some(row.id),
            request_id: Some(request_id),
            metadata: &meta,
        },
    )
    .await;

    Ok(ApiResponse {
        status: 201,
        replayed: false,
        body: RegisterHostAgentResponse {
            id: row.id.to_string(),
            label: row.label,
            os_family: HostOsFamily::from_wire(&row.os_family).unwrap_or(req.os_family),
            agent_token: token,
            created_at: row.created_at.to_rfc3339(),
        },
    })
}

/// `POST /internal/v1/host-agents/heartbeat` (`contracts.md` §7).
pub async fn handle_agent_heartbeat(
    pool: &PgPool,
    agent: &HostAgentRow,
    request_id: &str,
    raw_body: &[u8],
) -> Result<ApiResponse<HostAgentHeartbeatResponse>, ApiFailure> {
    let actor = PanelActor::HostAgent { id: agent.id };
    if let Decision::Deny(code) = decide_panel(
        actor,
        PanelOperation::AgentInternal,
        PanelTarget::HostAgent {
            agent_id: Some(&agent.id),
        },
    ) {
        return Err(map_policy_error(code, request_id));
    }

    let req: HostAgentHeartbeatRequest = parse_json_without_local_targets(raw_body, request_id)?;
    req.validate().map_err(|e| {
        ApiFailure::new(
            ApiErrorCode::ValidationFailed,
            "invalid heartbeat payload",
            request_id,
            Some(vec![ErrorDetail {
                field: "body".to_owned(),
                issue: e.to_string(),
            }]),
        )
    })?;

    let now = Utc::now();
    touch_host_agent_heartbeat(pool, agent.id, now)
        .await
        .map_err(|_| {
            ApiFailure::new(
                ApiErrorCode::Internal,
                "failed to update host agent heartbeat",
                request_id,
                None,
            )
        })?;

    let mut updated_servers = 0usize;
    for srv in &req.servers {
        let Ok(server_id) = Uuid::parse_str(&srv.server_id) else {
            continue;
        };
        let upd = HeartbeatServerUpdate {
            server_id,
            host_agent_id: agent.id,
            runtime_state: srv.runtime_state.as_str(),
            transport_mode: srv.transport_mode.as_str(),
            server_version: srv.server_version.as_deref(),
            overlay_host: srv.overlay_host.as_deref(),
            overlay_dns_name: srv.overlay_dns_name.as_deref(),
            overlay_port: srv.overlay_port.map(i32::from),
            radmin_network_name: srv.radmin_network_name.as_deref(),
            player_count: i32::from(srv.player_count),
            max_players: i32::from(srv.max_players),
            status_message: srv.status_message.as_deref(),
            at: now,
        };
        if apply_server_heartbeat(pool, &upd).await.unwrap_or(false) {
            updated_servers = updated_servers.saturating_add(1);
        }
    }

    Ok(ApiResponse {
        status: 200,
        replayed: false,
        body: HostAgentHeartbeatResponse {
            recorded_at: now.to_rfc3339(),
            updated_servers,
        },
    })
}

/// `GET /internal/v1/host-agents/commands/next` (`contracts.md` §7).
pub async fn handle_agent_poll_commands(
    pool: &PgPool,
    agent: &HostAgentRow,
    request_id: &str,
) -> Result<ApiResponse<HostAgentCommandsResponse>, ApiFailure> {
    let now = Utc::now();
    let rows = poll_agent_commands(pool, agent.id, now)
        .await
        .map_err(|_| {
            ApiFailure::new(
                ApiErrorCode::Internal,
                "failed to poll agent commands",
                request_id,
                None,
            )
        })?;
    Ok(ApiResponse {
        status: 200,
        replayed: false,
        body: HostAgentCommandsResponse {
            commands: rows
                .iter()
                .map(|r| command_row_to_dto(r, None, None))
                .collect(),
        },
    })
}

/// `POST /internal/v1/host-agents/commands/{id}/complete` (`contracts.md` §7).
pub async fn handle_agent_complete_command(
    pool: &PgPool,
    ephemeral_invites: &EphemeralInviteStore,
    agent: &HostAgentRow,
    command_id: Uuid,
    request_id: &str,
    raw_body: &[u8],
) -> Result<ApiResponse<ServerCommandDto>, ApiFailure> {
    let req: CompleteServerCommandRequest = parse_json_without_local_targets(raw_body, request_id)?;
    req.validate().map_err(|e| {
        ApiFailure::new(
            ApiErrorCode::ValidationFailed,
            "invalid command completion payload",
            request_id,
            Some(vec![ErrorDetail {
                field: "body".to_owned(),
                issue: e.to_string(),
            }]),
        )
    })?;

    let now = Utc::now();
    let Some(row) = complete_agent_command(
        pool,
        agent.id,
        command_id,
        req.succeeded,
        req.result_code.as_deref(),
        now,
    )
    .await
    .map_err(|_| {
        ApiFailure::new(
            ApiErrorCode::Internal,
            "failed to complete command",
            request_id,
            None,
        )
    })?
    else {
        return Err(ApiFailure::new(
            ApiErrorCode::NotFound,
            "command not found or already completed",
            request_id,
            None,
        ));
    };

    if req.succeeded && row.kind == ServerCommandKind::MintTailscaleInvite.as_str() {
        if let Some(ref url) = req.invite_url {
            let _ = ephemeral_invites.insert(row.id, row.requested_by, url, Instant::now());
        }
    }
    if req.result_summary.is_some()
        || req.log_lines.is_some()
        || req.settings.is_some()
        || req.terraria_settings.is_some()
    {
        let redacted_summary = req.result_summary.as_deref().map(redact_log_line);
        let redacted_logs: Option<Vec<String>> = req
            .log_lines
            .as_ref()
            .map(|lines| lines.iter().map(|l| redact_log_line(l)).collect());
        let _ = ephemeral_invites.insert_output(
            row.id,
            row.requested_by,
            redacted_summary.as_deref(),
            redacted_logs.as_deref(),
            req.settings.as_ref(),
            req.terraria_settings.as_ref(),
            Instant::now(),
        );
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
            actor_type: ActorType::HostAgent,
            actor_id: Some(agent.id),
            action: AuditAction::ServerCommandCompleted.as_str(),
            subject_type: "server_command",
            subject_id: Some(row.id),
            request_id: Some(request_id),
            metadata: &meta,
        },
    )
    .await;

    Ok(ApiResponse {
        status: 200,
        replayed: false,
        body: command_row_to_dto(&row, None, None),
    })
}
