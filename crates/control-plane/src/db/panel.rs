//! PostgreSQL persistence for the shared host-local web panel (`ADR-024`,
//! `migrations/20261218120000_shared_web_panel.up.sql`).
//!
//! Uses runtime-checked `sqlx::query` / `query_as` and the `impl_from_row!` macro from
//! [`crate::db::entities`] (no `sqlx` proc-macros). Never accepts or stores `INV-1` host-local
//! loopback endpoints or plaintext secrets.

use chrono::{DateTime, Utc};
use sqlx::PgPool;
use uuid::Uuid;

use crate::db::entities::impl_from_row;
use crate::error::Result;

/// Row of `host_agents`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostAgentRow {
    pub id: Uuid,
    pub owner_id: Uuid,
    pub label: String,
    pub os_family: String,
    pub last_heartbeat_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
}

impl_from_row!(HostAgentRow {
    id,
    owner_id,
    label,
    os_family,
    last_heartbeat_at,
    created_at,
    revoked_at,
});

/// Row of `shared_servers` joined with its backing `host_agents` metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SharedServerRow {
    pub id: Uuid,
    pub owner_id: Uuid,
    pub host_agent_id: Uuid,
    pub host_label: String,
    pub host_os_family: String,
    pub host_last_heartbeat_at: Option<DateTime<Utc>>,
    pub slug: String,
    pub display_name: String,
    pub game_profile_id: String,
    pub profile_version: i32,
    pub server_version: Option<String>,
    pub transport_mode: String,
    pub approval_mode: String,
    pub runtime_state: String,
    pub overlay_host: Option<String>,
    pub overlay_dns_name: Option<String>,
    pub overlay_port: Option<i32>,
    pub radmin_network_name: Option<String>,
    pub player_count: i32,
    pub max_players: i32,
    pub idle_shutdown_minutes: i32,
    pub status_message: Option<String>,
    pub last_status_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

impl_from_row!(SharedServerRow {
    id,
    owner_id,
    host_agent_id,
    host_label,
    host_os_family,
    host_last_heartbeat_at,
    slug,
    display_name,
    game_profile_id,
    profile_version,
    server_version,
    transport_mode,
    approval_mode,
    runtime_state,
    overlay_host,
    overlay_dns_name,
    overlay_port,
    radmin_network_name,
    player_count,
    max_players,
    idle_shutdown_minutes,
    status_message,
    last_status_at,
    created_at,
});

/// Row of `server_memberships` joined with `users.display_name`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerMemberRow {
    pub id: Uuid,
    pub server_id: Uuid,
    pub user_id: Uuid,
    pub display_name: Option<String>,
    pub role: String,
    pub created_at: DateTime<Utc>,
}

impl_from_row!(ServerMemberRow {
    id,
    server_id,
    user_id,
    display_name,
    role,
    created_at,
});

/// Row of `server_invites`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerInviteRow {
    pub id: Uuid,
    pub server_id: Uuid,
    pub created_by: Uuid,
    pub granted_role: String,
    pub max_claims: i32,
    pub claim_count: i32,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
}

impl_from_row!(ServerInviteRow {
    id,
    server_id,
    created_by,
    granted_role,
    max_claims,
    claim_count,
    created_at,
    expires_at,
    revoked_at,
});

/// Row of `server_commands` joined with `shared_servers.slug`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerCommandRow {
    pub id: Uuid,
    pub server_id: Uuid,
    pub server_slug: String,
    pub requested_by: Uuid,
    pub kind: String,
    pub status: String,
    pub payload_json: Option<serde_json::Value>,
    pub result_code: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

impl_from_row!(ServerCommandRow {
    id,
    server_id,
    server_slug,
    requested_by,
    kind,
    status,
    payload_json,
    result_code,
    created_at,
    updated_at,
    expires_at,
});

/// Parameters to insert a new `shared_servers` row.
#[derive(Debug, Clone)]
pub struct NewSharedServer<'a> {
    pub owner_id: Uuid,
    pub host_agent_id: Uuid,
    pub slug: &'a str,
    pub display_name: &'a str,
    pub game_profile_id: &'a str,
    pub profile_version: i32,
    pub transport_mode: &'a str,
    pub approval_mode: &'a str,
    pub radmin_network_name: Option<&'a str>,
    pub max_players: i32,
    pub idle_shutdown_minutes: i32,
}

/// Parameters to update overlay/runtime fields from a host-agent heartbeat.
#[derive(Debug, Clone)]
pub struct HeartbeatServerUpdate<'a> {
    pub server_id: Uuid,
    pub host_agent_id: Uuid,
    pub runtime_state: &'a str,
    pub transport_mode: &'a str,
    pub server_version: Option<&'a str>,
    pub overlay_host: Option<&'a str>,
    pub overlay_dns_name: Option<&'a str>,
    pub overlay_port: Option<i32>,
    pub radmin_network_name: Option<&'a str>,
    pub player_count: i32,
    pub max_players: i32,
    pub status_message: Option<&'a str>,
    pub at: DateTime<Utc>,
}

/// Insert a newly registered host agent (stores `agent_token_hash`, never plaintext).
pub async fn create_host_agent(
    pool: &PgPool,
    owner_id: Uuid,
    label: &str,
    os_family: &str,
    agent_token_hash: &[u8],
) -> Result<HostAgentRow> {
    let row = sqlx::query_as::<_, HostAgentRow>(
        "insert into host_agents (owner_id, label, os_family, agent_token_hash)
         values ($1, $2, $3, $4)
         returning id, owner_id, label, os_family, last_heartbeat_at, created_at, revoked_at",
    )
    .bind(owner_id)
    .bind(label)
    .bind(os_family)
    .bind(agent_token_hash)
    .fetch_one(pool)
    .await?;
    Ok(row)
}

/// Authenticate an active (unrevoked) host agent by SHA-256 hash of its `gtt_ha_...` token.
pub async fn get_host_agent_by_token_hash(
    pool: &PgPool,
    token_hash: &[u8],
) -> Result<Option<HostAgentRow>> {
    let row = sqlx::query_as::<_, HostAgentRow>(
        "select id, owner_id, label, os_family, last_heartbeat_at, created_at, revoked_at
         from host_agents
         where agent_token_hash = $1 and revoked_at is null",
    )
    .bind(token_hash)
    .fetch_optional(pool)
    .await?;
    Ok(row)
}

/// Fetch an active host agent owned by `owner_id`.
pub async fn get_owned_host_agent(
    pool: &PgPool,
    owner_id: Uuid,
    agent_id: Uuid,
) -> Result<Option<HostAgentRow>> {
    let row = sqlx::query_as::<_, HostAgentRow>(
        "select id, owner_id, label, os_family, last_heartbeat_at, created_at, revoked_at
         from host_agents
         where id = $1 and owner_id = $2 and revoked_at is null",
    )
    .bind(agent_id)
    .bind(owner_id)
    .fetch_optional(pool)
    .await?;
    Ok(row)
}

/// Record a host-agent heartbeat timestamp.
pub async fn touch_host_agent_heartbeat(
    pool: &PgPool,
    agent_id: Uuid,
    at: DateTime<Utc>,
) -> Result<()> {
    sqlx::query(
        "update host_agents set last_heartbeat_at = $2 where id = $1 and revoked_at is null",
    )
    .bind(agent_id)
    .bind(at)
    .execute(pool)
    .await?;
    Ok(())
}

const SELECT_SERVER_BY_ID_SQL: &str = "
    select s.id, s.owner_id, s.host_agent_id,
           a.label as host_label, a.os_family as host_os_family, a.last_heartbeat_at as host_last_heartbeat_at,
           s.slug, s.display_name, s.game_profile_id, s.profile_version, s.server_version,
           s.transport_mode, s.approval_mode, s.runtime_state,
           s.overlay_host, s.overlay_dns_name, s.overlay_port, s.radmin_network_name,
           s.player_count, s.max_players, s.idle_shutdown_minutes, s.status_message,
           s.last_status_at, s.created_at
    from shared_servers s
    join host_agents a on a.id = s.host_agent_id
    where s.id = $1";

const SELECT_ACTIVE_SERVER_BY_ID_SQL: &str = "
    select s.id, s.owner_id, s.host_agent_id,
           a.label as host_label, a.os_family as host_os_family, a.last_heartbeat_at as host_last_heartbeat_at,
           s.slug, s.display_name, s.game_profile_id, s.profile_version, s.server_version,
           s.transport_mode, s.approval_mode, s.runtime_state,
           s.overlay_host, s.overlay_dns_name, s.overlay_port, s.radmin_network_name,
           s.player_count, s.max_players, s.idle_shutdown_minutes, s.status_message,
           s.last_status_at, s.created_at
    from shared_servers s
    join host_agents a on a.id = s.host_agent_id
    where s.id = $1 and s.deleted_at is null";

const LIST_VISIBLE_SERVERS_SQL: &str = "
    select s.id, s.owner_id, s.host_agent_id,
           a.label as host_label, a.os_family as host_os_family, a.last_heartbeat_at as host_last_heartbeat_at,
           s.slug, s.display_name, s.game_profile_id, s.profile_version, s.server_version,
           s.transport_mode, s.approval_mode, s.runtime_state,
           s.overlay_host, s.overlay_dns_name, s.overlay_port, s.radmin_network_name,
           s.player_count, s.max_players, s.idle_shutdown_minutes, s.status_message,
           s.last_status_at, s.created_at
    from shared_servers s
    join host_agents a on a.id = s.host_agent_id
    where s.deleted_at is null and (
        s.owner_id = $1
        or exists (
            select 1 from server_memberships m
            where m.server_id = s.id and m.user_id = $1 and m.revoked_at is null
        )
    )
    order by s.created_at desc
    limit 100";

/// Insert a shared server and return its joined row.
pub async fn create_shared_server(
    pool: &PgPool,
    new: &NewSharedServer<'_>,
) -> Result<SharedServerRow> {
    let id: (Uuid,) = sqlx::query_as(
        "insert into shared_servers (
             owner_id, host_agent_id, slug, display_name, game_profile_id, profile_version,
             transport_mode, approval_mode, radmin_network_name, max_players, idle_shutdown_minutes
         ) values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
         returning id",
    )
    .bind(new.owner_id)
    .bind(new.host_agent_id)
    .bind(new.slug)
    .bind(new.display_name)
    .bind(new.game_profile_id)
    .bind(new.profile_version)
    .bind(new.transport_mode)
    .bind(new.approval_mode)
    .bind(new.radmin_network_name)
    .bind(new.max_players)
    .bind(new.idle_shutdown_minutes)
    .fetch_one(pool)
    .await?;

    let row = sqlx::query_as::<_, SharedServerRow>(SELECT_SERVER_BY_ID_SQL)
        .bind(id.0)
        .fetch_one(pool)
        .await?;
    Ok(row)
}

/// Fetch one non-deleted shared server visible to `caller_id` (either owner or active member).
pub async fn get_visible_server(
    pool: &PgPool,
    server_id: Uuid,
    caller_id: Uuid,
) -> Result<Option<(SharedServerRow, Option<String>)>> {
    let Some(server) = sqlx::query_as::<_, SharedServerRow>(SELECT_ACTIVE_SERVER_BY_ID_SQL)
        .bind(server_id)
        .fetch_optional(pool)
        .await?
    else {
        return Ok(None);
    };
    if server.owner_id == caller_id {
        return Ok(Some((server, None)));
    }
    let role: Option<(String,)> = sqlx::query_as(
        "select role from server_memberships
         where server_id = $1 and user_id = $2 and revoked_at is null",
    )
    .bind(server_id)
    .bind(caller_id)
    .fetch_optional(pool)
    .await?;
    Ok(role.map(|(r,)| (server, Some(r))))
}

/// List all non-deleted shared servers owned by or shared with `caller_id`.
pub async fn list_visible_servers(
    pool: &PgPool,
    caller_id: Uuid,
) -> Result<Vec<(SharedServerRow, Option<String>)>> {
    let servers = sqlx::query_as::<_, SharedServerRow>(LIST_VISIBLE_SERVERS_SQL)
        .bind(caller_id)
        .fetch_all(pool)
        .await?;

    let mut out = Vec::with_capacity(servers.len());
    for srv in servers {
        if srv.owner_id == caller_id {
            out.push((srv, None));
        } else {
            let role: Option<(String,)> = sqlx::query_as(
                "select role from server_memberships
                 where server_id = $1 and user_id = $2 and revoked_at is null",
            )
            .bind(srv.id)
            .bind(caller_id)
            .fetch_optional(pool)
            .await?;
            out.push((srv, role.map(|(r,)| r)));
        }
    }
    Ok(out)
}

/// Update mutable metadata of an owner's shared server.
#[allow(clippy::too_many_arguments)]
pub async fn update_shared_server(
    pool: &PgPool,
    owner_id: Uuid,
    server_id: Uuid,
    display_name: &str,
    transport_mode: &str,
    approval_mode: &str,
    radmin_network_name: Option<&str>,
    max_players: i32,
    idle_shutdown_minutes: i32,
) -> Result<Option<SharedServerRow>> {
    let res = sqlx::query(
        "update shared_servers
         set display_name = $3, transport_mode = $4, approval_mode = $5,
             radmin_network_name = $6, max_players = $7, idle_shutdown_minutes = $8
         where id = $1 and owner_id = $2 and deleted_at is null",
    )
    .bind(server_id)
    .bind(owner_id)
    .bind(display_name)
    .bind(transport_mode)
    .bind(approval_mode)
    .bind(radmin_network_name)
    .bind(max_players)
    .bind(idle_shutdown_minutes)
    .execute(pool)
    .await?;
    if res.rows_affected() == 0 {
        return Ok(None);
    }
    Ok(get_visible_server(pool, server_id, owner_id)
        .await?
        .map(|(s, _)| s))
}

/// Soft-delete an owner's shared server.
pub async fn soft_delete_shared_server(
    pool: &PgPool,
    owner_id: Uuid,
    server_id: Uuid,
) -> Result<bool> {
    let res = sqlx::query(
        "update shared_servers set deleted_at = now()
         where id = $1 and owner_id = $2 and deleted_at is null",
    )
    .bind(server_id)
    .bind(owner_id)
    .execute(pool)
    .await?;
    Ok(res.rows_affected() > 0)
}

/// Apply a heartbeat status report for one server owned by `host_agent_id`.
pub async fn apply_server_heartbeat(
    pool: &PgPool,
    upd: &HeartbeatServerUpdate<'_>,
) -> Result<bool> {
    let res = sqlx::query(
        "update shared_servers
         set runtime_state = $3, transport_mode = $4, server_version = $5,
             overlay_host = $6, overlay_dns_name = $7, overlay_port = $8,
             radmin_network_name = coalesce($9, radmin_network_name),
             player_count = $10, max_players = $11, status_message = $12,
             last_status_at = $13
         where id = $1 and host_agent_id = $2 and deleted_at is null",
    )
    .bind(upd.server_id)
    .bind(upd.host_agent_id)
    .bind(upd.runtime_state)
    .bind(upd.transport_mode)
    .bind(upd.server_version)
    .bind(upd.overlay_host)
    .bind(upd.overlay_dns_name)
    .bind(upd.overlay_port)
    .bind(upd.radmin_network_name)
    .bind(upd.player_count)
    .bind(upd.max_players)
    .bind(upd.status_message)
    .bind(upd.at)
    .execute(pool)
    .await?;
    Ok(res.rows_affected() > 0)
}

/// Create a hashed panel invite (`gtt_sinv_...`).
pub async fn create_server_invite(
    pool: &PgPool,
    server_id: Uuid,
    created_by: Uuid,
    token_hash: &[u8],
    granted_role: &str,
    max_claims: i32,
    expires_at: DateTime<Utc>,
) -> Result<ServerInviteRow> {
    let row = sqlx::query_as::<_, ServerInviteRow>(
        "insert into server_invites (server_id, created_by, token_hash, granted_role, max_claims, expires_at)
         values ($1, $2, $3, $4, $5, $6)
         returning id, server_id, created_by, granted_role, max_claims, claim_count, created_at, expires_at, revoked_at",
    )
    .bind(server_id)
    .bind(created_by)
    .bind(token_hash)
    .bind(granted_role)
    .bind(max_claims)
    .bind(expires_at)
    .fetch_one(pool)
    .await?;
    Ok(row)
}

/// Revoke a server invite scoped to `owner_id` and `server_id`.
pub async fn revoke_server_invite(
    pool: &PgPool,
    owner_id: Uuid,
    server_id: Uuid,
    invite_id: Uuid,
) -> Result<bool> {
    let res = sqlx::query(
        "update server_invites set revoked_at = now()
         where id = $1 and server_id = $2 and revoked_at is null
           and exists (select 1 from shared_servers s where s.id = $2 and s.owner_id = $3 and s.deleted_at is null)",
    )
    .bind(invite_id)
    .bind(server_id)
    .bind(owner_id)
    .execute(pool)
    .await?;
    Ok(res.rows_affected() > 0)
}

/// Atomically claim an unexpired, unrevoked server invite and upsert an active membership.
pub async fn claim_server_invite(
    pool: &PgPool,
    token_hash: &[u8],
    claimant_id: Uuid,
    at: DateTime<Utc>,
) -> Result<Option<(ServerInviteRow, String)>> {
    let mut tx = pool.begin().await?;
    let Some(invite) = sqlx::query_as::<_, ServerInviteRow>(
        "update server_invites
         set claim_count = claim_count + 1
         where token_hash = $1
           and revoked_at is null
           and expires_at > $2
           and claim_count < max_claims
           and exists (select 1 from shared_servers s where s.id = server_invites.server_id and s.deleted_at is null)
         returning id, server_id, created_by, granted_role, max_claims, claim_count, created_at, expires_at, revoked_at",
    )
    .bind(token_hash)
    .bind(at)
    .fetch_optional(&mut *tx)
    .await?
    else {
        tx.rollback().await?;
        return Ok(None);
    };

    // If claimant is already a member, keep their existing active membership without error.
    let existing: Option<(String,)> = sqlx::query_as(
        "select role from server_memberships
         where server_id = $1 and user_id = $2 and revoked_at is null",
    )
    .bind(invite.server_id)
    .bind(claimant_id)
    .fetch_optional(&mut *tx)
    .await?;

    let role = if let Some((r,)) = existing {
        r
    } else {
        sqlx::query(
            "insert into server_memberships (server_id, user_id, role, invited_by)
             values ($1, $2, $3, $4)",
        )
        .bind(invite.server_id)
        .bind(claimant_id)
        .bind(&invite.granted_role)
        .bind(invite.created_by)
        .execute(&mut *tx)
        .await?;
        invite.granted_role.clone()
    };

    tx.commit().await?;
    Ok(Some((invite, role)))
}

/// List active members on a shared server (caller must already be authorized as owner).
pub async fn list_server_members(pool: &PgPool, server_id: Uuid) -> Result<Vec<ServerMemberRow>> {
    let rows = sqlx::query_as::<_, ServerMemberRow>(
        "select m.id, m.server_id, m.user_id, u.display_name, m.role, m.created_at
         from server_memberships m
         join users u on u.id = m.user_id
         where m.server_id = $1 and m.revoked_at is null
         order by m.created_at asc
         limit 100",
    )
    .bind(server_id)
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

/// Change an active member's role on `server_id`.
pub async fn update_server_member_role(
    pool: &PgPool,
    server_id: Uuid,
    user_id: Uuid,
    role: &str,
) -> Result<Option<ServerMemberRow>> {
    let res = sqlx::query(
        "update server_memberships set role = $3
         where server_id = $1 and user_id = $2 and revoked_at is null",
    )
    .bind(server_id)
    .bind(user_id)
    .bind(role)
    .execute(pool)
    .await?;
    if res.rows_affected() == 0 {
        return Ok(None);
    }
    let row = sqlx::query_as::<_, ServerMemberRow>(
        "select m.id, m.server_id, m.user_id, u.display_name, m.role, m.created_at
         from server_memberships m
         join users u on u.id = m.user_id
         where m.server_id = $1 and m.user_id = $2 and m.revoked_at is null",
    )
    .bind(server_id)
    .bind(user_id)
    .fetch_optional(pool)
    .await?;
    Ok(row)
}

/// Revoke an active member from `server_id`.
pub async fn revoke_server_member(pool: &PgPool, server_id: Uuid, user_id: Uuid) -> Result<bool> {
    let res = sqlx::query(
        "update server_memberships set revoked_at = now()
         where server_id = $1 and user_id = $2 and revoked_at is null",
    )
    .bind(server_id)
    .bind(user_id)
    .execute(pool)
    .await?;
    Ok(res.rows_affected() > 0)
}

/// Enqueue a remote command (`pending_approval` or `queued`).
pub async fn create_server_command(
    pool: &PgPool,
    server_id: Uuid,
    requested_by: Uuid,
    kind: &str,
    initial_status: &str,
    payload_json: Option<&serde_json::Value>,
    expires_at: DateTime<Utc>,
) -> Result<ServerCommandRow> {
    let id: (Uuid,) = sqlx::query_as(
        "insert into server_commands (server_id, requested_by, kind, status, payload_json, expires_at)
         values ($1, $2, $3, $4, $5, $6)
         returning id",
    )
    .bind(server_id)
    .bind(requested_by)
    .bind(kind)
    .bind(initial_status)
    .bind(payload_json)
    .bind(expires_at)
    .fetch_one(pool)
    .await?;
    let row = sqlx::query_as::<_, ServerCommandRow>(
        "select c.id, c.server_id, s.slug as server_slug, c.requested_by, c.kind, c.status,
                c.payload_json, c.result_code, c.created_at, c.updated_at, c.expires_at
         from server_commands c
         join shared_servers s on s.id = c.server_id
         where c.id = $1",
    )
    .bind(id.0)
    .fetch_one(pool)
    .await?;
    Ok(row)
}

/// Fetch one command by `(server_id, command_id)`.
pub async fn get_server_command(
    pool: &PgPool,
    server_id: Uuid,
    command_id: Uuid,
) -> Result<Option<ServerCommandRow>> {
    let row = sqlx::query_as::<_, ServerCommandRow>(
        "select c.id, c.server_id, s.slug as server_slug, c.requested_by, c.kind, c.status,
                c.payload_json, c.result_code, c.created_at, c.updated_at, c.expires_at
         from server_commands c
         join shared_servers s on s.id = c.server_id
         where c.id = $1 and c.server_id = $2",
    )
    .bind(command_id)
    .bind(server_id)
    .fetch_optional(pool)
    .await?;
    Ok(row)
}

/// Approve or reject a `pending_approval` command.
pub async fn decide_server_command(
    pool: &PgPool,
    server_id: Uuid,
    command_id: Uuid,
    approver_id: Uuid,
    approve: bool,
) -> Result<Option<ServerCommandRow>> {
    let next_status = if approve { "queued" } else { "rejected" };
    let res = sqlx::query(
        "update server_commands
         set status = $3, approved_by = $4, updated_at = now()
         where id = $1 and server_id = $2 and status = 'pending_approval' and expires_at > now()",
    )
    .bind(command_id)
    .bind(server_id)
    .bind(next_status)
    .bind(approver_id)
    .execute(pool)
    .await?;
    if res.rows_affected() == 0 {
        return Ok(None);
    }
    get_server_command(pool, server_id, command_id).await
}

/// Expire stale commands, atomically dequeue `queued` commands (`FOR UPDATE SKIP LOCKED`) to
/// `dispatched`, and also return `pending_approval` commands so the host desktop UI can prompt.
pub async fn poll_agent_commands(
    pool: &PgPool,
    agent_id: Uuid,
    at: DateTime<Utc>,
) -> Result<Vec<ServerCommandRow>> {
    let mut tx = pool.begin().await?;
    sqlx::query(
        "update server_commands set status = 'expired', updated_at = $1
         where status in ('pending_approval', 'queued', 'dispatched') and expires_at <= $1",
    )
    .bind(at)
    .execute(&mut *tx)
    .await?;

    let dispatched = sqlx::query_as::<_, ServerCommandRow>(
        "with picked as (
             select c.id
             from server_commands c
             join shared_servers s on s.id = c.server_id
             where s.host_agent_id = $1 and s.deleted_at is null
               and c.status = 'queued' and c.expires_at > $2
             order by c.created_at asc
             limit 8
             for update of c skip locked
         )
         update server_commands c
         set status = 'dispatched', updated_at = $2
         from picked, shared_servers s
         where c.id = picked.id and s.id = c.server_id
         returning c.id, c.server_id, s.slug as server_slug, c.requested_by, c.kind, c.status,
                   c.payload_json, c.result_code, c.created_at, c.updated_at, c.expires_at",
    )
    .bind(agent_id)
    .bind(at)
    .fetch_all(&mut *tx)
    .await?;

    let pending = sqlx::query_as::<_, ServerCommandRow>(
        "select c.id, c.server_id, s.slug as server_slug, c.requested_by, c.kind, c.status,
                c.payload_json, c.result_code, c.created_at, c.updated_at, c.expires_at
         from server_commands c
         join shared_servers s on s.id = c.server_id
         where s.host_agent_id = $1 and s.deleted_at is null
           and c.status = 'pending_approval' and c.expires_at > $2
         order by c.created_at asc
         limit 16",
    )
    .bind(agent_id)
    .bind(at)
    .fetch_all(&mut *tx)
    .await?;

    tx.commit().await?;
    let mut combined = dispatched;
    combined.extend(pending);
    Ok(combined)
}

/// Complete a queued, dispatched, or locally-decided `pending_approval` command reported by `agent_id`.
pub async fn complete_agent_command(
    pool: &PgPool,
    agent_id: Uuid,
    command_id: Uuid,
    succeeded: bool,
    result_code: Option<&str>,
    at: DateTime<Utc>,
) -> Result<Option<ServerCommandRow>> {
    let next_status = if succeeded {
        "succeeded"
    } else if result_code == Some("rejected_by_host") {
        "rejected"
    } else {
        "failed"
    };
    let res = sqlx::query(
        "update server_commands c
         set status = $3, result_code = $4, updated_at = $5
         from shared_servers s
         where c.id = $1 and c.server_id = s.id and s.host_agent_id = $2
           and c.status in ('pending_approval', 'queued', 'dispatched')",
    )
    .bind(command_id)
    .bind(agent_id)
    .bind(next_status)
    .bind(result_code)
    .bind(at)
    .execute(pool)
    .await?;
    if res.rows_affected() == 0 {
        return Ok(None);
    }
    let row = sqlx::query_as::<_, ServerCommandRow>(
        "select c.id, c.server_id, s.slug as server_slug, c.requested_by, c.kind, c.status,
                c.payload_json, c.result_code, c.created_at, c.updated_at, c.expires_at
         from server_commands c
         join shared_servers s on s.id = c.server_id
         where c.id = $1",
    )
    .bind(command_id)
    .fetch_optional(pool)
    .await?;
    Ok(row)
}
