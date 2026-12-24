//! Database-backed integration tests for the ADR-024 shared web panel routes and persistence
//! layer (`T-133`, `PNL-001`–`PNL-008`, `INV-1`, `SEC-009`).
//!
//! Follows the exact `REQUIRE_DB_TESTS` / `DATABASE_URL` skip-guard discipline from
//! `tests/invariants_db.rs`:
//! - Skips loudly on developer machines with no `DATABASE_URL`.
//! - Fails hard in CI when `REQUIRE_DB_TESTS=true` and PostgreSQL is unset or unreachable.

use std::path::PathBuf;

use gtt_control_plane::db::accounts;
use gtt_control_plane::db::entities::UserStatus;
use gtt_control_plane::ephemeral_invites::EphemeralInviteStore;
use gtt_control_plane::policy::PanelActor;
use gtt_control_plane::routes::host_agents::{
    authenticate_host_agent, handle_agent_complete_command, handle_agent_heartbeat,
    handle_agent_poll_commands, handle_register_host_agent,
};
use gtt_control_plane::routes::servers::{
    handle_claim_server_invite, handle_create_server, handle_create_server_command,
    handle_create_server_invite, handle_decide_server_command, handle_delete_server,
    handle_get_server, handle_get_server_command, handle_list_server_members, handle_list_servers,
    handle_revoke_server_member, handle_update_server, handle_update_server_member,
};
use gtt_control_plane::Database;
use gtt_profiles::Registry;
use gtt_protocol::{ApiErrorCode, ServerCommandStatus, ServerMemberRole};
use sqlx::PgPool;
use uuid::Uuid;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn database_required() -> bool {
    std::env::var("REQUIRE_DB_TESTS").is_ok_and(|v| v == "true")
}

async fn pool() -> Option<PgPool> {
    let url = std::env::var("DATABASE_URL").unwrap_or_default();
    if url.is_empty() {
        assert!(
            !database_required(),
            "REQUIRE_DB_TESTS=true but DATABASE_URL is unset"
        );
        return None;
    }
    match Database::connect(&url).await {
        Ok(db) => Some(db.pool().clone()),
        Err(e) => {
            eprintln!("FATAL: DATABASE_URL is set but the connection failed: {e}");
            assert!(
                !database_required(),
                "REQUIRE_DB_TESTS=true but the database could not be reached: {e}"
            );
            None
        }
    }
}

macro_rules! require_db {
    ($pool:expr) => {
        match $pool {
            Some(p) => p,
            None => {
                assert!(
                    !database_required(),
                    "REQUIRE_DB_TESTS=true, so this test must run rather than skip"
                );
                eprintln!(
                    "SKIPPED: no database was promised (REQUIRE_DB_TESTS unset). \
                     This test did not run."
                );
                return Ok(());
            }
        }
    };
}

fn load_profiles() -> Result<Registry, Box<dyn std::error::Error>> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("profiles");
    Ok(Registry::load_dir(&dir)?)
}

async fn make_user(pool: &PgPool, tag: &str) -> Result<PanelActor, Box<dyn std::error::Error>> {
    let sub = format!("panel-test-{tag}-{}", Uuid::new_v4());
    let row = accounts::upsert_user(pool, "https://panel-test.example", &sub, Some(tag)).await?;
    Ok(PanelActor::User {
        id: row.id,
        status: UserStatus::Active,
    })
}

#[tokio::test]
async fn panel_db_tests_must_not_silently_skip_when_a_database_is_required() -> TestResult {
    let _pool = require_db!(pool().await);
    Ok(())
}

#[tokio::test]
async fn panel_host_agent_and_shared_server_crud_and_not_found_isolation() -> TestResult {
    let pool = require_db!(pool().await);
    let registry = load_profiles()?;
    let owner = make_user(&pool, "owner").await?;
    let stranger = make_user(&pool, "stranger").await?;

    // 1. Register host agent and verify bearer token authenticates via SHA-256 hash lookup.
    let reg_body = br#"{"label":"Owner PC","os_family":"windows"}"#;
    let reg = handle_register_host_agent(&pool, owner, "req_reg_1", reg_body)
        .await
        .map_err(|e| format!("register_host_agent failed: {e:?}"))?;
    assert_eq!(reg.status, 201);
    assert!(reg.body.agent_token.starts_with("gtt_ha_"));
    let agent = authenticate_host_agent(&pool, &reg.body.agent_token, "req_auth_1")
        .await
        .map_err(|e| format!("authenticate_host_agent failed: {e:?}"))?;
    assert_eq!(agent.id.to_string(), reg.body.id);

    // 2. Reject INV-1 local_port payload on server creation.
    let bad_body = serde_json::json!({
        "host_agent_id": reg.body.id,
        "slug": "bad-server",
        "display_name": "Bad Server",
        "game_profile_id": "minecraft-java",
        "transport_mode": "tailscale",
        "approval_mode": "host_approval_required",
        "local_port": 25565
    });
    let bad_res = handle_create_server(
        &pool,
        &registry,
        owner,
        "req_srv_bad",
        &serde_json::to_vec(&bad_body)?,
    )
    .await;
    assert!(
        matches!(bad_res, Err(ref f) if f.response.error.code == ApiErrorCode::ValidationFailed)
    );

    // 3. Create valid shared server in Radmin mode with room name.
    let create_body = serde_json::json!({
        "host_agent_id": reg.body.id,
        "slug": "friday-smp",
        "display_name": "Friday SMP",
        "game_profile_id": "minecraft-java",
        "transport_mode": "radmin",
        "approval_mode": "host_approval_required",
        "radmin_network_name": "FriendsSMP-Room"
    });
    let created = handle_create_server(
        &pool,
        &registry,
        owner,
        "req_srv_1",
        &serde_json::to_vec(&create_body)?,
    )
    .await
    .map_err(|e| format!("create_server failed: {e:?}"))?;
    assert_eq!(created.status, 201);
    assert_eq!(
        created.body.connect.radmin_network_name.as_deref(),
        Some("FriendsSMP-Room")
    );
    let server_id = Uuid::parse_str(&created.body.id)?;

    // 4. Non-member stranger receives 404 not_found (SEC-009), never 403.
    let stranger_get = handle_get_server(&pool, stranger, server_id, "req_stranger_get").await;
    assert!(
        matches!(stranger_get, Err(ref f) if f.status == 404 && f.response.error.code == ApiErrorCode::NotFound)
    );

    // 5. PATCH with explicit null clears radmin_network_name and switches transport_mode to tailscale.
    let patch_body = br#"{"transport_mode":"tailscale","radmin_network_name":null}"#;
    let updated = handle_update_server(&pool, owner, server_id, "req_srv_patch", patch_body)
        .await
        .map_err(|e| format!("update_server failed: {e:?}"))?;
    assert_eq!(updated.status, 200);
    assert_eq!(updated.body.connect.radmin_network_name, None);

    // 6. Owner sees it in list_servers; after soft delete it disappears.
    let listed = handle_list_servers(&pool, owner, "req_srv_list")
        .await
        .map_err(|e| format!("list_servers failed: {e:?}"))?;
    assert!(listed.body.iter().any(|s| s.id == created.body.id));

    let deleted = handle_delete_server(&pool, owner, server_id, "req_srv_del")
        .await
        .map_err(|e| format!("delete_server failed: {e:?}"))?;
    assert_eq!(deleted.status, 204);

    let after_del = handle_get_server(&pool, owner, server_id, "req_srv_gone").await;
    assert!(matches!(after_del, Err(ref f) if f.status == 404));

    Ok(())
}

#[tokio::test]
async fn panel_server_invites_atomic_claim_role_update_and_revocation() -> TestResult {
    let pool = require_db!(pool().await);
    let registry = load_profiles()?;
    let owner = make_user(&pool, "inv-owner").await?;
    let friend = make_user(&pool, "inv-friend").await?;
    let latecomer = make_user(&pool, "inv-late").await?;

    let reg = handle_register_host_agent(
        &pool,
        owner,
        "req_inv_reg",
        br#"{"label":"Host","os_family":"windows"}"#,
    )
    .await
    .map_err(|e| format!("register failed: {e:?}"))?;
    let create_body = serde_json::json!({
        "host_agent_id": reg.body.id,
        "slug": "invite-test-smp",
        "display_name": "Invite Test SMP",
        "game_profile_id": "minecraft-java",
        "transport_mode": "tailscale",
        "approval_mode": "auto_for_starters"
    });
    let srv = handle_create_server(
        &pool,
        &registry,
        owner,
        "req_inv_srv",
        &serde_json::to_vec(&create_body)?,
    )
    .await
    .map_err(|e| format!("create_server failed: {e:?}"))?;
    let server_id = Uuid::parse_str(&srv.body.id)?;

    // 1. Create single-use viewer invite.
    let inv = handle_create_server_invite(
        &pool,
        owner,
        server_id,
        "req_inv_create",
        br#"{"granted_role":"viewer","max_claims":1,"expires_in_seconds":3600}"#,
    )
    .await
    .map_err(|e| format!("create_invite failed: {e:?}"))?;
    assert_eq!(inv.status, 201);
    assert!(inv.body.secret.starts_with("gtt_sinv_"));

    // 2. Friend claims invite.
    let claim_body = serde_json::json!({ "secret": inv.body.secret });
    let claimed = handle_claim_server_invite(
        &pool,
        friend,
        "req_inv_claim_1",
        &serde_json::to_vec(&claim_body)?,
    )
    .await
    .map_err(|e| format!("claim_invite failed: {e:?}"))?;
    assert_eq!(claimed.body.id, srv.body.id);

    // 3. Exhausted invite fails with 422 invitation_invalid.
    let second_claim = handle_claim_server_invite(
        &pool,
        latecomer,
        "req_inv_claim_2",
        &serde_json::to_vec(&claim_body)?,
    )
    .await;
    assert!(
        matches!(second_claim, Err(ref f) if f.status == 422 && f.response.error.code == ApiErrorCode::InvitationInvalid)
    );

    // 4. Owner lists members, promotes friend from viewer -> starter, then revokes membership.
    let members = handle_list_server_members(&pool, owner, server_id, "req_mem_list")
        .await
        .map_err(|e| format!("list_members failed: {e:?}"))?;
    let friend_id = match friend {
        PanelActor::User { id, .. } => id,
        _ => return Err("unexpected actor".into()),
    };
    assert!(members
        .body
        .iter()
        .any(|m| m.user_id == friend_id.to_string() && m.role == ServerMemberRole::Viewer));

    let promoted = handle_update_server_member(
        &pool,
        owner,
        server_id,
        friend_id,
        "req_mem_patch",
        br#"{"role":"starter"}"#,
    )
    .await
    .map_err(|e| format!("update_member failed: {e:?}"))?;
    assert_eq!(promoted.body.role, ServerMemberRole::Starter);

    let revoked = handle_revoke_server_member(&pool, owner, server_id, friend_id, "req_mem_rev")
        .await
        .map_err(|e| format!("revoke_member failed: {e:?}"))?;
    assert_eq!(revoked.status, 204);

    // Friend can no longer view the server (404 not_found).
    let friend_after = handle_get_server(&pool, friend, server_id, "req_mem_gone").await;
    assert!(matches!(friend_after, Err(ref f) if f.status == 404));

    Ok(())
}

#[tokio::test]
async fn panel_commands_approval_skip_locked_completion_and_ephemeral_invite_burn() -> TestResult {
    let pool = require_db!(pool().await);
    let registry = load_profiles()?;
    let ephemeral = EphemeralInviteStore::new();
    let owner = make_user(&pool, "cmd-owner").await?;
    let starter = make_user(&pool, "cmd-starter").await?;

    let reg = handle_register_host_agent(
        &pool,
        owner,
        "req_cmd_reg",
        br#"{"label":"Cmd Host","os_family":"windows"}"#,
    )
    .await
    .map_err(|e| format!("register failed: {e:?}"))?;
    let agent = authenticate_host_agent(&pool, &reg.body.agent_token, "req_cmd_auth")
        .await
        .map_err(|e| format!("auth agent failed: {e:?}"))?;

    let create_body = serde_json::json!({
        "host_agent_id": reg.body.id,
        "slug": "cmd-test-smp",
        "display_name": "Cmd Test SMP",
        "game_profile_id": "minecraft-java",
        "transport_mode": "tailscale",
        "approval_mode": "host_approval_required"
    });
    let srv = handle_create_server(
        &pool,
        &registry,
        owner,
        "req_cmd_srv",
        &serde_json::to_vec(&create_body)?,
    )
    .await
    .map_err(|e| format!("create_server failed: {e:?}"))?;
    let server_id = Uuid::parse_str(&srv.body.id)?;

    // Invite starter.
    let inv = handle_create_server_invite(
        &pool,
        owner,
        server_id,
        "req_cmd_inv",
        br#"{"granted_role":"starter","max_claims":1,"expires_in_seconds":3600}"#,
    )
    .await
    .map_err(|e| format!("create_invite failed: {e:?}"))?;
    let claim_body = serde_json::json!({ "secret": inv.body.secret });
    let _ = handle_claim_server_invite(
        &pool,
        starter,
        "req_cmd_claim",
        &serde_json::to_vec(&claim_body)?,
    )
    .await
    .map_err(|e| format!("claim failed: {e:?}"))?;

    // 1. Before any heartbeat, requesting start_server returns 409 host_offline.
    let offline_err = handle_create_server_command(
        &pool,
        starter,
        server_id,
        Some("idem-cmd-offline-1"),
        "req_cmd_off",
        br#"{"kind":"start_server"}"#,
    )
    .await;
    assert!(
        matches!(offline_err, Err(ref f) if f.status == 409 && f.response.error.code == ApiErrorCode::Conflict && f.response.error.message.contains("host_offline"))
    );

    // 2. Host agent sends heartbeat bringing server online.
    let hb_body = serde_json::json!({
        "servers": [{
            "server_id": srv.body.id,
            "runtime_state": "offline",
            "transport_mode": "tailscale",
            "overlay_host": "100.64.0.42",
            "overlay_port": 25565,
            "player_count": 0,
            "max_players": 20,
            "server_version": "1.21.4"
        }]
    });
    let hb = handle_agent_heartbeat(&pool, &agent, "req_cmd_hb", &serde_json::to_vec(&hb_body)?)
        .await
        .map_err(|e| format!("heartbeat failed: {e:?}"))?;
    assert_eq!(hb.status, 200);

    // 3. Starter cannot execute operator command (`create_backup` -> 403 forbidden).
    let starter_op_err = handle_create_server_command(
        &pool,
        starter,
        server_id,
        Some("idem-cmd-op-denied"),
        "req_cmd_op_deny",
        br#"{"kind":"create_backup"}"#,
    )
    .await;
    assert!(
        matches!(starter_op_err, Err(ref f) if f.status == 403 && f.response.error.code == ApiErrorCode::Forbidden)
    );

    // 4. Starter requests `start_server` -> pending_approval. Host rejects locally via agent complete.
    let cmd1 = handle_create_server_command(
        &pool,
        starter,
        server_id,
        Some("idem-cmd-start-1"),
        "req_cmd_start_1",
        br#"{"kind":"start_server"}"#,
    )
    .await
    .map_err(|e| format!("create_cmd_1 failed: {e:?}"))?;
    assert_eq!(cmd1.body.status, ServerCommandStatus::PendingApproval);
    let cmd1_id = Uuid::parse_str(&cmd1.body.id)?;

    let poll1 = handle_agent_poll_commands(&pool, &agent, "req_poll_1")
        .await
        .map_err(|e| format!("poll_1 failed: {e:?}"))?;
    assert!(poll1.body.commands.iter().any(|c| c.id == cmd1.body.id));

    let rejected = handle_agent_complete_command(
        &pool,
        &ephemeral,
        &agent,
        cmd1_id,
        "req_comp_rej",
        br#"{"succeeded":false,"result_code":"rejected_by_host","result_summary":"host declined locally"}"#,
    )
    .await
    .map_err(|e| format!("complete reject failed: {e:?}"))?;
    assert_eq!(rejected.body.status, ServerCommandStatus::Rejected);

    // 5. Starter requests second `start_server` -> owner approves via decision route -> dispatched.
    let cmd_app = handle_create_server_command(
        &pool,
        starter,
        server_id,
        Some("idem-cmd-start-2"),
        "req_cmd_start_2",
        br#"{"kind":"start_server"}"#,
    )
    .await
    .map_err(|e| format!("create_cmd_app failed: {e:?}"))?;
    assert_eq!(cmd_app.body.status, ServerCommandStatus::PendingApproval);
    let cmd_app_id = Uuid::parse_str(&cmd_app.body.id)?;

    let approved = handle_decide_server_command(
        &pool,
        owner,
        server_id,
        cmd_app_id,
        "req_decide_2",
        br#"{"approve":true}"#,
    )
    .await
    .map_err(|e| format!("decide failed: {e:?}"))?;
    assert_eq!(approved.body.status, ServerCommandStatus::Queued);

    // 6. Starter requests `mint_tailscale_invite` -> queued -> agent polls -> completes with
    //    `invite_url` -> starter reads once & burns.
    let cmd2 = handle_create_server_command(
        &pool,
        starter,
        server_id,
        Some("idem-cmd-ts-1"),
        "req_cmd_ts_1",
        br#"{"kind":"mint_tailscale_invite"}"#,
    )
    .await
    .map_err(|e| format!("create_cmd_2 failed: {e:?}"))?;
    assert_eq!(cmd2.body.status, ServerCommandStatus::Queued);
    let cmd2_id = Uuid::parse_str(&cmd2.body.id)?;

    let poll2 = handle_agent_poll_commands(&pool, &agent, "req_poll_2")
        .await
        .map_err(|e| format!("poll_2 failed: {e:?}"))?;
    assert!(poll2
        .body
        .commands
        .iter()
        .any(|c| c.id == cmd2.body.id && c.status == ServerCommandStatus::Dispatched));

    let invite_url = "https://login.tailscale.com/admin/invite/oneShotToken99";
    let complete_body = serde_json::json!({
        "succeeded": true,
        "result_code": "invite_minted",
        "invite_url": invite_url
    });
    let comp = handle_agent_complete_command(
        &pool,
        &ephemeral,
        &agent,
        cmd2_id,
        "req_comp_ts",
        &serde_json::to_vec(&complete_body)?,
    )
    .await
    .map_err(|e| format!("complete ts failed: {e:?}"))?;
    assert_eq!(comp.body.status, ServerCommandStatus::Succeeded);

    // First read by requester returns the one-shot Tailscale invite URL.
    let first_read =
        handle_get_server_command(&pool, &ephemeral, starter, server_id, cmd2_id, "req_get_1")
            .await
            .map_err(|e| format!("get_cmd 1 failed: {e:?}"))?;
    assert_eq!(
        first_read.body.ephemeral_tailscale_invite_url.as_deref(),
        Some(invite_url)
    );

    // Second read gets None (burned on first read, never persisted in PostgreSQL).
    let second_read =
        handle_get_server_command(&pool, &ephemeral, starter, server_id, cmd2_id, "req_get_2")
            .await
            .map_err(|e| format!("get_cmd 2 failed: {e:?}"))?;
    assert_eq!(second_read.body.ephemeral_tailscale_invite_url, None);

    // 7. Owner requests `fetch_logs` -> host completes with IP-bearing line -> redacted & burned on read.
    let cmd3 = handle_create_server_command(
        &pool,
        owner,
        server_id,
        Some("idem-cmd-logs-1"),
        "req_cmd_logs_1",
        br#"{"kind":"fetch_logs","payload":{"max_lines":20}}"#,
    )
    .await
    .map_err(|e| format!("create_cmd_3 failed: {e:?}"))?;
    let cmd3_id = Uuid::parse_str(&cmd3.body.id)?;
    let _ = handle_agent_poll_commands(&pool, &agent, "req_poll_3")
        .await
        .map_err(|e| format!("poll_3 failed: {e:?}"))?;
    let log_complete = serde_json::json!({
        "succeeded": true,
        "result_code": "logs_fetched",
        "result_summary": "1 line(s)",
        "log_lines": ["[INFO] Player joined from 203.0.113.55"]
    });
    let _ = handle_agent_complete_command(
        &pool,
        &ephemeral,
        &agent,
        cmd3_id,
        "req_comp_logs",
        &serde_json::to_vec(&log_complete)?,
    )
    .await
    .map_err(|e| format!("complete logs failed: {e:?}"))?;
    let logs_read = handle_get_server_command(
        &pool,
        &ephemeral,
        owner,
        server_id,
        cmd3_id,
        "req_get_logs_1",
    )
    .await
    .map_err(|e| format!("get_logs 1 failed: {e:?}"))?;
    let lines = logs_read.body.ephemeral_log_lines.unwrap_or_default();
    assert_eq!(lines.len(), 1);
    assert!(lines.first().is_some_and(|l| !l.contains("203.0.113.55")));
    let logs_read_2 = handle_get_server_command(
        &pool,
        &ephemeral,
        owner,
        server_id,
        cmd3_id,
        "req_get_logs_2",
    )
    .await
    .map_err(|e| format!("get_logs 2 failed: {e:?}"))?;
    assert_eq!(logs_read_2.body.ephemeral_log_lines, None);

    Ok(())
}
