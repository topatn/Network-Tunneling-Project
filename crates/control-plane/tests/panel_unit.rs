//! Unit tests for ADR-024 shared web panel invariants: `INV-1` migration/source scan and
//! `decide_panel` no-leak authorization matrix (`T-133`, `PNL-001`, `PNL-004`, `PNL-008`).

use gtt_control_plane::db::audit;
use gtt_control_plane::db::entities::UserStatus;
use gtt_control_plane::db::invariants::scan_for_local_targets;
use gtt_control_plane::policy::{
    decide_panel, Decision, ErrorCode, PanelActor, PanelOperation, PanelTarget,
};
use gtt_control_plane::redaction::{redact_log_line, scan_for_sensitive_leaks};
use gtt_protocol::ServerMemberRole;
use uuid::Uuid;

const PANEL_MIGRATION_UP: &str =
    include_str!("../../../migrations/20261218120000_shared_web_panel.up.sql");
const PANEL_DB_SRC: &str = include_str!("../src/db/panel.rs");

#[test]
fn inv1_panel_migration_and_db_layer_contain_no_local_target_stems() {
    assert_eq!(
        scan_for_local_targets(PANEL_MIGRATION_UP),
        Vec::<String>::new()
    );
    assert_eq!(scan_for_local_targets(PANEL_DB_SRC), Vec::<String>::new());
}

#[test]
fn panel_policy_preserves_not_found_indistinguishability_for_non_members() {
    let owner = Uuid::new_v4();
    let stranger = Uuid::new_v4();
    let viewer = Uuid::new_v4();
    let starter = Uuid::new_v4();
    let agent = Uuid::new_v4();
    let other_agent = Uuid::new_v4();

    let server_ops = [
        PanelOperation::ViewServer,
        PanelOperation::ManageServer,
        PanelOperation::ManageMembers,
        PanelOperation::RequestStartServer,
        PanelOperation::RequestStopServer,
        PanelOperation::RequestTailscaleInvite,
        PanelOperation::ApproveCommand,
    ];

    // Stranger (active or suspended) gets identical NotFound for someone else's server and an absent server.
    for status in [UserStatus::Active, UserStatus::Suspended] {
        let actor = PanelActor::User {
            id: stranger,
            status,
        };
        for op in server_ops {
            let theirs = decide_panel(
                actor,
                op,
                PanelTarget::SharedServer {
                    owner: Some(&owner),
                    member_role: None,
                },
            );
            let absent = decide_panel(
                actor,
                op,
                PanelTarget::SharedServer {
                    owner: None,
                    member_role: None,
                },
            );
            assert_eq!(theirs, Decision::Deny(ErrorCode::NotFound), "op={op:?}");
            assert_eq!(absent, Decision::Deny(ErrorCode::NotFound), "op={op:?}");
        }
    }

    // Viewer can view & request Tailscale invite, but gets Forbidden on Start/Stop/Manage.
    let viewer_actor = PanelActor::User {
        id: viewer,
        status: UserStatus::Active,
    };
    let viewer_target = PanelTarget::SharedServer {
        owner: Some(&owner),
        member_role: Some(ServerMemberRole::Viewer),
    };
    assert_eq!(
        decide_panel(viewer_actor, PanelOperation::ViewServer, viewer_target),
        Decision::Allow
    );
    assert_eq!(
        decide_panel(
            viewer_actor,
            PanelOperation::RequestTailscaleInvite,
            viewer_target
        ),
        Decision::Allow
    );
    assert_eq!(
        decide_panel(
            viewer_actor,
            PanelOperation::RequestStartServer,
            viewer_target
        ),
        Decision::Deny(ErrorCode::Forbidden)
    );
    assert_eq!(
        decide_panel(viewer_actor, PanelOperation::ManageServer, viewer_target),
        Decision::Deny(ErrorCode::Forbidden)
    );

    // Starter can start/stop, cannot manage/approve.
    let starter_actor = PanelActor::User {
        id: starter,
        status: UserStatus::Active,
    };
    let starter_target = PanelTarget::SharedServer {
        owner: Some(&owner),
        member_role: Some(ServerMemberRole::Starter),
    };
    assert_eq!(
        decide_panel(
            starter_actor,
            PanelOperation::RequestStartServer,
            starter_target
        ),
        Decision::Allow
    );
    assert_eq!(
        decide_panel(
            starter_actor,
            PanelOperation::ApproveCommand,
            starter_target
        ),
        Decision::Deny(ErrorCode::Forbidden)
    );

    // HostAgent can only act on its own id.
    let agent_actor = PanelActor::HostAgent { id: agent };
    assert_eq!(
        decide_panel(
            agent_actor,
            PanelOperation::AgentInternal,
            PanelTarget::HostAgent {
                agent_id: Some(&agent),
            },
        ),
        Decision::Allow
    );
    assert_eq!(
        decide_panel(
            agent_actor,
            PanelOperation::AgentInternal,
            PanelTarget::HostAgent {
                agent_id: Some(&other_agent),
            },
        ),
        Decision::Deny(ErrorCode::NotFound)
    );
}

#[test]
fn audit_metadata_still_rejects_raw_ips_and_radmin_passwords() {
    assert!(audit::build([(
        "radmin_password".to_owned(),
        serde_json::Value::String("secret".to_owned()),
    )])
    .is_err());
    assert!(audit::build([(
        "invite_url".to_owned(),
        serde_json::Value::String("https://login.tailscale.com/admin/invite/x".to_owned()),
    )])
    .is_err());
    assert!(audit::build([(
        "reason".to_owned(),
        serde_json::Value::String("26.1.2.3".to_owned()),
    )])
    .is_err());
    assert!(audit::build([(
        "transport_mode".to_owned(),
        serde_json::Value::String("tailscale".to_owned()),
    )])
    .is_ok());
}

#[test]
fn redaction_catches_host_agent_tokens_server_invites_and_tailscale_invite_urls() {
    let samples = [
        "token=gtt_ha_abcdefghijklmnopqrstuvwxyz123456",
        "invite gtt_sinv_abcdefghijklmnopqrstuvwxyz123456",
        "key=tskey-api-k1234567890-abcdef",
        "share=https://login.tailscale.com/admin/invite/abc123XYZ",
        r#"{"agent_token":"gtt_ha_secret123","radmin_password":"pw","note":"https://login.tailscale.com/admin/invite/oneShot99"}"#,
    ];
    for raw in samples {
        let leaks = scan_for_sensitive_leaks(raw);
        assert!(
            !leaks.is_empty(),
            "scanner should flag sensitive sample: {raw}"
        );
        let redacted = redact_log_line(raw);
        assert!(
            scan_for_sensitive_leaks(&redacted).is_empty(),
            "redacted output still flagged leaks: {redacted}"
        );
        assert!(!redacted.contains("gtt_ha_"));
        assert!(!redacted.contains("gtt_sinv_"));
        assert!(!redacted.contains("tskey-api-"));
        assert!(!redacted.contains("login.tailscale.com/admin/invite/"));
    }
}

#[test]
fn panel_policy_enforces_operator_rbac_and_not_found_for_strangers() {
    let owner = Uuid::new_v4();
    let operator = Uuid::new_v4();
    let starter = Uuid::new_v4();
    let viewer = Uuid::new_v4();
    let stranger = Uuid::new_v4();

    // Host owner & Operator role are allowed OperateServer.
    assert_eq!(
        decide_panel(
            PanelActor::User {
                id: owner,
                status: UserStatus::Active,
            },
            PanelOperation::OperateServer,
            PanelTarget::SharedServer {
                owner: Some(&owner),
                member_role: None,
            },
        ),
        Decision::Allow
    );
    assert_eq!(
        decide_panel(
            PanelActor::User {
                id: operator,
                status: UserStatus::Active,
            },
            PanelOperation::OperateServer,
            PanelTarget::SharedServer {
                owner: Some(&owner),
                member_role: Some(ServerMemberRole::Operator),
            },
        ),
        Decision::Allow
    );

    // Starter & Viewer receive Forbidden (visible server, insufficient role).
    for (uid, role) in [
        (starter, ServerMemberRole::Starter),
        (viewer, ServerMemberRole::Viewer),
    ] {
        assert_eq!(
            decide_panel(
                PanelActor::User {
                    id: uid,
                    status: UserStatus::Active,
                },
                PanelOperation::OperateServer,
                PanelTarget::SharedServer {
                    owner: Some(&owner),
                    member_role: Some(role),
                },
            ),
            Decision::Deny(ErrorCode::Forbidden)
        );
    }

    // Stranger receives NotFound (SEC-009).
    assert_eq!(
        decide_panel(
            PanelActor::User {
                id: stranger,
                status: UserStatus::Active,
            },
            PanelOperation::OperateServer,
            PanelTarget::SharedServer {
                owner: Some(&owner),
                member_role: None,
            },
        ),
        Decision::Deny(ErrorCode::NotFound)
    );
}

#[test]
fn terraria_security_notes_and_game_command_validation_enforce_adr025() {
    use gtt_control_plane::routes::servers::{security_note_for, validate_command_for_game};
    use gtt_protocol::{
        CreateServerCommandRequest, OperatorSettingsPatch, OverlayTransportMode, ServerCommandKind,
        ServerCommandPayload, TerrariaOperatorSettingsPatch,
    };

    let ts_note = security_note_for("terraria", OverlayTransportMode::Tailscale, Some(7777));
    assert!(ts_note.contains("Terraria"));
    assert!(ts_note.contains("7777"));
    assert!(ts_note.contains("UPnP disabled"));
    assert!(!ts_note.contains("Minecraft"));

    let rad_note = security_note_for("terraria", OverlayTransportMode::Radmin, Some(7877));
    assert!(rad_note.contains("Terraria"));
    assert!(!rad_note.contains("Minecraft"));

    let mc_note = security_note_for("minecraft-java", OverlayTransportMode::Tailscale, None);
    assert!(mc_note.contains("Minecraft"));
    assert!(mc_note.contains("25565"));

    // Terraria rejects Minecraft whitelist commands and Minecraft settings payloads.
    let wl_cmd = CreateServerCommandRequest {
        kind: ServerCommandKind::WhitelistAdd,
        payload: Some(ServerCommandPayload {
            settings: None,
            terraria_settings: None,
            username: Some("Alex_01".to_owned()),
            max_lines: None,
        }),
    };
    assert!(validate_command_for_game("terraria", &wl_cmd).is_err());
    assert!(validate_command_for_game("minecraft-java", &wl_cmd).is_ok());

    let mc_set = CreateServerCommandRequest {
        kind: ServerCommandKind::UpdateSettings,
        payload: Some(ServerCommandPayload {
            settings: Some(OperatorSettingsPatch {
                motd: Some("MC".to_owned()),
                ..OperatorSettingsPatch::default()
            }),
            terraria_settings: None,
            username: None,
            max_lines: None,
        }),
    };
    assert!(validate_command_for_game("terraria", &mc_set).is_err());
    assert!(validate_command_for_game("minecraft-java", &mc_set).is_ok());

    let tr_set = CreateServerCommandRequest {
        kind: ServerCommandKind::UpdateSettings,
        payload: Some(ServerCommandPayload {
            settings: None,
            terraria_settings: Some(TerrariaOperatorSettingsPatch {
                motd: Some("Terraria Co-op".to_owned()),
                difficulty: Some("expert".to_owned()),
                ..TerrariaOperatorSettingsPatch::default()
            }),
            username: None,
            max_lines: None,
        }),
    };
    assert!(validate_command_for_game("terraria", &tr_set).is_ok());
    assert!(validate_command_for_game("tmodloader", &tr_set).is_ok());
    assert!(validate_command_for_game("tmodloader", &wl_cmd).is_err());
    assert!(validate_command_for_game("tmodloader", &mc_set).is_err());
    assert!(validate_command_for_game("minecraft-java", &tr_set).is_err());

    let tml_ts = security_note_for("tmodloader", OverlayTransportMode::Tailscale, Some(7777));
    assert!(tml_ts.contains("tModLoader"));
    assert!(tml_ts.contains("-nosteam"));
    assert!(tml_ts.contains("7777"));

    let tml_rad = security_note_for("tmodloader", OverlayTransportMode::Radmin, Some(7877));
    assert!(tml_rad.contains("tModLoader"));
    assert!(tml_rad.contains("syncs required mods"));
}
