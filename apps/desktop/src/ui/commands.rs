//! Canonical in-process [`WorkerCommand`] builders and JSON response parsers shared between
//! the native `egui` views and `apps/desktop/tests/ui_bridge_contract_tests.rs`.
//!
//! Centralizing route paths, request payload keys, and response parsers here guarantees zero
//! contract drift between the desktop UI and [`crate::engine_bridge::EngineBridge`].

use std::collections::BTreeMap;

use crate::ui::worker::WorkerCommand;

/// Parsed backup summary from `ManagedServerDetailDto.backups`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedBackup {
    /// Backup directory identifier.
    pub id: String,
    /// Approximate size in bytes.
    pub size_bytes: u64,
}

/// Parsed installed tModLoader mod entry from `TModLoaderServerModsStatus.installed`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedModEntry {
    /// Internal mod name (without `.tmod`).
    pub mod_name: String,
    /// Optional mod version string.
    pub mod_version: Option<String>,
    /// Whether enabled in `enabled.json`.
    pub enabled: bool,
    /// Size in bytes.
    pub size_bytes: u64,
}

/// Extract an editable `BTreeMap<String, String>` from `GET /api/engine/server/settings` or
/// `GET /api/engine/servers/{slug}/settings`.
///
/// For Minecraft (`is_terraria == false`), `MinecraftSettings` serializes `snake_case` field
/// names (`max_players`, `allow_flight`, `white_list`), whereas `patch_minecraft_settings`
/// validates against canonical `kebab-case` `server.properties` keys (`max-players`,
/// `allow-flight`, `white-list`). Converting `_` to `-` ensures round-trip saves succeed.
pub fn extract_settings_map(
    payload: &serde_json::Value,
    is_terraria: bool,
) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let source = payload
        .get("settings")
        .or_else(|| payload.get("properties"))
        .unwrap_or(payload);
    if let Some(obj) = source.as_object() {
        for (k, v) in obj {
            let key = if is_terraria {
                k.clone()
            } else {
                k.replace('_', "-")
            };
            let s = match v {
                serde_json::Value::String(s) => s.clone(),
                serde_json::Value::Bool(b) => b.to_string(),
                serde_json::Value::Number(n) => n.to_string(),
                serde_json::Value::Null => String::new(),
                other => other.to_string(),
            };
            out.insert(key, s);
        }
    }
    out
}

/// Parse `ManagedServerDetailDto.backups` (`Vec<LocalBackupSummary>`) into typed rows.
pub fn parse_backup_summaries(detail: &serde_json::Value) -> Vec<ParsedBackup> {
    let Some(arr) = detail.get("backups").and_then(|v| v.as_array()) else {
        return Vec::new();
    };
    arr.iter()
        .filter_map(|item| {
            if let Some(obj) = item.as_object() {
                let id = obj.get("id").and_then(|v| v.as_str())?.to_owned();
                let size_bytes = obj.get("size_bytes").and_then(|v| v.as_u64()).unwrap_or(0);
                Some(ParsedBackup { id, size_bytes })
            } else {
                item.as_str().map(|s| ParsedBackup {
                    id: s.to_owned(),
                    size_bytes: 0,
                })
            }
        })
        .collect()
}

/// Parse `GET /api/engine/servers/{slug}/tmodloader/mods` (`TModLoaderServerModsStatus`).
pub fn parse_tmodloader_mods(payload: &serde_json::Value) -> (Vec<ParsedModEntry>, Vec<String>) {
    let mods_obj = payload.get("mods").unwrap_or(payload);
    let installed = mods_obj
        .get("installed")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|item| {
                    let mod_name = item.get("mod_name").and_then(|v| v.as_str())?.to_owned();
                    let mod_version = item
                        .get("mod_version")
                        .and_then(|v| v.as_str())
                        .map(str::to_owned);
                    let enabled = item
                        .get("enabled")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    let size_bytes = item.get("size_bytes").and_then(|v| v.as_u64()).unwrap_or(0);
                    Some(ParsedModEntry {
                        mod_name,
                        mod_version,
                        enabled,
                        size_bytes,
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    let missing = mods_obj
        .get("missing_enabled")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();
    (installed, missing)
}

/// Resolve the official Mojang `version_url` for a `version_id` from fetched manifest entries.
pub fn resolve_mojang_version_url(
    versions: &[serde_json::Value],
    version_id: &str,
    fallback_url: &str,
) -> Option<String> {
    let trimmed_id = version_id.trim();
    if let Some(found) = versions.iter().find_map(|v| {
        let id = v.get("id").and_then(|s| s.as_str())?;
        if id == trimmed_id {
            v.get("url").and_then(|u| u.as_str()).map(str::to_owned)
        } else {
            None
        }
    }) {
        return Some(found);
    }
    let fb = fallback_url.trim();
    if fb.starts_with("https://") {
        Some(fb.to_owned())
    } else {
        None
    }
}

/// Build `POST /api/engine/tailscale/token` (`api_token` key required by `EngineBridge`).
pub fn save_tailscale_token_cmd(api_token: &str) -> WorkerCommand {
    WorkerCommand::InvokeJson {
        tag: "tailscale_token_save".to_owned(),
        method: "POST",
        path: "/api/engine/tailscale/token".to_owned(),
        body: Some(serde_json::json!({ "api_token": api_token.trim() })),
    }
}

/// Build `POST /api/engine/servers/{slug}/terraria/install` in local import mode.
pub fn terraria_install_local_cmd(slug: &str, local_path: &str) -> WorkerCommand {
    WorkerCommand::InvokeJson {
        tag: format!("server_import_bin:{slug}"),
        method: "POST",
        path: format!("/api/engine/servers/{slug}/terraria/install"),
        body: Some(serde_json::json!({
            "mode": "local",
            "local_path": local_path.trim(),
        })),
    }
}

/// Build `POST /api/engine/servers/{slug}/tmodloader/install` in local link mode.
pub fn tmodloader_link_local_cmd(slug: &str, install_dir: &str) -> WorkerCommand {
    WorkerCommand::InvokeJson {
        tag: format!("server_import_bin:{slug}"),
        method: "POST",
        path: format!("/api/engine/servers/{slug}/tmodloader/install"),
        body: Some(serde_json::json!({
            "mode": "local_link",
            "install_dir": install_dir.trim(),
        })),
    }
}

/// Build `POST /api/engine/servers/{slug}/terraria/world/import`.
pub fn terraria_import_world_cmd(slug: &str, source_path: &str) -> WorkerCommand {
    WorkerCommand::InvokeJson {
        tag: format!("server_import_world:{slug}"),
        method: "POST",
        path: format!("/api/engine/servers/{slug}/terraria/world/import"),
        body: Some(serde_json::json!({
            "source_path": source_path.trim(),
            "link_sync": true,
        })),
    }
}

/// Build `GET /api/engine/servers/{slug}/tmodloader/mods`.
pub fn tmodloader_list_mods_cmd(slug: &str) -> WorkerCommand {
    WorkerCommand::InvokeJson {
        tag: format!("server_mods:{slug}"),
        method: "GET",
        path: format!("/api/engine/servers/{slug}/tmodloader/mods"),
        body: None,
    }
}

/// Build `POST /api/engine/servers/{slug}/tmodloader/mods/import`.
pub fn tmodloader_import_mod_cmd(slug: &str, source_path: &str) -> WorkerCommand {
    WorkerCommand::InvokeJson {
        tag: format!("server_mods_import:{slug}"),
        method: "POST",
        path: format!("/api/engine/servers/{slug}/tmodloader/mods/import"),
        body: Some(serde_json::json!({
            "source_path": source_path.trim(),
            "enable": true,
        })),
    }
}

/// Build `POST /api/engine/servers/{slug}/tmodloader/mods/toggle` (`mod_name` key required).
pub fn tmodloader_toggle_mod_cmd(slug: &str, mod_name: &str, enabled: bool) -> WorkerCommand {
    WorkerCommand::InvokeJson {
        tag: format!("server_mod_toggle:{slug}"),
        method: "POST",
        path: format!("/api/engine/servers/{slug}/tmodloader/mods/toggle"),
        body: Some(serde_json::json!({
            "mod_name": mod_name,
            "enabled": enabled,
        })),
    }
}

/// Build `POST /api/engine/servers/{slug}/eula`.
pub fn server_set_eula_cmd(slug: &str, accepted: bool) -> WorkerCommand {
    WorkerCommand::InvokeJson {
        tag: format!("server_eula:{slug}"),
        method: "POST",
        path: format!("/api/engine/servers/{slug}/eula"),
        body: Some(serde_json::json!({ "accepted": accepted })),
    }
}

/// Build `POST /api/engine/server/download` or `POST /api/engine/servers/{slug}/download`
/// with required `version_id` and `version_url`.
pub fn mojang_download_cmd(
    slug: Option<&str>,
    version_id: &str,
    version_url: &str,
) -> WorkerCommand {
    let (tag, path) = match slug {
        Some(s) => (
            format!("server_download:{s}"),
            format!("/api/engine/servers/{s}/download"),
        ),
        None => (
            "legacy_mojang_download".to_owned(),
            "/api/engine/server/download".to_owned(),
        ),
    };
    WorkerCommand::InvokeJson {
        tag,
        method: "POST",
        path,
        body: Some(serde_json::json!({
            "version_id": version_id.trim(),
            "version_url": version_url.trim(),
        })),
    }
}

/// Build `POST /api/engine/server/provision` (`ProvisionServerRequestDto` uses `jar_path` and
/// optional `expected_sha256`).
pub fn managed_provision_cmd(
    profile_id: &str,
    jar_path: Option<&str>,
    expected_sha256: Option<&str>,
    accept_eula: bool,
) -> WorkerCommand {
    let mut body = serde_json::json!({
        "profile_id": profile_id,
        "accept_eula": accept_eula,
    });
    if let Some(p) = jar_path.map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(obj) = body.as_object_mut() {
            obj.insert("jar_path".to_owned(), serde_json::json!(p));
        }
    }
    if let Some(sha) = expected_sha256.map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(obj) = body.as_object_mut() {
            obj.insert("expected_sha256".to_owned(), serde_json::json!(sha));
        }
    }
    WorkerCommand::InvokeJson {
        tag: "managed_provision".to_owned(),
        method: "POST",
        path: "/api/engine/server/provision".to_owned(),
        body: Some(body),
    }
}

/// Build `POST /api/engine/server/backup` (`BackupWorldRequestDto` uses `backup_id`).
pub fn managed_backup_cmd(profile_id: &str, backup_id: Option<&str>) -> WorkerCommand {
    let mut body = serde_json::json!({ "profile_id": profile_id });
    if let Some(bid) = backup_id.map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(obj) = body.as_object_mut() {
            obj.insert("backup_id".to_owned(), serde_json::json!(bid));
        }
    }
    WorkerCommand::InvokeJson {
        tag: "managed_backup".to_owned(),
        method: "POST",
        path: "/api/engine/server/backup".to_owned(),
        body: Some(body),
    }
}

/// Build `DELETE /api/engine/servers/{slug}` with explicit `delete_files` flag.
pub fn delete_server_cmd(slug: &str, delete_files: bool) -> WorkerCommand {
    WorkerCommand::InvokeJson {
        tag: format!("server_delete:{slug}"),
        method: "DELETE",
        path: format!("/api/engine/servers/{slug}"),
        body: Some(serde_json::json!({ "delete_files": delete_files })),
    }
}

/// Build `POST /api/engine/tailscale/config` to persist Tailscale listen port without restart.
pub fn save_tailscale_port_cmd(port: u16) -> WorkerCommand {
    WorkerCommand::InvokeJson {
        tag: "tailscale_port_save".to_owned(),
        method: "POST",
        path: "/api/engine/tailscale/config".to_owned(),
        body: Some(serde_json::json!({ "port": port })),
    }
}

/// Build `DELETE /api/engine/tailscale/invite` to revoke an existing Tailscale device share invite.
pub fn delete_tailscale_invite_cmd(invite_id: &str) -> WorkerCommand {
    WorkerCommand::InvokeJson {
        tag: format!("tailscale_invite_del:{invite_id}"),
        method: "DELETE",
        path: "/api/engine/tailscale/invite".to_owned(),
        body: Some(serde_json::json!({ "invite_id": invite_id })),
    }
}

/// Build `POST /api/engine/servers/{slug}/meta` to update server metadata (name, ports, RAM).
pub fn server_update_meta_cmd(slug: &str, body: serde_json::Value) -> WorkerCommand {
    WorkerCommand::InvokeJson {
        tag: format!("server_meta:{slug}"),
        method: "POST",
        path: format!("/api/engine/servers/{slug}/meta"),
        body: Some(body),
    }
}

/// Build `POST /api/engine/servers/{slug}/terraria/install` in official ZIP mode.
pub fn terraria_install_zip_cmd(
    slug: &str,
    version_digits: &str,
    expected_sha256: Option<&str>,
) -> WorkerCommand {
    let mut body = serde_json::json!({
        "mode": "official_zip",
        "version_digits": version_digits.trim(),
    });
    if let Some(sha) = expected_sha256.map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(obj) = body.as_object_mut() {
            obj.insert("expected_sha256".to_owned(), serde_json::json!(sha));
        }
    }
    WorkerCommand::InvokeJson {
        tag: format!("server_import_bin:{slug}"),
        method: "POST",
        path: format!("/api/engine/servers/{slug}/terraria/install"),
        body: Some(body),
    }
}

/// Build `POST /api/engine/servers/{slug}/tmodloader/install` in GitHub ZIP mode (`SRV-002`).
pub fn tmodloader_install_zip_cmd(
    slug: &str,
    release_tag: &str,
    expected_sha256: &str,
) -> WorkerCommand {
    WorkerCommand::InvokeJson {
        tag: format!("server_import_bin:{slug}"),
        method: "POST",
        path: format!("/api/engine/servers/{slug}/tmodloader/install"),
        body: Some(serde_json::json!({
            "mode": "github_zip",
            "release_tag": release_tag.trim(),
            "expected_sha256": expected_sha256.trim(),
        })),
    }
}

/// Build `POST /api/engine/servers/{slug}/terraria/world/sync` (`auto` | `pull` | `push`).
pub fn terraria_world_sync_cmd(slug: &str, direction: &str) -> WorkerCommand {
    WorkerCommand::InvokeJson {
        tag: format!("terraria_world_sync:{slug}"),
        method: "POST",
        path: format!("/api/engine/servers/{slug}/terraria/world/sync"),
        body: Some(serde_json::json!({ "direction": direction })),
    }
}

/// Build `POST /api/engine/servers/{slug}/terraria/world/unlink`.
pub fn terraria_world_unlink_cmd(slug: &str) -> WorkerCommand {
    WorkerCommand::InvokeJson {
        tag: format!("terraria_world_unlink:{slug}"),
        method: "POST",
        path: format!("/api/engine/servers/{slug}/terraria/world/unlink"),
        body: Some(serde_json::json!({})),
    }
}

/// Build `POST /api/engine/servers/{slug}/terraria/copy-password`.
pub fn terraria_copy_password_cmd(slug: &str) -> WorkerCommand {
    WorkerCommand::InvokeJson {
        tag: format!("terraria_reveal_pw:{slug}"),
        method: "POST",
        path: format!("/api/engine/servers/{slug}/terraria/copy-password"),
        body: Some(serde_json::json!({})),
    }
}

/// Build `GET /api/engine/servers/{slug}/banlist`.
pub fn server_banlist_cmd(slug: &str) -> WorkerCommand {
    WorkerCommand::InvokeJson {
        tag: format!("server_banlist:{slug}"),
        method: "GET",
        path: format!("/api/engine/servers/{slug}/banlist"),
        body: None,
    }
}

/// Build `POST /api/engine/servers/{slug}/backups/policy`.
pub fn server_backup_policy_cmd(
    slug: &str,
    daily_backup_enabled: bool,
    daily_backup_retention: u16,
) -> WorkerCommand {
    WorkerCommand::InvokeJson {
        tag: format!("server_backup_policy:{slug}"),
        method: "POST",
        path: format!("/api/engine/servers/{slug}/backups/policy"),
        body: Some(serde_json::json!({
            "daily_backup_enabled": daily_backup_enabled,
            "daily_backup_retention": daily_backup_retention.clamp(1, 30),
        })),
    }
}

/// Build `POST /api/engine/servers/{slug}/tmodloader/mods/import-pack`.
pub fn tmodloader_import_modpack_cmd(slug: &str, pack_path: &str) -> WorkerCommand {
    WorkerCommand::InvokeJson {
        tag: format!("server_mods_import_pack:{slug}"),
        method: "POST",
        path: format!("/api/engine/servers/{slug}/tmodloader/mods/import-pack"),
        body: Some(serde_json::json!({ "pack_path": pack_path.trim() })),
    }
}

/// Build `POST /api/engine/servers/{slug}/tmodloader/mods/resync`.
pub fn tmodloader_resync_mods_cmd(slug: &str, reenable_disabled: bool) -> WorkerCommand {
    WorkerCommand::InvokeJson {
        tag: format!("server_mods_resync:{slug}"),
        method: "POST",
        path: format!("/api/engine/servers/{slug}/tmodloader/mods/resync"),
        body: Some(serde_json::json!({ "reenable_disabled": reenable_disabled })),
    }
}

/// Build `DELETE /api/engine/servers/{slug}/tmodloader/mods`.
pub fn tmodloader_remove_mod_cmd(slug: &str, mod_name: &str) -> WorkerCommand {
    WorkerCommand::InvokeJson {
        tag: format!("server_mod_remove:{slug}"),
        method: "DELETE",
        path: format!("/api/engine/servers/{slug}/tmodloader/mods"),
        body: Some(serde_json::json!({ "mod_name": mod_name })),
    }
}
