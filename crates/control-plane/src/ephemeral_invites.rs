//! Bounded, RAM-only rendezvous store for one-shot Tailscale node-share invite URLs
//! (`ADR-024`, `PNL-002`, `AGENTS.md` §7).
//!
//! Minted Tailscale invite URLs are never written to PostgreSQL or logs. An entry is bound to
//! `(command_id, recipient_user_id)`, expires after [`EPHEMERAL_INVITE_TTL`], is deleted on the
//! first successful read, and zeroizes its UTF-8 bytes when dropped or evicted.

use std::collections::HashMap;
use std::fmt;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use uuid::Uuid;

/// Maximum entries retained concurrently in [`EphemeralInviteStore`].
pub const MAX_EPHEMERAL_INVITES: usize = 256;

/// Lifetime of a minted invite URL before automatic eviction (`120 seconds`).
pub const EPHEMERAL_INVITE_TTL: Duration = Duration::from_secs(120);

struct Entry {
    recipient_user_id: Uuid,
    url_bytes: Vec<u8>,
    expires_at: Instant,
}

impl Drop for Entry {
    fn drop(&mut self) {
        self.url_bytes.fill(0);
    }
}

/// RAM-only output returned once for completed operator commands (`create_backup`, `fetch_logs`,
/// `fetch_settings`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EphemeralCommandOutput {
    /// Short bounded summary (e.g., backup label/size), never persisted to PostgreSQL.
    pub summary: Option<String>,
    /// Bounded, IP-redacted recent log lines, never persisted to PostgreSQL.
    pub log_lines: Option<Vec<String>>,
    /// Allow-listed `server.properties` snapshot for `fetch_settings`, never persisted to PostgreSQL.
    pub settings: Option<gtt_protocol::OperatorSettingsPatch>,
    /// Allow-listed Terraria `serverconfig.txt` snapshot for `fetch_settings`, never persisted to PostgreSQL.
    pub terraria_settings: Option<gtt_protocol::TerrariaOperatorSettingsPatch>,
}

struct OutputEntry {
    recipient_user_id: Uuid,
    summary_bytes: Option<Vec<u8>>,
    log_lines: Option<Vec<Vec<u8>>>,
    settings_json: Option<Vec<u8>>,
    terraria_settings_json: Option<Vec<u8>>,
    expires_at: Instant,
}

impl Drop for OutputEntry {
    fn drop(&mut self) {
        if let Some(ref mut bytes) = self.summary_bytes {
            bytes.fill(0);
        }
        if let Some(ref mut lines) = self.log_lines {
            for line in lines.iter_mut() {
                line.fill(0);
            }
        }
        if let Some(ref mut bytes) = self.settings_json {
            bytes.fill(0);
        }
        if let Some(ref mut bytes) = self.terraria_settings_json {
            bytes.fill(0);
        }
    }
}

/// Thread-safe, bounded, single-read store for ephemeral Tailscale invite URLs and operator
/// command outputs (summaries and IP-redacted log snapshots).
#[derive(Default)]
pub struct EphemeralInviteStore {
    inner: Mutex<HashMap<Uuid, Entry>>,
    outputs: Mutex<HashMap<Uuid, OutputEntry>>,
}

impl fmt::Debug for EphemeralInviteStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let count = self.inner.lock().map(|g| g.len()).unwrap_or(0);
        let output_count = self.outputs.lock().map(|g| g.len()).unwrap_or(0);
        f.debug_struct("EphemeralInviteStore")
            .field("active_entries", &count)
            .field("active_outputs", &output_count)
            .field("urls", &"[REDACTED]")
            .field("outputs", &"[REDACTED]")
            .finish()
    }
}

impl EphemeralInviteStore {
    /// Create an empty store.
    pub fn new() -> Self {
        Self::default()
    }

    /// Store a minted invite URL for `recipient_user_id`. Returns `false` if the store is full
    /// after evicting expired entries.
    pub fn insert(
        &self,
        command_id: Uuid,
        recipient_user_id: Uuid,
        invite_url: &str,
        now: Instant,
    ) -> bool {
        let Ok(mut map) = self.inner.lock() else {
            return false;
        };
        map.retain(|_, entry| entry.expires_at > now);
        if map.len() >= MAX_EPHEMERAL_INVITES && !map.contains_key(&command_id) {
            return false;
        }
        map.insert(
            command_id,
            Entry {
                recipient_user_id,
                url_bytes: invite_url.as_bytes().to_vec(),
                expires_at: now + EPHEMERAL_INVITE_TTL,
            },
        );
        true
    }

    /// Remove and return the invite URL if it exists, is unexpired, and belongs to
    /// `caller_user_id`. Subsequent calls return `None`.
    pub fn take_once(
        &self,
        command_id: Uuid,
        caller_user_id: Uuid,
        now: Instant,
    ) -> Option<String> {
        let Ok(mut map) = self.inner.lock() else {
            return None;
        };
        map.retain(|_, entry| entry.expires_at > now);
        let authorized = map
            .get(&command_id)
            .is_some_and(|e| e.recipient_user_id == caller_user_id);
        if !authorized {
            return None;
        }
        let entry = map.remove(&command_id)?;
        String::from_utf8(entry.url_bytes.clone()).ok()
    }

    /// Current entry count (excluding entries expired at `now`).
    pub fn len_at(&self, now: Instant) -> usize {
        let Ok(mut map) = self.inner.lock() else {
            return 0;
        };
        map.retain(|_, entry| entry.expires_at > now);
        map.len()
    }

    /// Store a RAM-only operator command output (summary, redacted log lines, and/or settings
    /// snapshot) bound to `(command_id, recipient_user_id)`. Returns `false` if full.
    #[allow(clippy::too_many_arguments)]
    pub fn insert_output(
        &self,
        command_id: Uuid,
        recipient_user_id: Uuid,
        summary: Option<&str>,
        log_lines: Option<&[String]>,
        settings: Option<&gtt_protocol::OperatorSettingsPatch>,
        terraria_settings: Option<&gtt_protocol::TerrariaOperatorSettingsPatch>,
        now: Instant,
    ) -> bool {
        let Ok(mut map) = self.outputs.lock() else {
            return false;
        };
        map.retain(|_, entry| entry.expires_at > now);
        if map.len() >= MAX_EPHEMERAL_INVITES && !map.contains_key(&command_id) {
            return false;
        }
        let settings_json = settings.and_then(|s| serde_json::to_vec(s).ok());
        let terraria_settings_json = terraria_settings.and_then(|s| serde_json::to_vec(s).ok());
        map.insert(
            command_id,
            OutputEntry {
                recipient_user_id,
                summary_bytes: summary.map(|s| s.as_bytes().to_vec()),
                log_lines: log_lines
                    .map(|lines| lines.iter().map(|l| l.as_bytes().to_vec()).collect()),
                settings_json,
                terraria_settings_json,
                expires_at: now + EPHEMERAL_INVITE_TTL,
            },
        );
        true
    }

    /// Remove and return the RAM-only operator output once if unexpired and owned by `caller_user_id`.
    pub fn take_output_once(
        &self,
        command_id: Uuid,
        caller_user_id: Uuid,
        now: Instant,
    ) -> Option<EphemeralCommandOutput> {
        let Ok(mut map) = self.outputs.lock() else {
            return None;
        };
        map.retain(|_, entry| entry.expires_at > now);
        let authorized = map
            .get(&command_id)
            .is_some_and(|e| e.recipient_user_id == caller_user_id);
        if !authorized {
            return None;
        }
        let entry = map.remove(&command_id)?;
        let summary = entry
            .summary_bytes
            .as_ref()
            .and_then(|b| String::from_utf8(b.clone()).ok());
        let log_lines = entry.log_lines.as_ref().map(|lines| {
            lines
                .iter()
                .filter_map(|b| String::from_utf8(b.clone()).ok())
                .collect()
        });
        let settings = entry
            .settings_json
            .as_ref()
            .and_then(|b| serde_json::from_slice(b).ok());
        let terraria_settings = entry
            .terraria_settings_json
            .as_ref()
            .and_then(|b| serde_json::from_slice(b).ok());
        Some(EphemeralCommandOutput {
            summary,
            log_lines,
            settings,
            terraria_settings,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn burns_on_first_read_enforces_recipient_and_expires() {
        let store = EphemeralInviteStore::new();
        let cmd = Uuid::new_v4();
        let alice = Uuid::new_v4();
        let bob = Uuid::new_v4();
        let t0 = Instant::now();
        let url = "https://login.tailscale.com/admin/invite/OneShotSecret";

        assert!(store.insert(cmd, alice, url, t0));
        // Debug never exposes the secret URL.
        assert!(!format!("{store:?}").contains("OneShotSecret"));
        // Wrong user cannot steal or burn Alice's invite.
        assert_eq!(store.take_once(cmd, bob, t0), None);
        // Alice reads it once.
        assert_eq!(store.take_once(cmd, alice, t0).as_deref(), Some(url));
        // Second read returns None.
        assert_eq!(store.take_once(cmd, alice, t0), None);

        // Expiry check.
        let cmd2 = Uuid::new_v4();
        assert!(store.insert(cmd2, alice, url, t0));
        assert_eq!(
            store.take_once(
                cmd2,
                alice,
                t0 + EPHEMERAL_INVITE_TTL + Duration::from_secs(1)
            ),
            None
        );
    }

    #[test]
    fn rejects_insert_when_capacity_is_full() {
        let store = EphemeralInviteStore::new();
        let user = Uuid::new_v4();
        let t0 = Instant::now();
        for _ in 0..MAX_EPHEMERAL_INVITES {
            assert!(store.insert(
                Uuid::new_v4(),
                user,
                "https://login.tailscale.com/admin/invite/x",
                t0
            ));
        }
        assert!(!store.insert(
            Uuid::new_v4(),
            user,
            "https://login.tailscale.com/admin/invite/overflow",
            t0
        ));
    }

    #[test]
    fn operator_outputs_burn_on_first_read_and_enforce_recipient() {
        let store = EphemeralInviteStore::new();
        let cmd = Uuid::new_v4();
        let alice = Uuid::new_v4();
        let bob = Uuid::new_v4();
        let t0 = Instant::now();
        let lines = vec!["[INFO] Done (1.2s)!".to_owned()];

        assert!(store.insert_output(cmd, alice, Some("backup_ok"), Some(&lines), None, None, t0));
        assert!(!format!("{store:?}").contains("backup_ok"));
        assert_eq!(store.take_output_once(cmd, bob, t0), None);
        let out = store.take_output_once(cmd, alice, t0);
        assert_eq!(
            out,
            Some(EphemeralCommandOutput {
                summary: Some("backup_ok".to_owned()),
                log_lines: Some(lines),
                settings: None,
                terraria_settings: None,
            })
        );
        assert_eq!(store.take_output_once(cmd, alice, t0), None);

        // Terraria RAM-only settings snapshot also burns on first read.
        let cmd_tr = Uuid::new_v4();
        let tr = gtt_protocol::TerrariaOperatorSettingsPatch {
            motd: Some("Crimson".to_owned()),
            difficulty: Some("expert".to_owned()),
            ..gtt_protocol::TerrariaOperatorSettingsPatch::default()
        };
        assert!(store.insert_output(cmd_tr, alice, None, None, None, Some(&tr), t0));
        let tr_out = store.take_output_once(cmd_tr, alice, t0);
        assert_eq!(tr_out.and_then(|o| o.terraria_settings), Some(tr));
        assert_eq!(store.take_output_once(cmd_tr, alice, t0), None);
    }
}
