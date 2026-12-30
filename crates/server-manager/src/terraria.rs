//! Host-local Vanilla Terraria Dedicated Server (`TerrariaServer.exe`) configuration,
//! hybrid binary acquisition, archive verification, banlist reading, and console presence parsing
//! (`ADR-025`, `GAME-001`, `SRV-002`, `SRV-003`, `SRV-004`, `SRV-005`, `SRV-010`, `SRV-011`).
//!
//! # Security & Hardening Guarantees
//!
//! * **UPnP structurally disabled (`research.md` §2.1, `SRV-004`):** `upnp=0` is locked in
//!   `serverconfig.txt` and `-noupnp` is always passed on the command line.
//! * **Loopback & path confinement (`SRV-005`, `SRV-010`, `INV-1`):** `ip=127.0.0.1`, `port`,
//!   `world`, `worldpath`, `banlist`, and `password` are structurally protected from settings
//!   patches. World files stay inside `servers/<slug>/worlds/` and `banlist.txt` stays inside
//!   `servers/<slug>/`.
//! * **Hybrid binary verification (`SRV-002`, `SRV-003`):** Supports (1) read-only local/Steam
//!   `TerrariaServer.exe` import into confined `servers/<slug>/bin/` and (2) official
//!   `https://terraria.org/api/download/pc-dedicated-server/terraria-server-<digits>.zip`
//!   downloads verified in constant time against pinned SHA-256 digests (or a host-provided
//!   SHA-256) with pre-extraction zip-slip validation via built-in `bsdtar`.

use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Stdio;

use crate::no_window_command;

use serde::{Deserialize, Serialize};
use sha2::{Digest as Sha2Digest, Sha256};

use crate::config::MAX_CONFIG_BYTES;
use crate::supervisor::redact_log_ips;

/// Profile identifier for Vanilla Terraria (`profiles/terraria.json`).
pub const TERRARIA_PROFILE_ID: &str = "terraria";

/// Readiness line emitted by `TerrariaServer.exe` once listening (`ADR-025`, `SRV-007`).
pub const TERRARIA_READY_MARKER: &str = "Server started";

/// Graceful shutdown command written to `TerrariaServer.exe` stdin to save and exit (`SRV-007`).
pub const TERRARIA_STOP_COMMAND: &str = "exit";

/// Default Terraria TCP listen port (`profiles/terraria.json`).
pub const TERRARIA_DEFAULT_PORT: u16 = 7777;

/// Strict HTTPS prefix for official Re-Logic dedicated server ZIP archives (`ADR-025`).
pub const TERRARIA_OFFICIAL_DOWNLOAD_PREFIX: &str =
    "https://terraria.org/api/download/pc-dedicated-server/terraria-server-";

/// Maximum accepted bytes for a downloaded Terraria dedicated server ZIP (`128 MiB`).
pub const MAX_TERRARIA_ZIP_BYTES: u64 = 128 * 1024 * 1024;

/// Maximum accepted bytes for a local `TerrariaServer.exe` binary (`64 MiB`).
pub const MAX_TERRARIA_EXE_BYTES: u64 = 64 * 1024 * 1024;

/// Maximum accepted bytes for a single sibling runtime DLL copied alongside `TerrariaServer.exe`.
const MAX_SIBLING_DLL_BYTES: u64 = 32 * 1024 * 1024;

/// Maximum sibling files copied from a local Terraria install directory.
const MAX_LOCAL_IMPORT_FILES: usize = 32;

/// Maximum archive entries inspected in a Terraria ZIP (`AGENTS.md` §4).
pub const MAX_TERRARIA_ZIP_ENTRIES: usize = 256;

/// Maximum `tar -tf` stdout listing bytes (`64 KiB`).
const MAX_TAR_LIST_BYTES: usize = 64 * 1024;

/// Maximum entries read from `banlist.txt`.
pub const MAX_TERRARIA_BANLIST_ENTRIES: usize = 256;

/// Keys structurally protected from Terraria gameplay-settings patches (`ADR-025`, `ADR-026`,
/// `SRV-004`, `SRV-005`, `SRV-010`).
pub const PROTECTED_TERRARIA_KEYS: &[&str] = &[
    "ip",
    "port",
    "upnp",
    "world",
    "worldpath",
    "banlist",
    "password",
    "modpath",
];

/// Allow-listed `serverconfig.txt` keys editable via the Terraria settings UI (`PNL-006`).
pub const EDITABLE_TERRARIA_KEYS: &[&str] = &[
    "motd",
    "maxplayers",
    "worldname",
    "autocreate",
    "difficulty",
    "seed",
    "secure",
    "language",
    "npcstream",
    "priority",
    "slowliquids",
];

/// Supported Terraria server localization codes.
pub const ALLOWED_TERRARIA_LANGUAGES: &[&str] = &[
    "en-US", "de-DE", "it-IT", "fr-FR", "es-ES", "ru-RU", "zh-Hans", "pt-BR", "pl-PL",
];

const HEX: [char; 16] = [
    '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f',
];

/// One official `terraria.org` dedicated server release with an empirically verified SHA-256
/// digest (`ADR-025`, `SRV-002`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TerrariaReleaseEntry {
    /// Human-readable version label (e.g. `"1.4.6.2"`).
    pub version_label: String,
    /// Digit-only version suffix used in `terraria-server-<digits>.zip` (e.g. `"1462"`).
    pub version_digits: String,
    /// Official HTTPS URL on `terraria.org`.
    pub url: String,
    /// Lowercase 64-character hex SHA-256 digest of the ZIP archive.
    pub sha256: String,
    /// Expected archive byte length.
    pub size_bytes: u64,
}

/// Return the pinned catalog of official `terraria.org` PC dedicated server releases whose
/// SHA-256 digests were empirically verified on 2026-12-21 (`ADR-025`, `E-22`).
pub fn pinned_terraria_releases() -> Vec<TerrariaReleaseEntry> {
    vec![
        TerrariaReleaseEntry {
            version_label: "1.4.6.2".to_owned(),
            version_digits: "1462".to_owned(),
            url: format!("{TERRARIA_OFFICIAL_DOWNLOAD_PREFIX}1462.zip"),
            sha256: "51a1f96c9f2c781cfaa28bd2467d4d11427fad3da90c3e6d21984ba6278deb80".to_owned(),
            size_bytes: 57_392_259,
        },
        TerrariaReleaseEntry {
            version_label: "1.4.5.8".to_owned(),
            version_digits: "1458".to_owned(),
            url: format!("{TERRARIA_OFFICIAL_DOWNLOAD_PREFIX}1458.zip"),
            sha256: "f513a4ac9789d34af766291ae217c9cd7d9472e13782a0e2b17512f70d7a8334".to_owned(),
            size_bytes: 46_415_317,
        },
        TerrariaReleaseEntry {
            version_label: "1.4.4.9".to_owned(),
            version_digits: "1449".to_owned(),
            url: format!("{TERRARIA_OFFICIAL_DOWNLOAD_PREFIX}1449.zip"),
            sha256: "324fb9b3d3a59324cb5d96154f4fbc41c8f2d926f9bb2da1702f0230bd1b88d6".to_owned(),
            size_bytes: 44_628_067,
        },
    ]
}

/// Look up a pinned official release by its digit string (e.g. `"1462"`) or dotted label
/// (e.g. `"1.4.6.2"`).
pub fn find_pinned_terraria_release(version_or_digits: &str) -> Option<TerrariaReleaseEntry> {
    let trimmed = version_or_digits.trim();
    pinned_terraria_releases()
        .into_iter()
        .find(|r| r.version_digits == trimmed || r.version_label == trimmed)
}

/// Return `true` only if `url` is a clean official HTTPS URL matching
/// `https://terraria.org/api/download/pc-dedicated-server/terraria-server-<4-to-5-digits>.zip`.
pub fn is_allowed_terraria_url(url: &str) -> bool {
    if url.len() > 256 || !url.bytes().all(|b| b.is_ascii_graphic()) || url.contains('@') {
        return false;
    }
    let Some(rest) = url.strip_prefix(TERRARIA_OFFICIAL_DOWNLOAD_PREFIX) else {
        return false;
    };
    let Some(digits) = rest.strip_suffix(".zip") else {
        return false;
    };
    (4..=5).contains(&digits.len()) && digits.bytes().all(|b| b.is_ascii_digit())
}

/// Build and validate an official `terraria.org` download URL from a 4–5 digit version suffix.
pub fn build_terraria_official_url(version_digits: &str) -> Result<String, TerrariaError> {
    let trimmed = version_digits.trim();
    if !(4..=5).contains(&trimmed.len()) || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return Err(TerrariaError::InvalidValue {
            key: "version_digits".to_owned(),
            reason: "must be 4-5 ASCII digits (e.g. 1462)",
        });
    }
    let url = format!("{TERRARIA_OFFICIAL_DOWNLOAD_PREFIX}{trimmed}.zip");
    if !is_allowed_terraria_url(&url) {
        return Err(TerrariaError::DisallowedUrl);
    }
    Ok(url)
}

/// Errors produced by Terraria config validation, local import, or archive verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TerrariaError {
    /// Filesystem or helper process I/O error.
    Io(String),
    /// Config or binary exceeded size bound.
    TooLarge {
        /// Maximum allowed bytes.
        limit: u64,
    },
    /// Attempted to modify a protected key (`ip`, `port`, `upnp`, `world`, `worldpath`,
    /// `banlist`, `password`).
    ProtectedKey(String),
    /// Attempted to modify a key outside [`EDITABLE_TERRARIA_KEYS`].
    UnknownKey(String),
    /// Field value failed validation.
    InvalidValue {
        /// Field or property name.
        key: String,
        /// Short validation message.
        reason: &'static str,
    },
    /// Download URL was not on the official `terraria.org` HTTPS allow-list.
    DisallowedUrl,
    /// Expected SHA-256 digest was not 64 hex characters.
    MalformedSha256,
    /// Staged archive digest did not match the expected SHA-256 (`SRV-002`).
    DigestMismatch {
        /// Expected SHA-256 hex digest.
        expected: String,
        /// Observed SHA-256 hex digest.
        actual: String,
    },
    /// Archive failed zip-slip, entry-count, or structure validation before extraction.
    UnsafeArchive(String),
    /// Local source binary was missing, symlinked, or not a valid `TerrariaServer.exe`.
    InvalidLocalBinary(String),
}

impl fmt::Display for TerrariaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(msg) => write!(f, "Terraria I/O error: {msg}"),
            Self::TooLarge { limit } => write!(f, "Terraria payload exceeded {limit} bytes"),
            Self::ProtectedKey(k) => write!(
                f,
                "Terraria property '{k}' is protected and cannot be modified here"
            ),
            Self::UnknownKey(k) => {
                write!(f, "Terraria property '{k}' is not on the editable allow-list")
            }
            Self::InvalidValue { key, reason } => {
                write!(f, "invalid value for Terraria '{key}': {reason}")
            }
            Self::DisallowedUrl => f.write_str(
                "URL is not on the official https://terraria.org/api/download/pc-dedicated-server/ allow-list",
            ),
            Self::MalformedSha256 => f.write_str("expected 64-character hex SHA-256 digest"),
            Self::DigestMismatch { expected, actual } => write!(
                f,
                "Terraria archive SHA-256 mismatch: expected {expected}, got {actual}"
            ),
            Self::UnsafeArchive(reason) => write!(f, "unsafe Terraria archive rejected: {reason}"),
            Self::InvalidLocalBinary(reason) => {
                write!(f, "invalid local Terraria server binary: {reason}")
            }
        }
    }
}

impl std::error::Error for TerrariaError {}

/// Editable allow-listed gameplay and world settings stored in Terraria's `serverconfig.txt`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TerrariaSettings {
    /// Server MOTD shown on player join (`0..=128` non-control chars).
    pub motd: String,
    /// Maximum players (`1..=255`, default `8`).
    pub max_players: u16,
    /// World display name (`1..=32` safe ASCII chars `[A-Za-z0-9 _-]`).
    pub world_name: String,
    /// World size for auto-creation (`"small"`, `"medium"`, `"large"`).
    pub world_size: String,
    /// World difficulty (`"classic"`, `"expert"`, `"master"`, `"journey"`).
    pub difficulty: String,
    /// Optional world generation seed (`0..=128` non-control chars).
    pub seed: String,
    /// Built-in cheat protection (`secure=1`).
    pub secure: bool,
    /// Server localization code (e.g. `"en-US"`).
    pub language: String,
    /// NPC stream reduction (`0..=60`, default `60`).
    pub npc_stream: u8,
    /// Windows process priority (`0..=5`, default `1` = AboveNormal).
    pub priority: u8,
    /// Slow liquid settling (`slowliquids=1`).
    pub slow_liquids: bool,
}

impl Default for TerrariaSettings {
    fn default() -> Self {
        Self {
            motd: "A GTT Managed Terraria Server".to_owned(),
            max_players: 8,
            world_name: "GTTWorld".to_owned(),
            world_size: "medium".to_owned(),
            difficulty: "classic".to_owned(),
            seed: String::new(),
            secure: true,
            language: "en-US".to_owned(),
            npc_stream: 60,
            priority: 1,
            slow_liquids: false,
        }
    }
}

/// One IP-redacted entry read from `banlist.txt` (`PRIV-002`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TerrariaBanEntry {
    /// Optional player name comment line (`//PlayerName`).
    pub label: String,
    /// Redacted target string (IP addresses replaced with `[REDACTED-IP]`).
    pub redacted_entry: String,
}

/// Metadata returned after importing or extracting a verified `TerrariaServer.exe` into
/// `servers/<slug>/bin/`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TerrariaInstalledBinary {
    /// Path to `TerrariaServer.exe` inside the confined `bin/` directory.
    pub executable_path: PathBuf,
    /// Lowercase SHA-256 hex digest of the verified archive or executable.
    pub sha256: String,
    /// Number of runtime files installed in `bin/`.
    pub files_installed: usize,
}

/// Parsed Terraria console player presence event (`SRV-011`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TerrariaPlayerEvent {
    /// `<PlayerName> has joined.`
    Joined {
        /// Player display name from server stdout.
        player_name: String,
    },
    /// `<PlayerName> has left.`
    Left {
        /// Player display name from server stdout.
        player_name: String,
    },
}

/// Validate a safe Terraria world name (`1..=32` trimmed ASCII `[A-Za-z0-9 _-]`).
pub fn is_valid_terraria_world_name(raw: &str) -> bool {
    let trimmed = raw.trim();
    (1..=32).contains(&trimmed.len())
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b' ' | b'_' | b'-'))
}

/// Convert a validated world display name into a confined `.wld` filename (no path separators).
pub fn safe_terraria_world_filename(world_name: &str) -> String {
    let mut out = String::with_capacity(36);
    for b in world_name.trim().bytes() {
        if b.is_ascii_alphanumeric() || b == b'_' || b == b'-' {
            out.push(char::from(b));
        } else if b == b' ' && !out.ends_with('_') && !out.is_empty() {
            out.push('_');
        }
        if out.len() >= 32 {
            break;
        }
    }
    while out.ends_with('_') {
        out.pop();
    }
    if out.is_empty() {
        "GTTWorld.wld".to_owned()
    } else {
        format!("{out}.wld")
    }
}

fn world_size_to_autocreate(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "small" => Some("1"),
        "2" | "medium" => Some("2"),
        "3" | "large" => Some("3"),
        _ => None,
    }
}

fn autocreate_to_world_size(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "small" => Some("small"),
        "2" | "medium" => Some("medium"),
        "3" | "large" => Some("large"),
        _ => None,
    }
}

fn difficulty_to_code(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "0" | "classic" | "normal" => Some("0"),
        "1" | "expert" => Some("1"),
        "2" | "master" => Some("2"),
        "3" | "journey" => Some("3"),
        _ => None,
    }
}

fn code_to_difficulty(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "0" | "classic" | "normal" => Some("classic"),
        "1" | "expert" => Some("expert"),
        "2" | "master" => Some("master"),
        "3" | "journey" => Some("journey"),
        _ => None,
    }
}

fn bool_to_flag(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "true" => Some("1"),
        "0" | "false" => Some("0"),
        _ => None,
    }
}

fn canonicalize_terraria_key(raw: &str) -> &str {
    match raw.trim() {
        "max_players" => "maxplayers",
        "world_name" => "worldname",
        "world_size" => "autocreate",
        "npc_stream" => "npcstream",
        "slow_liquids" => "slowliquids",
        other => other,
    }
}

fn validate_terraria_key_value(key: &str, value: &str) -> Result<String, TerrariaError> {
    let canonical = canonicalize_terraria_key(key);
    if PROTECTED_TERRARIA_KEYS.contains(&canonical) {
        return Err(TerrariaError::ProtectedKey(canonical.to_owned()));
    }
    if !EDITABLE_TERRARIA_KEYS.contains(&canonical) {
        return Err(TerrariaError::UnknownKey(canonical.to_owned()));
    }
    if value.chars().any(char::is_control) {
        return Err(TerrariaError::InvalidValue {
            key: canonical.to_owned(),
            reason: "must not contain control characters or newlines",
        });
    }
    let trimmed = value.trim();
    match canonical {
        "motd" => {
            if trimmed.chars().count() > 128 {
                return Err(TerrariaError::InvalidValue {
                    key: canonical.to_owned(),
                    reason: "must be at most 128 characters",
                });
            }
            Ok(trimmed.to_owned())
        }
        "maxplayers" => match trimmed.parse::<u16>() {
            Ok(n) if (1..=255).contains(&n) => Ok(n.to_string()),
            _ => Err(TerrariaError::InvalidValue {
                key: canonical.to_owned(),
                reason: "must be an integer between 1 and 255",
            }),
        },
        "worldname" => {
            if !is_valid_terraria_world_name(trimmed) {
                return Err(TerrariaError::InvalidValue {
                    key: canonical.to_owned(),
                    reason: "must be 1-32 ASCII letters, digits, spaces, underscores, or hyphens",
                });
            }
            Ok(trimmed.to_owned())
        }
        "autocreate" => world_size_to_autocreate(trimmed)
            .map(str::to_owned)
            .ok_or_else(|| TerrariaError::InvalidValue {
                key: canonical.to_owned(),
                reason: "must be small (1), medium (2), or large (3)",
            }),
        "difficulty" => difficulty_to_code(trimmed)
            .map(str::to_owned)
            .ok_or_else(|| TerrariaError::InvalidValue {
                key: canonical.to_owned(),
                reason: "must be classic (0), expert (1), master (2), or journey (3)",
            }),
        "seed" => {
            if trimmed.chars().count() > 128 {
                return Err(TerrariaError::InvalidValue {
                    key: canonical.to_owned(),
                    reason: "must be at most 128 characters",
                });
            }
            Ok(trimmed.to_owned())
        }
        "secure" | "slowliquids" => {
            bool_to_flag(trimmed)
                .map(str::to_owned)
                .ok_or_else(|| TerrariaError::InvalidValue {
                    key: canonical.to_owned(),
                    reason: "must be 0/1 or false/true",
                })
        }
        "language" => {
            if ALLOWED_TERRARIA_LANGUAGES.contains(&trimmed) {
                Ok(trimmed.to_owned())
            } else {
                Err(TerrariaError::InvalidValue {
                    key: canonical.to_owned(),
                    reason: "must be a supported Terraria locale (e.g. en-US)",
                })
            }
        }
        "npcstream" => match trimmed.parse::<u8>() {
            Ok(n) if n <= 60 => Ok(n.to_string()),
            _ => Err(TerrariaError::InvalidValue {
                key: canonical.to_owned(),
                reason: "must be an integer between 0 and 60",
            }),
        },
        "priority" => match trimmed.parse::<u8>() {
            Ok(n) if n <= 5 => Ok(n.to_string()),
            _ => Err(TerrariaError::InvalidValue {
                key: canonical.to_owned(),
                reason: "must be an integer between 0 and 5",
            }),
        },
        _ => Err(TerrariaError::UnknownKey(canonical.to_owned())),
    }
}

fn read_bounded_text(path: &Path) -> Result<String, TerrariaError> {
    let mut file = File::open(path).map_err(|e| TerrariaError::Io(e.to_string()))?;
    let mut buf = Vec::new();
    let mut limited = (&mut file).take((MAX_CONFIG_BYTES as u64).saturating_add(1));
    limited
        .read_to_end(&mut buf)
        .map_err(|e| TerrariaError::Io(e.to_string()))?;
    if buf.len() > MAX_CONFIG_BYTES {
        return Err(TerrariaError::TooLarge {
            limit: u64::try_from(MAX_CONFIG_BYTES).unwrap_or(u64::MAX),
        });
    }
    String::from_utf8(buf).map_err(|e| TerrariaError::Io(format!("non-UTF-8 file: {e}")))
}

/// Format a filesystem path for Terraria's .NET Framework `serverconfig.txt` parser, stripping
/// Windows verbatim extended-length prefixes (`\\?\` and `\\?\UNC\`) that .NET 4.x `System.IO.Path`
/// rejects (which otherwise causes `TerrariaServer.exe` to ignore `world=` and drop to `Choose World:`).
pub fn format_terraria_config_path(path: &Path) -> String {
    let raw = path.to_string_lossy();
    if let Some(unc) = raw.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{unc}")
    } else if let Some(stripped) = raw.strip_prefix(r"\\?\") {
        stripped.to_owned()
    } else {
        raw.into_owned()
    }
}

/// Strip any legacy Windows `\\?\` verbatim prefixes from `worldpath=`, `world=`, and `banlist=`
/// entries inside an existing `serverconfig.txt`, rewriting the file only if changes were needed.
pub fn normalize_terraria_config_paths(cfg_path: &Path) -> Result<bool, TerrariaError> {
    if !cfg_path.is_file() {
        return Ok(false);
    }
    let existing = read_bounded_text(cfg_path)?;
    let mut changed = false;
    let mut out_lines = Vec::new();
    for line in existing.lines() {
        let trimmed = line.trim();
        if !trimmed.is_empty() && !trimmed.starts_with('#') {
            if let Some((k, v)) = trimmed.split_once('=') {
                let key = k.trim();
                let val = v.trim();
                if matches!(key, "worldpath" | "world" | "banlist" | "modpath")
                    && val.starts_with(r"\\?\")
                {
                    let clean = format_terraria_config_path(Path::new(val));
                    out_lines.push(format!("{key}={clean}"));
                    changed = true;
                    continue;
                }
            }
        }
        out_lines.push(line.to_owned());
    }
    if changed {
        let mut rendered = out_lines.join("\n");
        rendered.push('\n');
        fs::write(cfg_path, rendered.as_bytes()).map_err(|e| TerrariaError::Io(e.to_string()))?;
    }
    Ok(changed)
}

/// Write a hardened baseline `serverconfig.txt` for a newly created Terraria server (`ADR-025`,
/// `SRV-004`, `SRV-005`, `SRV-010`).
///
/// Structurally locks `ip=127.0.0.1`, `port=<local_port>`, `upnp=0`, confined `worldpath`,
/// confined `world`, confined `banlist`, and blank `password=`.
pub fn write_baseline_terraria_config(
    server_dir: &Path,
    local_port: u16,
    initial: &TerrariaSettings,
) -> Result<PathBuf, TerrariaError> {
    write_baseline_terraria_config_inner(server_dir, local_port, initial, None)
}

/// Write a hardened baseline `serverconfig.txt` for a newly created tModLoader server (`ADR-026`,
/// `SRV-004`, `SRV-005`, `SRV-010`), additionally locking `modpath=<server_dir>/mods`.
pub fn write_baseline_tmodloader_config(
    server_dir: &Path,
    local_port: u16,
    initial: &TerrariaSettings,
) -> Result<PathBuf, TerrariaError> {
    let mods_dir = server_dir.join("mods");
    fs::create_dir_all(&mods_dir).map_err(|e| TerrariaError::Io(e.to_string()))?;
    write_baseline_terraria_config_inner(server_dir, local_port, initial, Some(&mods_dir))
}

fn write_baseline_terraria_config_inner(
    server_dir: &Path,
    local_port: u16,
    initial: &TerrariaSettings,
    modpath_dir: Option<&Path>,
) -> Result<PathBuf, TerrariaError> {
    let worlds_dir = server_dir.join("worlds");
    fs::create_dir_all(&worlds_dir).map_err(|e| TerrariaError::Io(e.to_string()))?;

    let clean_world_name = if is_valid_terraria_world_name(&initial.world_name) {
        initial.world_name.trim().to_owned()
    } else {
        "GTTWorld".to_owned()
    };
    let world_file = worlds_dir.join(safe_terraria_world_filename(&clean_world_name));
    let banlist_file = server_dir.join("banlist.txt");

    let autocreate = world_size_to_autocreate(&initial.world_size).unwrap_or("2");
    let difficulty = difficulty_to_code(&initial.difficulty).unwrap_or("0");
    let secure = if initial.secure { "1" } else { "0" };
    let slow_liquids = if initial.slow_liquids { "1" } else { "0" };
    let language = if ALLOWED_TERRARIA_LANGUAGES.contains(&initial.language.as_str()) {
        initial.language.as_str()
    } else {
        "en-US"
    };
    let motd: String = initial
        .motd
        .chars()
        .filter(|c| !c.is_control())
        .take(128)
        .collect();
    let seed: String = initial
        .seed
        .chars()
        .filter(|c| !c.is_control())
        .take(128)
        .collect();

    let mut out = String::with_capacity(640);
    if modpath_dir.is_some() {
        out.push_str("# Managed by GTT (Modded Terraria / tModLoader, ADR-026)\n");
        out.push_str(
            "# Locked security keys: ip=127.0.0.1, upnp=0, confined worldpath, modpath, and banlist.\n",
        );
    } else {
        out.push_str("# Managed by GTT (Vanilla Terraria, ADR-025)\n");
        out.push_str(
            "# Locked security keys: ip=127.0.0.1, upnp=0, confined worldpath and banlist.\n",
        );
    }
    out.push_str("ip=127.0.0.1\n");
    out.push_str(&format!("port={local_port}\n"));
    out.push_str("upnp=0\n");
    out.push_str(&format!(
        "worldpath={}\n",
        format_terraria_config_path(&worlds_dir)
    ));
    out.push_str(&format!(
        "world={}\n",
        format_terraria_config_path(&world_file)
    ));
    if let Some(mods_dir) = modpath_dir {
        out.push_str(&format!(
            "modpath={}\n",
            format_terraria_config_path(mods_dir)
        ));
    }
    out.push_str(&format!("worldname={clean_world_name}\n"));
    out.push_str(&format!("autocreate={autocreate}\n"));
    out.push_str(&format!("difficulty={difficulty}\n"));
    out.push_str(&format!(
        "maxplayers={}\n",
        initial.max_players.clamp(1, 255)
    ));
    out.push_str(&format!("motd={motd}\n"));
    if !seed.is_empty() {
        out.push_str(&format!("seed={seed}\n"));
    }
    out.push_str("password=\n");
    out.push_str(&format!("secure={secure}\n"));
    out.push_str(&format!("language={language}\n"));
    out.push_str(&format!("npcstream={}\n", initial.npc_stream.min(60)));
    out.push_str(&format!("priority={}\n", initial.priority.min(5)));
    out.push_str(&format!("slowliquids={slow_liquids}\n"));
    out.push_str(&format!(
        "banlist={}\n",
        format_terraria_config_path(&banlist_file)
    ));

    if out.len() > MAX_CONFIG_BYTES {
        return Err(TerrariaError::TooLarge {
            limit: u64::try_from(MAX_CONFIG_BYTES).unwrap_or(u64::MAX),
        });
    }

    let cfg_path = server_dir.join("serverconfig.txt");
    fs::write(&cfg_path, out.as_bytes()).map_err(|e| TerrariaError::Io(e.to_string()))?;
    Ok(cfg_path)
}

/// Read editable settings from a Terraria `serverconfig.txt` (defaults used for absent keys).
pub fn read_terraria_settings(path: &Path) -> Result<TerrariaSettings, TerrariaError> {
    let mut settings = TerrariaSettings::default();
    if !path.is_file() {
        return Ok(settings);
    }
    let text = read_bounded_text(path)?;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=') {
            let key = k.trim();
            let val = v.trim();
            match key {
                "motd" => settings.motd = val.chars().take(128).collect(),
                "maxplayers" => {
                    if let Ok(n) = val.parse::<u16>() {
                        if (1..=255).contains(&n) {
                            settings.max_players = n;
                        }
                    }
                }
                "worldname" if is_valid_terraria_world_name(val) => {
                    settings.world_name = val.to_owned();
                }
                "autocreate" => {
                    if let Some(sz) = autocreate_to_world_size(val) {
                        settings.world_size = sz.to_owned();
                    }
                }
                "difficulty" => {
                    if let Some(diff) = code_to_difficulty(val) {
                        settings.difficulty = diff.to_owned();
                    }
                }
                "seed" => settings.seed = val.chars().take(128).collect(),
                "secure" => settings.secure = val != "0" && !val.eq_ignore_ascii_case("false"),
                "language" if ALLOWED_TERRARIA_LANGUAGES.contains(&val) => {
                    settings.language = val.to_owned();
                }
                "npcstream" => {
                    if let Ok(n) = val.parse::<u8>() {
                        if n <= 60 {
                            settings.npc_stream = n;
                        }
                    }
                }
                "priority" => {
                    if let Ok(n) = val.parse::<u8>() {
                        if n <= 5 {
                            settings.priority = n;
                        }
                    }
                }
                "slowliquids" => {
                    settings.slow_liquids = val == "1" || val.eq_ignore_ascii_case("true");
                }
                _ => {}
            }
        }
    }
    Ok(settings)
}

/// Apply an allow-listed patch to `serverconfig.txt`, refusing protected keys and re-enforcing
/// `ip=127.0.0.1`, `upnp=0`, and confined `world=` inside `worlds_dir`.
pub fn patch_terraria_settings(
    path: &Path,
    patch: &BTreeMap<String, String>,
    worlds_dir: &Path,
) -> Result<TerrariaSettings, TerrariaError> {
    let mut validated = BTreeMap::new();
    for (k, v) in patch {
        let canonical = canonicalize_terraria_key(k);
        let clean_val = validate_terraria_key_value(canonical, v)?;
        validated.insert(canonical.to_owned(), clean_val);
    }

    let updated_world_file = validated
        .get("worldname")
        .map(|wn| worlds_dir.join(safe_terraria_world_filename(wn)));

    let existing = if path.is_file() {
        read_bounded_text(path)?
    } else {
        format!(
            "ip=127.0.0.1\nport={TERRARIA_DEFAULT_PORT}\nupnp=0\nworldpath={}\n",
            format_terraria_config_path(worlds_dir)
        )
    };

    let mut out_lines = Vec::new();
    let mut seen = BTreeMap::new();
    let mut saw_ip = false;
    let mut saw_upnp = false;
    let mut saw_world = false;

    for line in existing.lines() {
        let trimmed = line.trim();
        if !trimmed.is_empty() && !trimmed.starts_with('#') {
            if let Some((k, v)) = trimmed.split_once('=') {
                let key = k.trim();
                let val = v.trim();
                if key == "ip" {
                    out_lines.push("ip=127.0.0.1".to_owned());
                    saw_ip = true;
                    continue;
                }
                if key == "upnp" {
                    out_lines.push("upnp=0".to_owned());
                    saw_upnp = true;
                    continue;
                }
                if key == "worldpath" || key == "banlist" || key == "modpath" {
                    let clean = format_terraria_config_path(Path::new(val));
                    out_lines.push(format!("{key}={clean}"));
                    continue;
                }
                if key == "world" {
                    if let Some(ref wf) = updated_world_file {
                        out_lines.push(format!("world={}", format_terraria_config_path(wf)));
                    } else {
                        let clean = format_terraria_config_path(Path::new(val));
                        out_lines.push(format!("world={clean}"));
                    }
                    saw_world = true;
                    continue;
                }
                if let Some(new_val) = validated.get(key) {
                    if key == "seed" && new_val.is_empty() {
                        seen.insert(key.to_owned(), true);
                        continue;
                    }
                    out_lines.push(format!("{key}={new_val}"));
                    seen.insert(key.to_owned(), true);
                    continue;
                }
            }
        }
        out_lines.push(line.to_owned());
    }

    if !saw_ip {
        out_lines.push("ip=127.0.0.1".to_owned());
    }
    if !saw_upnp {
        out_lines.push("upnp=0".to_owned());
    }
    if !saw_world {
        if let Some(ref wf) = updated_world_file {
            out_lines.push(format!("world={}", format_terraria_config_path(wf)));
        }
    }
    for (k, v) in &validated {
        if !seen.contains_key(k) {
            if k == "seed" && v.is_empty() {
                continue;
            }
            out_lines.push(format!("{k}={v}"));
        }
    }

    let mut rendered = out_lines.join("\n");
    rendered.push('\n');
    if rendered.len() > MAX_CONFIG_BYTES {
        return Err(TerrariaError::TooLarge {
            limit: u64::try_from(MAX_CONFIG_BYTES).unwrap_or(u64::MAX),
        });
    }

    fs::write(path, rendered.as_bytes()).map_err(|e| TerrariaError::Io(e.to_string()))?;
    read_terraria_settings(path)
}

/// Update `port=<new_port>` in `serverconfig.txt` while keeping `ip=127.0.0.1` and `upnp=0`.
pub fn rewrite_terraria_port(path: &Path, new_port: u16) -> Result<(), TerrariaError> {
    let existing = if path.is_file() {
        read_bounded_text(path)?
    } else {
        "ip=127.0.0.1\nupnp=0\n".to_owned()
    };
    let mut lines = Vec::new();
    let mut replaced = false;
    for line in existing.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with('#') {
            if let Some((k, _)) = trimmed.split_once('=') {
                if k.trim() == "port" {
                    lines.push(format!("port={new_port}"));
                    replaced = true;
                    continue;
                }
            }
        }
        lines.push(line.to_owned());
    }
    if !replaced {
        lines.push(format!("port={new_port}"));
    }
    let mut out = lines.join("\n");
    out.push('\n');
    fs::write(path, out.as_bytes()).map_err(|e| TerrariaError::Io(e.to_string()))
}

/// Read `port=` from a Terraria `serverconfig.txt`, if present and valid.
pub fn read_terraria_port(path: &Path) -> Option<u16> {
    let text = read_bounded_text(path).ok()?;
    for line in text.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with('#') {
            if let Some((k, v)) = trimmed.split_once('=') {
                if k.trim() == "port" {
                    return v.trim().parse::<u16>().ok();
                }
            }
        }
    }
    None
}

/// Read `banlist.txt` entries with IP addresses redacted (`PRIV-002`).
pub fn read_terraria_banlist(path: &Path) -> Result<Vec<TerrariaBanEntry>, TerrariaError> {
    if !path.is_file() {
        return Ok(Vec::new());
    }
    let text = read_bounded_text(path)?;
    let mut entries = Vec::new();
    let mut pending_label = String::new();

    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(comment) = trimmed.strip_prefix("//") {
            pending_label = comment.trim().chars().take(64).collect();
            continue;
        }
        if entries.len() >= MAX_TERRARIA_BANLIST_ENTRIES {
            break;
        }
        let label = if pending_label.is_empty() {
            "Banned entry".to_owned()
        } else {
            std::mem::take(&mut pending_label)
        };
        entries.push(TerrariaBanEntry {
            label,
            redacted_entry: redact_log_ips(trimmed),
        });
    }
    Ok(entries)
}

/// Parse a Terraria stdout line for player join/leave events (`SRV-011`).
///
/// Recognizes `<PlayerName> has joined.` and `<PlayerName> has left.`, stripping any optional
/// leading `:` prompt prefix emitted by `TerrariaServer.exe`.
pub fn parse_terraria_player_event(raw_line: &str) -> Option<TerrariaPlayerEvent> {
    if raw_line.len() > 256 {
        return None;
    }
    let trimmed = raw_line.trim().trim_start_matches(':').trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        return None;
    }
    if let Some(name) = trimmed.strip_suffix(" has joined.") {
        let clean = name.trim();
        if !clean.is_empty() && clean.len() <= 64 {
            return Some(TerrariaPlayerEvent::Joined {
                player_name: clean.to_owned(),
            });
        }
    }
    if let Some(name) = trimmed.strip_suffix(" has left.") {
        let clean = name.trim();
        if !clean.is_empty() && clean.len() <= 64 {
            return Some(TerrariaPlayerEvent::Left {
                player_name: clean.to_owned(),
            });
        }
    }
    None
}

/// Read-only scan of standard Windows Steam / GOG Terraria installation directories for an
/// existing `TerrariaServer.exe` (`ADR-025`, zero elevation, never writes outside GTT).
pub fn detect_local_terraria_installs() -> Vec<PathBuf> {
    let mut candidates = Vec::new();
    let mut roots = vec![
        PathBuf::from(r"C:\Program Files (x86)\Steam"),
        PathBuf::from(r"C:\Program Files\Steam"),
    ];

    // Parse Valve's `libraryfolders.vdf` if present to discover secondary Steam libraries (D:\, E:\, etc.).
    let mut extra_libraries = Vec::new();
    for root in &roots {
        let vdf = root.join("steamapps").join("libraryfolders.vdf");
        if let Ok(text) = read_bounded_text(&vdf) {
            for lib in parse_steam_library_paths(&text) {
                extra_libraries.push(lib);
            }
        }
    }
    roots.extend(extra_libraries);

    for root in roots {
        let exe = root
            .join("steamapps")
            .join("common")
            .join("Terraria")
            .join("TerrariaServer.exe");
        if exe.is_file() && !candidates.contains(&exe) {
            candidates.push(exe);
        }
    }

    let gog = PathBuf::from(r"C:\GOG Games\Terraria\TerrariaServer.exe");
    if gog.is_file() && !candidates.contains(&gog) {
        candidates.push(gog);
    }

    candidates
}

/// Extract quoted `"path"` library root directories from a Steam `libraryfolders.vdf` file.
pub fn parse_steam_library_paths(vdf_text: &str) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for line in vdf_text.lines().take(512) {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("\"path\"") {
            let mut parts = rest.trim().split('"');
            let _before = parts.next();
            if let Some(raw_path) = parts.next() {
                let unescaped = raw_path.replace("\\\\", "\\");
                if !unescaped.is_empty() && unescaped.len() <= 260 {
                    let pb = PathBuf::from(unescaped);
                    if !out.contains(&pb) {
                        out.push(pb);
                    }
                }
            }
        }
    }
    out
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn parse_sha256_hex(hex: &str) -> Result<[u8; 32], TerrariaError> {
    let trimmed = hex.trim();
    if trimmed.len() != 64 {
        return Err(TerrariaError::MalformedSha256);
    }
    let (pairs, rem) = trimmed.as_bytes().as_chunks::<2>();
    if !rem.is_empty() {
        return Err(TerrariaError::MalformedSha256);
    }
    let mut out = [0u8; 32];
    for (idx, pair) in pairs.iter().enumerate() {
        let hi = pair.first().copied().and_then(hex_nibble);
        let lo = pair.last().copied().and_then(hex_nibble);
        match (hi, lo, out.get_mut(idx)) {
            (Some(h), Some(l), Some(slot)) => *slot = (h << 4) | l,
            _ => return Err(TerrariaError::MalformedSha256),
        }
    }
    Ok(out)
}

fn to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &b in bytes {
        out.push(HEX.get((b >> 4) as usize).copied().unwrap_or('0'));
        out.push(HEX.get((b & 0x0f) as usize).copied().unwrap_or('0'));
    }
    out
}

/// Stream-compute the lowercase SHA-256 hex digest of `path` within `max_bytes`.
pub fn compute_file_sha256(path: &Path, max_bytes: u64) -> Result<(String, u64), TerrariaError> {
    let mut file = File::open(path).map_err(|e| TerrariaError::Io(e.to_string()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| TerrariaError::Io(e.to_string()))?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(u64::try_from(n).unwrap_or(0));
        if total > max_bytes {
            return Err(TerrariaError::TooLarge { limit: max_bytes });
        }
        if let Some(slice) = buf.get(..n) {
            hasher.update(slice);
        }
    }
    let digest = hasher.finalize();
    Ok((to_hex(digest.as_slice()), total))
}

/// Import a host-selected local (e.g. Steam or GOG) `TerrariaServer.exe` and its sibling Windows
/// runtime `.dll` files into the confined `dest_bin_dir` (`servers/<slug>/bin/`, `ADR-025`).
pub fn import_local_terraria_binary(
    source_exe: &Path,
    dest_bin_dir: &Path,
) -> Result<TerrariaInstalledBinary, TerrariaError> {
    let meta = fs::symlink_metadata(source_exe).map_err(|e| {
        TerrariaError::InvalidLocalBinary(format!("cannot inspect source binary: {e}"))
    })?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(TerrariaError::InvalidLocalBinary(
            "source must be a regular TerrariaServer.exe file (symlinks rejected)".to_owned(),
        ));
    }
    let file_name = source_exe
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    if !file_name.eq_ignore_ascii_case("TerrariaServer.exe") {
        return Err(TerrariaError::InvalidLocalBinary(
            "selected file must be named TerrariaServer.exe".to_owned(),
        ));
    }
    if meta.len() == 0 || meta.len() > MAX_TERRARIA_EXE_BYTES {
        return Err(TerrariaError::TooLarge {
            limit: MAX_TERRARIA_EXE_BYTES,
        });
    }

    let (sha256, _) = compute_file_sha256(source_exe, MAX_TERRARIA_EXE_BYTES)?;
    fs::create_dir_all(dest_bin_dir).map_err(|e| TerrariaError::Io(e.to_string()))?;

    let dest_exe = dest_bin_dir.join("TerrariaServer.exe");
    fs::copy(source_exe, &dest_exe).map_err(|e| TerrariaError::Io(e.to_string()))?;
    let mut files_installed = 1usize;

    // Copy sibling Windows runtime DLLs (ReLogic.Native.dll, GNS_Wrapper.dll, steam_api*.dll, etc.).
    if let Some(parent) = source_exe.parent() {
        if let Ok(entries) = fs::read_dir(parent) {
            for entry in entries.flatten() {
                if files_installed >= MAX_LOCAL_IMPORT_FILES {
                    break;
                }
                let Ok(ft) = entry.file_type() else {
                    continue;
                };
                if ft.is_symlink() || !ft.is_file() {
                    continue;
                }
                let path = entry.path();
                let is_dll = path
                    .extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("dll"));
                if !is_dll {
                    continue;
                }
                if entry
                    .metadata()
                    .is_ok_and(|m| m.len() <= MAX_SIBLING_DLL_BYTES)
                {
                    let target = dest_bin_dir.join(entry.file_name());
                    if fs::copy(&path, &target).is_ok() {
                        files_installed = files_installed.saturating_add(1);
                    }
                }
            }
        }
    }

    Ok(TerrariaInstalledBinary {
        executable_path: dest_exe,
        sha256,
        files_installed,
    })
}

/// Validate every archive entry path from `tar -tf` against zip-slip/traversal/bounds and return
/// the exact `<ver>/Windows/<file>` entries to extract (`ADR-025`, `SRV-002`).
pub fn validate_terraria_zip_entries(entries: &[String]) -> Result<Vec<String>, TerrariaError> {
    if entries.is_empty() {
        return Err(TerrariaError::UnsafeArchive("archive is empty".to_owned()));
    }
    if entries.len() > MAX_TERRARIA_ZIP_ENTRIES {
        return Err(TerrariaError::UnsafeArchive(format!(
            "archive contains {} entries, over limit of {MAX_TERRARIA_ZIP_ENTRIES}",
            entries.len()
        )));
    }

    let mut windows_files = Vec::new();
    let mut found_exe = false;

    for raw in entries {
        let entry = raw.trim_end_matches('\r');
        if entry.is_empty() {
            continue;
        }
        if entry.chars().any(char::is_control)
            || entry.starts_with('/')
            || entry.starts_with('\\')
            || entry.contains('\\')
            || entry.contains(':')
        {
            return Err(TerrariaError::UnsafeArchive(format!(
                "disallowed path syntax in archive entry: {entry:?}"
            )));
        }
        let segments: Vec<&str> = entry.split('/').filter(|s| !s.is_empty()).collect();
        if segments.iter().any(|&seg| seg == ".." || seg == ".") {
            return Err(TerrariaError::UnsafeArchive(format!(
                "path traversal segment in archive entry: {entry:?}"
            )));
        }

        // Only extract flat files inside `<digits>/Windows/<filename>` (skipping directories,
        // `start-server.bat`, and default `serverconfig.txt`).
        if entry.ends_with('/') {
            continue;
        }
        if let [ver_dir, platform_dir, filename] = segments.as_slice() {
            let is_ver =
                (4..=5).contains(&ver_dir.len()) && ver_dir.bytes().all(|b| b.is_ascii_digit());
            if is_ver && platform_dir.eq_ignore_ascii_case("Windows") {
                if filename.eq_ignore_ascii_case("TerrariaServer.exe") {
                    found_exe = true;
                }
                let keep = filename.eq_ignore_ascii_case("TerrariaServer.exe")
                    || filename.to_ascii_lowercase().ends_with(".dll")
                    || filename.eq_ignore_ascii_case("changelog.txt");
                if keep {
                    windows_files.push(entry.to_owned());
                }
            }
        }
    }

    if !found_exe {
        return Err(TerrariaError::UnsafeArchive(
            "archive did not contain <version>/Windows/TerrariaServer.exe".to_owned(),
        ));
    }

    Ok(windows_files)
}

/// Verify `part_zip_path` in constant time against `expected_sha256`, validate its archive entry
/// table against zip-slip via built-in `tar -tf`, extract strictly the `<ver>/Windows/` runtime
/// files into `dest_bin_dir`, and always remove `part_zip_path` (`ADR-025`, `SRV-002`, `SRV-010`).
pub fn verify_and_extract_terraria_zip(
    part_zip_path: &Path,
    dest_bin_dir: &Path,
    expected_sha256: &str,
) -> Result<TerrariaInstalledBinary, TerrariaError> {
    let expected_bytes = parse_sha256_hex(expected_sha256)?;
    let expected_hex = to_hex(&expected_bytes);

    let result = (|| -> Result<TerrariaInstalledBinary, TerrariaError> {
        let (actual_hex, _) = compute_file_sha256(part_zip_path, MAX_TERRARIA_ZIP_BYTES)?;
        let actual_bytes = parse_sha256_hex(&actual_hex)?;
        let mut diff = 0u8;
        for (a, b) in actual_bytes.iter().zip(expected_bytes.iter()) {
            diff |= a ^ b;
        }
        if diff != 0 {
            return Err(TerrariaError::DigestMismatch {
                expected: expected_hex.clone(),
                actual: actual_hex,
            });
        }

        // Inspect archive entries via `tar -tf` BEFORE extracting anything.
        let list_out = no_window_command("tar")
            .arg("-tf")
            .arg(part_zip_path)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .map_err(|e| TerrariaError::Io(format!("failed to execute tar -tf: {e}")))?;
        if !list_out.status.success() {
            return Err(TerrariaError::UnsafeArchive(
                "archive listing via tar -tf failed".to_owned(),
            ));
        }
        if list_out.stdout.len() > MAX_TAR_LIST_BYTES {
            return Err(TerrariaError::UnsafeArchive(
                "archive listing exceeded 64 KiB bound".to_owned(),
            ));
        }
        let entries: Vec<String> = String::from_utf8_lossy(&list_out.stdout)
            .lines()
            .map(|l| l.trim().to_owned())
            .filter(|l| !l.is_empty())
            .collect();
        let selected = validate_terraria_zip_entries(&entries)?;

        let staging_dir = dest_bin_dir
            .parent()
            .unwrap_or(dest_bin_dir)
            .join(".terraria-extract-staging");
        if staging_dir.exists() {
            let _ = fs::remove_dir_all(&staging_dir);
        }
        fs::create_dir_all(&staging_dir).map_err(|e| TerrariaError::Io(e.to_string()))?;

        let extract_res = (|| -> Result<TerrariaInstalledBinary, TerrariaError> {
            let mut cmd = no_window_command("tar");
            cmd.arg("-xf")
                .arg(part_zip_path)
                .arg("-C")
                .arg(&staging_dir)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::piped());
            for entry in &selected {
                cmd.arg(entry);
            }
            let out = cmd
                .output()
                .map_err(|e| TerrariaError::Io(format!("failed to execute tar -xf: {e}")))?;
            if !out.status.success() {
                return Err(TerrariaError::UnsafeArchive(
                    "archive extraction via tar -xf failed".to_owned(),
                ));
            }

            fs::create_dir_all(dest_bin_dir).map_err(|e| TerrariaError::Io(e.to_string()))?;
            let mut installed = 0usize;
            for entry in &selected {
                let src = staging_dir.join(entry);
                let meta = fs::symlink_metadata(&src).map_err(|e| {
                    TerrariaError::UnsafeArchive(format!("missing extracted file: {e}"))
                })?;
                if meta.file_type().is_symlink() || !meta.is_file() {
                    return Err(TerrariaError::UnsafeArchive(
                        "extracted entry was a symlink or non-file".to_owned(),
                    ));
                }
                let fname = Path::new(entry)
                    .file_name()
                    .ok_or_else(|| TerrariaError::UnsafeArchive("missing filename".to_owned()))?;
                let dst = dest_bin_dir.join(fname);
                fs::copy(&src, &dst).map_err(|e| TerrariaError::Io(e.to_string()))?;
                installed = installed.saturating_add(1);
            }

            let exe_path = dest_bin_dir.join("TerrariaServer.exe");
            if !exe_path.is_file() {
                return Err(TerrariaError::UnsafeArchive(
                    "TerrariaServer.exe missing after extraction".to_owned(),
                ));
            }
            Ok(TerrariaInstalledBinary {
                executable_path: exe_path,
                sha256: actual_hex,
                files_installed: installed,
            })
        })();

        let _ = fs::remove_dir_all(&staging_dir);
        extract_res
    })();

    let _ = fs::remove_file(part_zip_path);
    result
}

/// Maximum size of a single Terraria `.wld` file accepted for import/sync (`256 MiB`).
pub const MAX_TERRARIA_WORLD_BYTES: u64 = 256 * 1024 * 1024;

/// Maximum number of local `.wld` files returned by [`detect_local_terraria_worlds`].
pub const MAX_DETECTED_TERRARIA_WORLDS: usize = 64;

/// A local Terraria `.wld` save file discovered on the host PC (e.g. `Documents\My Games\Terraria\Worlds`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TerrariaDetectedWorld {
    /// Human-readable world name derived from the filename stem.
    pub world_name: String,
    /// Filename (e.g. `MyWorld.wld`).
    pub file_name: String,
    /// Full local path to the `.wld` file (host-local only; never uploaded, `INV-1`).
    pub wld_path: String,
    /// File size in bytes.
    pub size_bytes: u64,
    /// Last modification time (Unix epoch seconds).
    pub modified_epoch_secs: u64,
    /// Discovery source label (e.g. `"Terraria Saves"` or `"OneDrive Terraria Saves"`).
    pub source_label: String,
}

/// Result returned after importing an existing `.wld` file into `servers/<slug>/worlds/`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TerrariaImportedWorld {
    /// Sanitized world name configured in `serverconfig.txt`.
    pub world_name: String,
    /// Confined destination `.wld` path inside `servers/<slug>/worlds/`.
    pub confined_wld_path: PathBuf,
    /// Normalized host-local source `.wld` path (stored if two-way linked sync is enabled).
    pub source_wld_path: String,
    /// File size in bytes.
    pub size_bytes: u64,
    /// SHA-256 hex digest of the imported `.wld` file.
    pub sha256: String,
}

/// Requested direction for [`sync_terraria_world`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TerrariaSyncDirection {
    /// Compare modification times when SHA-256 differs: pull if external source is newer, push if confined is newer.
    AutoByMtime,
    /// Pull external source `.wld` into GTT's confined `worlds/` folder if the source is newer (used before server start).
    PullIfNewer,
    /// Always pull external source `.wld` into GTT's confined `worlds/` folder.
    PullFromSource,
    /// Push GTT's confined `.wld` back to the linked external `.wld` file (used on graceful stop / daily backup / manual push).
    PushToSource,
}

/// Outcome of a two-way Terraria world sync operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TerrariaSyncOutcome {
    /// Both files already had identical SHA-256 digests; nothing written.
    AlreadyInSync,
    /// Copied linked external `.wld` -> GTT confined `.wld`.
    PulledFromSource,
    /// Copied GTT confined `.wld` -> linked external `.wld`.
    PushedToSource,
    /// Skipped cleanly (e.g. confined world file has not been generated yet).
    Skipped,
}

/// Detailed result returned by [`sync_terraria_world`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TerrariaSyncResult {
    /// Sync action taken.
    pub outcome: TerrariaSyncOutcome,
    /// SHA-256 hex digest of the synchronized `.wld` file (if present).
    pub sha256: String,
    /// Unix epoch seconds when sync completed.
    pub synced_epoch_secs: u64,
}

fn file_mtime_secs(meta: &fs::Metadata) -> u64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_secs())
}

fn now_epoch_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn sanitize_imported_world_name(raw: &str) -> String {
    let mut out = String::new();
    for ch in raw.trim().chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, ' ' | '_' | '-') {
            out.push(ch);
        } else {
            out.push('_');
        }
        if out.len() >= 32 {
            break;
        }
    }
    let trimmed = out.trim().to_owned();
    if is_valid_terraria_world_name(&trimmed) {
        trimmed
    } else {
        "ImportedWorld".to_owned()
    }
}

fn validate_regular_wld_file(path: &Path) -> Result<fs::Metadata, TerrariaError> {
    let is_wld = path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("wld"));
    if !is_wld {
        return Err(TerrariaError::InvalidLocalBinary(
            "selected world file must end with .wld".to_owned(),
        ));
    }
    let meta = fs::symlink_metadata(path).map_err(|e| {
        TerrariaError::InvalidLocalBinary(format!("world file not accessible: {e}"))
    })?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(TerrariaError::InvalidLocalBinary(
            "world file must be a regular non-symlink .wld file".to_owned(),
        ));
    }
    if meta.len() == 0 {
        return Err(TerrariaError::InvalidLocalBinary(
            "world file is empty (0 bytes)".to_owned(),
        ));
    }
    if meta.len() > MAX_TERRARIA_WORLD_BYTES {
        return Err(TerrariaError::TooLarge {
            limit: MAX_TERRARIA_WORLD_BYTES,
        });
    }
    Ok(meta)
}

/// Check whether two paths refer to the same underlying file (handling Windows case-insensitivity
/// and `\\?\` verbatim prefixes safely).
fn same_canonical_file(a: &Path, b: &Path) -> bool {
    let norm = |p: &Path| -> String {
        let resolved = fs::canonicalize(p).unwrap_or_else(|_| {
            if let (Some(parent), Some(name)) = (p.parent(), p.file_name()) {
                fs::canonicalize(parent)
                    .map(|cp| cp.join(name))
                    .unwrap_or_else(|_| p.to_path_buf())
            } else {
                p.to_path_buf()
            }
        });
        let s = format_terraria_config_path(&resolved);
        if cfg!(windows) {
            s.to_ascii_lowercase()
        } else {
            s
        }
    };
    norm(a) == norm(b)
}

/// Safely replace `dst` with a copy of `src` using a staging temp file in `dst`'s directory and a
/// single rotating pre-overwrite safety backup (`<dst>.gtt-prev.bak`).
fn atomic_replace_with_backup(src: &Path, dst: &Path) -> Result<(), TerrariaError> {
    if same_canonical_file(src, dst) {
        return Err(TerrariaError::InvalidLocalBinary(
            "source and destination world files refer to the same path".to_owned(),
        ));
    }
    if let Ok(dst_meta) = fs::symlink_metadata(dst) {
        if dst_meta.file_type().is_symlink() {
            return Err(TerrariaError::InvalidLocalBinary(
                "refusing to overwrite a symlinked world file".to_owned(),
            ));
        }
    }
    let Some(parent) = dst.parent() else {
        return Err(TerrariaError::Io(
            "destination has no parent directory".to_owned(),
        ));
    };
    let Some(fname) = dst.file_name().and_then(|f| f.to_str()) else {
        return Err(TerrariaError::Io(
            "destination filename is invalid UTF-8".to_owned(),
        ));
    };
    fs::create_dir_all(parent).map_err(|e| TerrariaError::Io(e.to_string()))?;

    let tmp_path = parent.join(format!("{fname}.gtt-sync.tmp"));
    let bak_path = parent.join(format!("{fname}.gtt-prev.bak"));

    let _ = fs::remove_file(&tmp_path);
    fs::copy(src, &tmp_path)
        .map_err(|e| TerrariaError::Io(format!("failed staging world copy: {e}")))?;

    let had_existing = dst.is_file();
    if had_existing {
        let _ = fs::remove_file(&bak_path);
        if let Err(e) = fs::copy(dst, &bak_path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(TerrariaError::Io(format!(
                "failed writing pre-sync safety backup: {e}"
            )));
        }
        if let Err(e) = fs::remove_file(dst) {
            let _ = fs::remove_file(&tmp_path);
            return Err(TerrariaError::Io(format!(
                "could not replace destination world file (close Terraria single-player if open): {e}"
            )));
        }
    }

    if let Err(e) = fs::rename(&tmp_path, dst) {
        let _ = fs::remove_file(&tmp_path);
        if had_existing && bak_path.is_file() {
            let _ = fs::copy(&bak_path, dst);
        }
        return Err(TerrariaError::Io(format!(
            "failed moving staged world file into place: {e}"
        )));
    }
    Ok(())
}

/// Scan the given `(source_label, directory)` pairs for local Terraria `.wld` files (bounded to
/// [`MAX_DETECTED_TERRARIA_WORLDS`], refusing symlinks).
pub fn detect_terraria_worlds_in_dirs(dirs: &[(&str, PathBuf)]) -> Vec<TerrariaDetectedWorld> {
    let mut found = Vec::new();
    let mut seen_lower = std::collections::BTreeSet::new();

    for (label, dir) in dirs {
        let Ok(entries) = fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.flatten().take(256) {
            if found.len() >= MAX_DETECTED_TERRARIA_WORLDS {
                break;
            }
            let path = entry.path();
            let Ok(meta) = validate_regular_wld_file(&path) else {
                continue;
            };
            let clean_path = format_terraria_config_path(&path);
            let dedup_key = clean_path.to_ascii_lowercase();
            if !seen_lower.insert(dedup_key) {
                continue;
            }
            let file_name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("world.wld")
                .to_owned();
            let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("World");
            found.push(TerrariaDetectedWorld {
                world_name: sanitize_imported_world_name(stem),
                file_name,
                wld_path: clean_path,
                size_bytes: meta.len(),
                modified_epoch_secs: file_mtime_secs(&meta),
                source_label: (*label).to_owned(),
            });
        }
    }

    found.sort_by_key(|a| std::cmp::Reverse(a.modified_epoch_secs));
    found
}

/// Auto-detect local Terraria single-player `.wld` saves in standard Windows `My Games` and
/// OneDrive `My Games` folders.
pub fn detect_local_terraria_worlds() -> Vec<TerrariaDetectedWorld> {
    let mut dirs = Vec::new();
    if let Ok(profile) = std::env::var("USERPROFILE") {
        let base = PathBuf::from(&profile);
        dirs.push((
            "Terraria Saves",
            base.join("Documents")
                .join("My Games")
                .join("Terraria")
                .join("Worlds"),
        ));
        dirs.push((
            "OneDrive Terraria Saves",
            base.join("OneDrive")
                .join("Documents")
                .join("My Games")
                .join("Terraria")
                .join("Worlds"),
        ));
    }
    if let Ok(onedrive) = std::env::var("OneDrive") {
        dirs.push((
            "OneDrive Terraria Saves",
            PathBuf::from(onedrive)
                .join("Documents")
                .join("My Games")
                .join("Terraria")
                .join("Worlds"),
        ));
    }
    detect_terraria_worlds_in_dirs(&dirs)
}

/// Resolve the active confined `.wld` file path inside `server_dir/worlds/` from `serverconfig.txt`.
pub fn active_terraria_world_file(server_dir: &Path) -> Result<PathBuf, TerrariaError> {
    let cfg_path = server_dir.join("serverconfig.txt");
    let settings = read_terraria_settings(&cfg_path)?;
    let worlds_dir = server_dir.join("worlds");
    Ok(worlds_dir.join(safe_terraria_world_filename(&settings.world_name)))
}

/// Import an existing host-local Terraria `.wld` file into the server's confined
/// `servers/<slug>/worlds/` directory and update `serverconfig.txt` (`worldname=` & `world=`) to
/// launch that world (`SRV-010`, `ADR-025`).
pub fn import_terraria_world(
    source_wld: &Path,
    server_dir: &Path,
    world_name_override: Option<&str>,
) -> Result<TerrariaImportedWorld, TerrariaError> {
    let meta = validate_regular_wld_file(source_wld)?;
    let (sha256, _) = compute_file_sha256(source_wld, MAX_TERRARIA_WORLD_BYTES)?;

    let raw_stem = world_name_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| source_wld.file_stem().and_then(|s| s.to_str()))
        .unwrap_or("ImportedWorld");
    let world_name = sanitize_imported_world_name(raw_stem);

    let worlds_dir = server_dir.join("worlds");
    fs::create_dir_all(&worlds_dir).map_err(|e| TerrariaError::Io(e.to_string()))?;

    let dest_wld = worlds_dir.join(safe_terraria_world_filename(&world_name));
    if same_canonical_file(source_wld, &dest_wld) {
        return Err(TerrariaError::InvalidLocalBinary(
            "selected .wld file is already this server's confined world file".to_owned(),
        ));
    }
    atomic_replace_with_backup(source_wld, &dest_wld)?;

    // Also copy optional companion `.twld` (mod/extra metadata) if present and non-symlinked.
    let src_twld = source_wld.with_extension("twld");
    if let Ok(twld_meta) = fs::symlink_metadata(&src_twld) {
        if !twld_meta.file_type().is_symlink()
            && twld_meta.is_file()
            && twld_meta.len() <= MAX_TERRARIA_WORLD_BYTES
        {
            let dst_twld = dest_wld.with_extension("twld");
            let _ = atomic_replace_with_backup(&src_twld, &dst_twld);
        }
    }

    let cfg_path = server_dir.join("serverconfig.txt");
    if cfg_path.is_file() {
        let mut patch = BTreeMap::new();
        patch.insert("worldname".to_owned(), world_name.clone());
        let _ = patch_terraria_settings(&cfg_path, &patch, &worlds_dir)?;
    } else {
        let defaults = TerrariaSettings {
            world_name: world_name.clone(),
            ..Default::default()
        };
        let _ = write_baseline_terraria_config(server_dir, TERRARIA_DEFAULT_PORT, &defaults)?;
    }

    Ok(TerrariaImportedWorld {
        world_name,
        confined_wld_path: dest_wld,
        source_wld_path: format_terraria_config_path(source_wld),
        size_bytes: meta.len(),
        sha256,
    })
}

/// Synchronize GTT's confined Terraria `.wld` file with its host-linked external `.wld` save file
/// using SHA-256 comparison, atomic temp-file replacement, and a pre-overwrite `.gtt-prev.bak`
/// safety copy (`SRV-010`, `ADR-025`).
pub fn sync_terraria_world(
    confined_wld: &Path,
    linked_source_wld: &Path,
    direction: TerrariaSyncDirection,
) -> Result<TerrariaSyncResult, TerrariaError> {
    let confined_exists = confined_wld.is_file();
    let source_exists = linked_source_wld.is_file();

    if !confined_exists && !source_exists {
        return Ok(TerrariaSyncResult {
            outcome: TerrariaSyncOutcome::Skipped,
            sha256: String::new(),
            synced_epoch_secs: now_epoch_secs(),
        });
    }

    if confined_exists && source_exists && same_canonical_file(confined_wld, linked_source_wld) {
        return Ok(TerrariaSyncResult {
            outcome: TerrariaSyncOutcome::AlreadyInSync,
            sha256: String::new(),
            synced_epoch_secs: now_epoch_secs(),
        });
    }

    let copy_companion_twld = |from_wld: &Path, to_wld: &Path| {
        let from_twld = from_wld.with_extension("twld");
        let to_twld = to_wld.with_extension("twld");
        if same_canonical_file(&from_twld, &to_twld) {
            return;
        }
        if let Ok(m) = fs::symlink_metadata(&from_twld) {
            if !m.file_type().is_symlink() && m.is_file() && m.len() <= MAX_TERRARIA_WORLD_BYTES {
                if to_twld.is_file() {
                    if let (Ok((h1, _)), Ok((h2, _))) = (
                        compute_file_sha256(&from_twld, MAX_TERRARIA_WORLD_BYTES),
                        compute_file_sha256(&to_twld, MAX_TERRARIA_WORLD_BYTES),
                    ) {
                        if h1 == h2 {
                            return;
                        }
                    }
                }
                let _ = atomic_replace_with_backup(&from_twld, &to_twld);
            }
        }
    };

    match direction {
        TerrariaSyncDirection::PushToSource => {
            if !confined_exists {
                return Ok(TerrariaSyncResult {
                    outcome: TerrariaSyncOutcome::Skipped,
                    sha256: String::new(),
                    synced_epoch_secs: now_epoch_secs(),
                });
            }
            let _ = validate_regular_wld_file(confined_wld)?;
            let (confined_hash, _) = compute_file_sha256(confined_wld, MAX_TERRARIA_WORLD_BYTES)?;
            if source_exists {
                let _ = validate_regular_wld_file(linked_source_wld)?;
                let (source_hash, _) =
                    compute_file_sha256(linked_source_wld, MAX_TERRARIA_WORLD_BYTES)?;
                if confined_hash == source_hash {
                    return Ok(TerrariaSyncResult {
                        outcome: TerrariaSyncOutcome::AlreadyInSync,
                        sha256: confined_hash,
                        synced_epoch_secs: now_epoch_secs(),
                    });
                }
            }
            atomic_replace_with_backup(confined_wld, linked_source_wld)?;
            copy_companion_twld(confined_wld, linked_source_wld);
            Ok(TerrariaSyncResult {
                outcome: TerrariaSyncOutcome::PushedToSource,
                sha256: confined_hash,
                synced_epoch_secs: now_epoch_secs(),
            })
        }
        TerrariaSyncDirection::PullFromSource => {
            let _ = validate_regular_wld_file(linked_source_wld)?;
            let (source_hash, _) =
                compute_file_sha256(linked_source_wld, MAX_TERRARIA_WORLD_BYTES)?;
            if confined_exists {
                let _ = validate_regular_wld_file(confined_wld)?;
                let (confined_hash, _) =
                    compute_file_sha256(confined_wld, MAX_TERRARIA_WORLD_BYTES)?;
                if confined_hash == source_hash {
                    return Ok(TerrariaSyncResult {
                        outcome: TerrariaSyncOutcome::AlreadyInSync,
                        sha256: source_hash,
                        synced_epoch_secs: now_epoch_secs(),
                    });
                }
            }
            atomic_replace_with_backup(linked_source_wld, confined_wld)?;
            copy_companion_twld(linked_source_wld, confined_wld);
            Ok(TerrariaSyncResult {
                outcome: TerrariaSyncOutcome::PulledFromSource,
                sha256: source_hash,
                synced_epoch_secs: now_epoch_secs(),
            })
        }
        TerrariaSyncDirection::PullIfNewer => {
            if !source_exists {
                return Ok(TerrariaSyncResult {
                    outcome: TerrariaSyncOutcome::Skipped,
                    sha256: String::new(),
                    synced_epoch_secs: now_epoch_secs(),
                });
            }
            let src_meta = validate_regular_wld_file(linked_source_wld)?;
            if confined_exists {
                let conf_meta = validate_regular_wld_file(confined_wld)?;
                // Fast path: avoid reading and hashing both `.wld` files when the external save
                // is not newer than GTT's confined copy.
                if file_mtime_secs(&src_meta) <= file_mtime_secs(&conf_meta) {
                    return Ok(TerrariaSyncResult {
                        outcome: TerrariaSyncOutcome::Skipped,
                        sha256: String::new(),
                        synced_epoch_secs: now_epoch_secs(),
                    });
                }
                let (source_hash, _) =
                    compute_file_sha256(linked_source_wld, MAX_TERRARIA_WORLD_BYTES)?;
                let (confined_hash, _) =
                    compute_file_sha256(confined_wld, MAX_TERRARIA_WORLD_BYTES)?;
                if confined_hash == source_hash {
                    return Ok(TerrariaSyncResult {
                        outcome: TerrariaSyncOutcome::AlreadyInSync,
                        sha256: source_hash,
                        synced_epoch_secs: now_epoch_secs(),
                    });
                }
                atomic_replace_with_backup(linked_source_wld, confined_wld)?;
                copy_companion_twld(linked_source_wld, confined_wld);
                return Ok(TerrariaSyncResult {
                    outcome: TerrariaSyncOutcome::PulledFromSource,
                    sha256: source_hash,
                    synced_epoch_secs: now_epoch_secs(),
                });
            }
            let (source_hash, _) =
                compute_file_sha256(linked_source_wld, MAX_TERRARIA_WORLD_BYTES)?;
            atomic_replace_with_backup(linked_source_wld, confined_wld)?;
            copy_companion_twld(linked_source_wld, confined_wld);
            Ok(TerrariaSyncResult {
                outcome: TerrariaSyncOutcome::PulledFromSource,
                sha256: source_hash,
                synced_epoch_secs: now_epoch_secs(),
            })
        }
        TerrariaSyncDirection::AutoByMtime => {
            if !source_exists {
                return sync_terraria_world(
                    confined_wld,
                    linked_source_wld,
                    TerrariaSyncDirection::PushToSource,
                );
            }
            if !confined_exists {
                return sync_terraria_world(
                    confined_wld,
                    linked_source_wld,
                    TerrariaSyncDirection::PullFromSource,
                );
            }
            let conf_meta = validate_regular_wld_file(confined_wld)?;
            let src_meta = validate_regular_wld_file(linked_source_wld)?;
            let (confined_hash, _) = compute_file_sha256(confined_wld, MAX_TERRARIA_WORLD_BYTES)?;
            let (source_hash, _) =
                compute_file_sha256(linked_source_wld, MAX_TERRARIA_WORLD_BYTES)?;
            if confined_hash == source_hash {
                return Ok(TerrariaSyncResult {
                    outcome: TerrariaSyncOutcome::AlreadyInSync,
                    sha256: confined_hash,
                    synced_epoch_secs: now_epoch_secs(),
                });
            }
            if file_mtime_secs(&src_meta) > file_mtime_secs(&conf_meta) {
                atomic_replace_with_backup(linked_source_wld, confined_wld)?;
                copy_companion_twld(linked_source_wld, confined_wld);
                Ok(TerrariaSyncResult {
                    outcome: TerrariaSyncOutcome::PulledFromSource,
                    sha256: source_hash,
                    synced_epoch_secs: now_epoch_secs(),
                })
            } else {
                atomic_replace_with_backup(confined_wld, linked_source_wld)?;
                copy_companion_twld(confined_wld, linked_source_wld);
                Ok(TerrariaSyncResult {
                    outcome: TerrariaSyncOutcome::PushedToSource,
                    sha256: confined_hash,
                    synced_epoch_secs: now_epoch_secs(),
                })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_terraria_official_https_allow_list() {
        assert!(is_allowed_terraria_url(
            "https://terraria.org/api/download/pc-dedicated-server/terraria-server-1462.zip"
        ));
        assert!(is_allowed_terraria_url(
            "https://terraria.org/api/download/pc-dedicated-server/terraria-server-1449.zip"
        ));
        assert!(!is_allowed_terraria_url(
            "http://terraria.org/api/download/pc-dedicated-server/terraria-server-1462.zip"
        ));
        assert!(!is_allowed_terraria_url(
            "https://terraria.org@evil.example/api/download/pc-dedicated-server/terraria-server-1462.zip"
        ));
        assert!(!is_allowed_terraria_url(
            "https://terraria.org/api/download/pc-dedicated-server/terraria-server-../evil.zip"
        ));
        assert!(!is_allowed_terraria_url(
            "https://evil.example/terraria-server-1462.zip"
        ));
    }

    #[test]
    fn refuses_protected_terraria_keys_and_enforces_upnp_zero() {
        let dir = std::env::temp_dir().join("gtt-terraria-settings-test");
        let _ = fs::remove_dir_all(&dir);
        let worlds_dir = dir.join("worlds");
        let cfg = write_baseline_terraria_config(&dir, 7777, &TerrariaSettings::default());
        assert!(cfg.is_ok());
        if let Ok(cfg_path) = cfg {
            for protected in PROTECTED_TERRARIA_KEYS {
                let mut bad = BTreeMap::new();
                bad.insert((*protected).to_owned(), "1".to_owned());
                assert_eq!(
                    patch_terraria_settings(&cfg_path, &bad, &worlds_dir),
                    Err(TerrariaError::ProtectedKey((*protected).to_owned()))
                );
            }

            let mut bad_nl = BTreeMap::new();
            bad_nl.insert("motd".to_owned(), "Hi\nupnp=1".to_owned());
            assert!(matches!(
                patch_terraria_settings(&cfg_path, &bad_nl, &worlds_dir),
                Err(TerrariaError::InvalidValue { .. })
            ));

            let mut patch = BTreeMap::new();
            patch.insert("motd".to_owned(), "Crimson Co-op".to_owned());
            patch.insert("max_players".to_owned(), "12".to_owned());
            patch.insert("world_name".to_owned(), "Expert World".to_owned());
            patch.insert("world_size".to_owned(), "large".to_owned());
            patch.insert("difficulty".to_owned(), "expert".to_owned());
            patch.insert("seed".to_owned(), "for the worthy".to_owned());
            patch.insert("secure".to_owned(), "true".to_owned());
            patch.insert("slow_liquids".to_owned(), "true".to_owned());

            let updated = patch_terraria_settings(&cfg_path, &patch, &worlds_dir);
            assert!(updated.is_ok());
            if let Ok(s) = updated {
                assert_eq!(s.motd, "Crimson Co-op");
                assert_eq!(s.max_players, 12);
                assert_eq!(s.world_name, "Expert World");
                assert_eq!(s.world_size, "large");
                assert_eq!(s.difficulty, "expert");
                assert_eq!(s.seed, "for the worthy");
                assert!(s.secure);
                assert!(s.slow_liquids);
            }
            if let Ok(raw) = fs::read_to_string(&cfg_path) {
                assert!(raw.contains("ip=127.0.0.1"));
                assert!(raw.contains("port=7777"));
                assert!(raw.contains("upnp=0"));
                assert!(raw.contains("Expert_World.wld"));
            }
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_zip_slip_and_selects_only_windows_runtime_entries() {
        let good = vec![
            "1462/Linux/TerrariaServer".to_owned(),
            "1462/Windows/".to_owned(),
            "1462/Windows/TerrariaServer.exe".to_owned(),
            "1462/Windows/ReLogic.Native.dll".to_owned(),
            "1462/Windows/start-server.bat".to_owned(),
            "1462/Windows/serverconfig.txt".to_owned(),
        ];
        let ok = validate_terraria_zip_entries(&good);
        assert_eq!(
            ok,
            Ok(vec![
                "1462/Windows/TerrariaServer.exe".to_owned(),
                "1462/Windows/ReLogic.Native.dll".to_owned(),
            ])
        );

        let slip = vec![
            "1462/Windows/TerrariaServer.exe".to_owned(),
            "../evil.dll".to_owned(),
        ];
        assert!(matches!(
            validate_terraria_zip_entries(&slip),
            Err(TerrariaError::UnsafeArchive(_))
        ));

        let abs = vec![
            "/etc/passwd".to_owned(),
            "1462/Windows/TerrariaServer.exe".to_owned(),
        ];
        assert!(matches!(
            validate_terraria_zip_entries(&abs),
            Err(TerrariaError::UnsafeArchive(_))
        ));

        let missing_exe = vec!["1462/Windows/ReLogic.Native.dll".to_owned()];
        assert!(matches!(
            validate_terraria_zip_entries(&missing_exe),
            Err(TerrariaError::UnsafeArchive(_))
        ));
    }

    #[test]
    fn parses_terraria_join_leave_and_steam_vdf() {
        assert_eq!(
            parse_terraria_player_event("Alex has joined."),
            Some(TerrariaPlayerEvent::Joined {
                player_name: "Alex".to_owned()
            })
        );
        assert_eq!(
            parse_terraria_player_event(": Alex has left."),
            Some(TerrariaPlayerEvent::Left {
                player_name: "Alex".to_owned()
            })
        );
        assert_eq!(parse_terraria_player_event("Server started"), None);

        let vdf = r#"
        "libraryfolders"
        {
            "0"
            {
                "path"		"C:\\Program Files (x86)\\Steam"
            }
            "1"
            {
                "path"		"D:\\SteamLibrary"
            }
        }
        "#;
        let libs = parse_steam_library_paths(vdf);
        assert_eq!(libs.len(), 2);
        assert_eq!(libs.get(1), Some(&PathBuf::from(r"D:\SteamLibrary")));
    }

    #[test]
    fn redacts_ips_in_banlist_entries() {
        let dir = std::env::temp_dir().join("gtt-terraria-banlist-test");
        let _ = fs::create_dir_all(&dir);
        let p = dir.join("banlist.txt");
        let _ = fs::write(&p, "//Griefer\n100.64.5.9\n26.1.2.3\n");
        let parsed = read_terraria_banlist(&p);
        assert!(parsed.is_ok());
        if let Ok(entries) = parsed {
            assert_eq!(entries.len(), 2);
            assert_eq!(entries.first().map(|e| e.label.as_str()), Some("Griefer"));
            assert_eq!(
                entries.first().map(|e| e.redacted_entry.as_str()),
                Some("[REDACTED-IP]")
            );
            assert!(!format!("{entries:?}").contains("100.64.5.9"));
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
