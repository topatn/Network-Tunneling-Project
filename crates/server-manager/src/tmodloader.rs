//! Host-local Modded Terraria (`tModLoader`) dedicated server runtime validation, official GitHub
//! Release ZIP verification, ModPack/Steam Workshop `.tmod` staging, `enabled.json` management,
//! and tModLoader world discovery (`ADR-026`, `SRV-002`, `SRV-003`, `SRV-004`, `SRV-010`).
//!
//! # Security & Confinement Guarantees
//!
//! * **Read-only local install + confined writes (`SRV-010`, `ADR-026`):** Steam/local tModLoader
//!   installations are launched in-place read-only (`dotnet.exe tModLoader.dll -server -nosteam
//!   -noupnp`) while `-config`, `-tmlsavedirectory`, `-modpath`, `worldpath=`, `world=`, and
//!   `banlist=` confine every write strictly inside `%LOCALAPPDATA%\GTT\servers\<slug>\`.
//! * **Verified GitHub Release ZIPs (`SRV-002`):** Official `tModLoader.zip` archives are restricted
//!   to `https://github.com/tModLoader/tModLoader/releases/download/v<tag>/tModLoader.zip`, checked
//!   in constant time against a 64-char SHA-256 digest, and validated against zip-slip via `tar -tf`
//!   before extraction.
//! * **No third-party bootstrap scripts (`AGENTS.md` §5.5):** Never executes upstream `.sh`/`.ps1`
//!   .NET installers; uses the portable `dotnet` shipped in the tModLoader install or a validated
//!   `.NET 8+` host runtime on `PATH`.
//! * **Symlink refusal & bounded I/O (`AGENTS.md` §4, `SRV-010`):** Rejects symlinked `.tmod`,
//!   `tModLoader.dll`, `enabled.json`, and `ModConfigs` files, and bounds all file sizes, directory
//!   scans, and archive entry counts.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Stdio;

use crate::no_window_command;

use serde::{Deserialize, Serialize};

use crate::terraria::{
    compute_file_sha256, detect_terraria_worlds_in_dirs, format_terraria_config_path,
    parse_steam_library_paths, TerrariaDetectedWorld,
};

/// Profile identifier for Modded Terraria (`profiles/tmodloader.json`, `ADR-026`).
pub const TMODLOADER_PROFILE_ID: &str = "tmodloader";

/// Strict HTTPS prefix for official tModLoader GitHub Release ZIP archives (`ADR-026`, `SRV-002`).
pub const TMODLOADER_GITHUB_RELEASE_PREFIX: &str =
    "https://github.com/tModLoader/tModLoader/releases/download/v";

/// Minimum required .NET major version for tModLoader 1.4.4 dedicated servers (`ADR-026`).
pub const TMODLOADER_REQUIRED_DOTNET_MAJOR: u16 = 8;

/// Maximum accepted bytes for a downloaded `tModLoader.zip` archive (`512 MiB`).
pub const MAX_TMODLOADER_ZIP_BYTES: u64 = 512 * 1024 * 1024;

/// Maximum archive entries inspected in a `tModLoader.zip` archive (`Libraries/` + `NativeLibraries/`).
pub const MAX_TMODLOADER_ZIP_ENTRIES: usize = 4096;

/// Maximum `tar -tf` listing size accepted before extraction (`512 KiB`).
const MAX_TMODLOADER_TAR_LIST_BYTES: usize = 512 * 1024;

/// Maximum size of a single `.tmod` file (`512 MiB`, covers large music/content mods).
pub const MAX_TMOD_FILE_BYTES: u64 = 512 * 1024 * 1024;

/// Maximum `.tmod` files allowed in a single server's confined `mods/` folder (`AGENTS.md` §4).
pub const MAX_MODS_PER_SERVER: usize = 128;

/// Maximum local ModPacks returned by auto-discovery (`AGENTS.md` §4).
pub const MAX_DETECTED_MODPACKS: usize = 64;

/// Maximum local/Steam Workshop `.tmod` files returned by auto-discovery (`AGENTS.md` §4).
pub const MAX_DETECTED_MODS: usize = 512;

/// Maximum `enabled.json` or `install.txt` size (`128 KiB`).
const MAX_MOD_META_BYTES: usize = 128 * 1024;

/// Maximum `ModConfigs/` JSON files copied during ModPack import.
const MAX_MODCONFIG_FILES: usize = 128;

/// Maximum size of a single copied `ModConfigs/*.json` file (`2 MiB`).
const MAX_MODCONFIG_FILE_BYTES: u64 = 2 * 1024 * 1024;

/// Steam App ID for tModLoader Workshop content (`steamapps/workshop/content/1281930`).
const TMODLOADER_STEAM_APP_ID: &str = "1281930";

const HEX: [char; 16] = [
    '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f',
];

/// Errors produced by tModLoader runtime validation, archive extraction, or mod staging.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TModLoaderError {
    /// Filesystem or helper process I/O failure.
    Io(String),
    /// Payload exceeded its safety byte limit.
    TooLarge {
        /// Maximum allowed bytes.
        limit: u64,
    },
    /// Download URL or release tag was not on the official tModLoader GitHub allow-list.
    DisallowedUrl,
    /// Release tag did not match expected format (e.g. `2025.06.3.0`).
    InvalidReleaseTag(String),
    /// Expected SHA-256 digest was not 64 hex characters.
    MalformedSha256,
    /// Archive SHA-256 mismatch (`SRV-002`).
    DigestMismatch {
        /// Expected SHA-256 hex digest.
        expected: String,
        /// Observed SHA-256 hex digest.
        actual: String,
    },
    /// Archive failed zip-slip, entry-count, or structure validation before extraction.
    UnsafeArchive(String),
    /// Local tModLoader install directory was missing `tModLoader.dll` or invalid.
    InvalidInstall(String),
    /// Required `.NET 8+` runtime was missing or too old.
    DotNetRuntimeMissing(String),
    /// Mod name, `.tmod` file, or ModPack was invalid or refused.
    InvalidMod(String),
}

impl fmt::Display for TModLoaderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(msg) => write!(f, "tModLoader I/O error: {msg}"),
            Self::TooLarge { limit } => write!(f, "tModLoader payload exceeded {limit} bytes"),
            Self::DisallowedUrl => f.write_str(
                "URL is not on the official https://github.com/tModLoader/tModLoader/releases/download/ allow-list",
            ),
            Self::InvalidReleaseTag(tag) => write!(
                f,
                "invalid tModLoader release tag '{tag}' (expected e.g. 2025.06.3.0 or v2025.06.3.0)"
            ),
            Self::MalformedSha256 => f.write_str("expected 64-character hex SHA-256 digest"),
            Self::DigestMismatch { expected, actual } => write!(
                f,
                "tModLoader archive SHA-256 mismatch: expected {expected}, got {actual}"
            ),
            Self::UnsafeArchive(reason) => {
                write!(f, "unsafe tModLoader archive rejected: {reason}")
            }
            Self::InvalidInstall(reason) => {
                write!(f, "invalid tModLoader installation: {reason}")
            }
            Self::DotNetRuntimeMissing(reason) => {
                write!(
                    f,
                    ".NET {TMODLOADER_REQUIRED_DOTNET_MAJOR}+ runtime required for tModLoader: {reason}"
                )
            }
            Self::InvalidMod(reason) => write!(f, "invalid tModLoader mod or modpack: {reason}"),
        }
    }
}

impl std::error::Error for TModLoaderError {}

/// Auto-detected local tModLoader installation on the host PC (`ADR-026`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TModLoaderDetectedInstall {
    /// Root tModLoader directory (e.g. `C:\Program Files (x86)\Steam\steamapps\common\tModLoader`).
    pub install_dir: String,
    /// Full path to `tModLoader.dll`.
    pub dll_path: String,
    /// Detected `dotnet.exe` path (bundled or system), if available.
    pub dotnet_path: Option<String>,
    /// Detected .NET major version, if available.
    pub dotnet_major: Option<u16>,
    /// Detected tModLoader `YYYY.M` version (e.g. `"2026.10"`), if parsed from `tModLoader.dll`.
    #[serde(default)]
    pub tmodloader_version: Option<String>,
    /// Discovery source label (e.g. `"Steam Library"`).
    pub source_label: String,
}

/// Validated tModLoader installation + `.NET 8+` runtime ready to launch a dedicated server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TModLoaderValidatedInstall {
    /// Normalized root tModLoader directory (used as read-only working directory).
    pub install_dir: PathBuf,
    /// Full path to `tModLoader.dll`.
    pub dll_path: PathBuf,
    /// Full path (or `dotnet`) to the validated `.NET 8+` host executable.
    pub dotnet_path: PathBuf,
    /// Validated .NET major version (`>= 8`).
    pub dotnet_major: u16,
}

/// Metadata returned after extracting a SHA-256 verified official GitHub `tModLoader.zip`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TModLoaderExtractedRuntime {
    /// Path to `tModLoader.dll` inside `servers/<slug>/bin/`.
    pub dll_path: PathBuf,
    /// Lowercase SHA-256 hex digest of the verified archive.
    pub sha256: String,
    /// Number of runtime files installed into `bin/`.
    pub files_installed: usize,
}

/// Auto-detected local tModLoader ModPack (`Documents\My Games\Terraria\tModLoader\ModPacks`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TModLoaderDetectedModPack {
    /// ModPack folder display name.
    pub name: String,
    /// Full local directory path to the ModPack (host-local only; never uploaded, `INV-1`).
    pub pack_dir: String,
    /// Enabled mod internal names parsed from `enabled.json`.
    pub enabled_mods: Vec<String>,
    /// Optional Steam Workshop item IDs parsed from `install.txt`.
    pub workshop_ids: Vec<String>,
    /// True if the ModPack includes a `ModConfigs/` directory.
    pub has_mod_configs: bool,
    /// Discovery source label.
    pub source_label: String,
}

/// Parsed metadata from the binary header of a `.tmod` file (`TMOD` magic).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TModHeaderMeta {
    /// tModLoader version the `.tmod` was built against (e.g. `"2026.10.3.1"` or `"9999.0"`).
    pub built_tml_version: String,
    /// Internal mod name stored inside the `.tmod` header (e.g. `"CalamityMod"`).
    pub mod_name: String,
    /// Mod version string stored inside the `.tmod` header (e.g. `"2.2.4"`).
    pub mod_version: String,
}

/// Auto-detected local or Steam Workshop `.tmod` file available to stage into a server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TModLoaderDetectedMod {
    /// Internal mod name (filename stem, e.g. `CalamityMod`).
    pub mod_name: String,
    /// Filename (e.g. `CalamityMod.tmod`).
    pub file_name: String,
    /// Full host-local path to the `.tmod` file (host-local only; never uploaded, `INV-1`).
    pub tmod_path: String,
    /// File size in bytes.
    pub size_bytes: u64,
    /// Steam Workshop item ID if discovered under `steamapps/workshop/content/1281930/<id>/`.
    pub workshop_id: Option<String>,
    /// Selected Steam Workshop version folder (e.g. `"2026.6"`), if applicable.
    #[serde(default)]
    pub workshop_version: Option<String>,
    /// Mod version parsed from the `.tmod` binary header (e.g. `"1.2.13"`), if present.
    #[serde(default)]
    pub mod_version: Option<String>,
    /// tModLoader version the `.tmod` was built against (e.g. `"2026.10.3.1"`), if present.
    #[serde(default)]
    pub built_tml_version: Option<String>,
    /// Discovery source label (e.g. `"Steam Workshop"` or `"Local Mods"`).
    pub source_label: String,
}

/// One `.tmod` file currently installed inside `servers/<slug>/mods/`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TModLoaderInstalledMod {
    /// Internal mod name (without `.tmod`).
    pub mod_name: String,
    /// Filename inside `mods/`.
    pub file_name: String,
    /// File size in bytes.
    pub size_bytes: u64,
    /// Mod version parsed from the `.tmod` binary header (e.g. `"1.2.13"`), if present.
    #[serde(default)]
    pub mod_version: Option<String>,
    /// tModLoader version the `.tmod` was built against (e.g. `"2026.10.3.1"`), if present.
    #[serde(default)]
    pub built_tml_version: Option<String>,
    /// Whether this mod is listed in `mods/enabled.json`.
    pub enabled: bool,
}

/// Complete view of a tModLoader server's confined `mods/` folder and `enabled.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TModLoaderServerModsStatus {
    /// Installed `.tmod` files sorted alphabetically by `mod_name`.
    pub installed: Vec<TModLoaderInstalledMod>,
    /// Mod names present in `enabled.json` whose `.tmod` file is missing from `mods/`.
    pub missing_enabled: Vec<String>,
}

/// Summary returned after importing a local tModLoader ModPack into a server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TModLoaderModPackImportResult {
    /// Imported ModPack name.
    pub pack_name: String,
    /// Mod names whose `.tmod` files were resolved and staged into `servers/<slug>/mods/`.
    pub imported_mods: Vec<String>,
    /// Mod names listed in the pack's `enabled.json` that could not be found locally or in Steam Workshop.
    pub missing_mods: Vec<String>,
    /// Number of `ModConfigs/*.json` files copied into `servers/<slug>/tml-data/ModConfigs/`.
    pub configs_copied: usize,
}

/// Summary returned after resyncing staged server `.tmod` files against compatible local/Workshop builds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TModLoaderModsRefreshResult {
    /// Target tModLoader `YYYY.M` version used for compatibility filtering, if detected.
    pub target_version: Option<String>,
    /// Staged mods whose `.tmod` file was updated to match the compatible Workshop/local build.
    pub updated_mods: Vec<String>,
    /// Staged mods that were already up to date.
    pub unchanged_mods: Vec<String>,
    /// Previously disabled staged mods re-enabled in `enabled.json` when requested.
    pub reenabled_mods: Vec<String>,
}

/// Parse a Steam Workshop tModLoader version subdirectory name (`YYYY.M` or `YYYY.MM`, e.g.
/// `"2026.10"` -> `Some((2026, 10))`, `"9999.0"` -> `Some((9999, 0))`).
pub fn parse_workshop_version_dir(name: &str) -> Option<(u32, u32)> {
    let trimmed = name.trim();
    let (year_s, month_s) = trimmed.split_once('.')?;
    if !(4..=4).contains(&year_s.len()) || !(1..=2).contains(&month_s.len()) {
        return None;
    }
    let year: u32 = year_s.parse().ok()?;
    let month: u32 = month_s.parse().ok()?;
    if year < 2000 || month > 12 {
        return None;
    }
    Some((year, month))
}

/// Parse a leading `(year, month)` pair from a full dotted tModLoader version string
/// (e.g. `"2026.10.3.1"` -> `Some((2026, 10))`, `"9999.0"` -> `Some((9999, 0))`).
fn parse_tml_year_month(version: &str) -> Option<(u32, u32)> {
    let mut parts = version.trim().split('.');
    let year_s = parts.next()?;
    let month_s = parts.next()?;
    if year_s.len() != 4 || !(1..=2).contains(&month_s.len()) {
        return None;
    }
    let year: u32 = year_s.parse().ok()?;
    let month: u32 = month_s.parse().ok()?;
    if year < 2000 || month > 12 {
        return None;
    }
    Some((year, month))
}

/// Parse up to 8 numeric dot-separated components from a mod version string (e.g. `"2.0.1.35"`
/// -> `[2, 0, 1, 35]`) for numeric version ordering (`1.2.13 > 1.2.11`, `2.1 > 2.0.5`).
pub fn parse_dotted_version_key(raw: &str) -> Vec<u32> {
    let mut out = Vec::new();
    for part in raw.trim().split('.').take(8) {
        let digits: String = part.chars().take_while(char::is_ascii_digit).collect();
        if let Ok(val) = digits.parse::<u32>() {
            out.push(val);
        } else {
            break;
        }
    }
    while out.last() == Some(&0) && out.len() > 1 {
        out.pop();
    }
    out
}

fn read_7bit_encoded_str<'a>(buf: &'a [u8], pos: &mut usize) -> Option<&'a str> {
    let mut len: usize = 0;
    let mut shift: u32 = 0;
    for _ in 0..5 {
        let &byte = buf.get(*pos)?;
        *pos = pos.saturating_add(1);
        len |= usize::from(byte & 0x7f) << shift;
        if (byte & 0x80) == 0 {
            break;
        }
        shift = shift.saturating_add(7);
        if shift >= 28 {
            return None;
        }
    }
    if len > 128 {
        return None;
    }
    let end = pos.checked_add(len)?;
    let slice = buf.get(*pos..end)?;
    *pos = end;
    std::str::from_utf8(slice).ok()
}

/// Read the bounded binary header (`<= 512` bytes) of a `.tmod` file to extract its built-for
/// tModLoader version, internal mod name, and mod version (`TMOD` magic).
pub fn read_tmod_header(path: &Path) -> Option<TModHeaderMeta> {
    const MAX_HEADER_BYTES: usize = 512;
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() < 292 {
        return None;
    }
    let mut file = File::open(path).ok()?;
    let mut buf = [0u8; MAX_HEADER_BYTES];
    let n = file.read(&mut buf).ok()?;
    let header = buf.get(..n)?;
    if header.get(..4) != Some(b"TMOD") {
        return None;
    }
    let mut pos = 4usize;
    let built_tml_version = read_7bit_encoded_str(header, &mut pos)?.trim().to_owned();
    // Skip 20-byte SHA-1 + 256-byte RSA signature + 4-byte data length = 280 bytes.
    pos = pos.checked_add(280)?;
    let mod_name = read_7bit_encoded_str(header, &mut pos)?.trim().to_owned();
    let mod_version = read_7bit_encoded_str(header, &mut pos)?.trim().to_owned();
    if built_tml_version.is_empty() || mod_name.is_empty() || mod_version.is_empty() {
        return None;
    }
    Some(TModHeaderMeta {
        built_tml_version,
        mod_name,
        mod_version,
    })
}

fn is_tml_version_compatible(ver: (u32, u32), max_tml_version: Option<(u32, u32)>) -> bool {
    match max_tml_version {
        Some((max_y, max_m)) => ver <= (max_y, max_m),
        None => ver.0 < 9000,
    }
}

fn candidate_tml_version_key(m: &TModLoaderDetectedMod) -> Option<(u32, u32)> {
    m.built_tml_version
        .as_deref()
        .and_then(parse_tml_year_month)
        .or_else(|| {
            m.workshop_version
                .as_deref()
                .and_then(parse_workshop_version_dir)
        })
}

/// Compare two compatible `.tmod` sources for the same mod name.
///
/// Prefers the genuinely highest parsed `mod_version` first (`1.2.13 > 1.2.11`, `2.1 > 2.0.5`),
/// then highest compatible `built_tml_version` / `workshop_version`, then an explicit ModPack
/// `install.txt` Workshop ID match, and finally Steam Workshop over Local Mods on an exact tie.
fn is_better_mod_candidate(
    candidate: &TModLoaderDetectedMod,
    existing: &TModLoaderDetectedMod,
    preferred_ws_ids: Option<&BTreeSet<String>>,
) -> bool {
    let cand_mv = candidate
        .mod_version
        .as_deref()
        .map(parse_dotted_version_key)
        .filter(|v| !v.is_empty());
    let exist_mv = existing
        .mod_version
        .as_deref()
        .map(parse_dotted_version_key)
        .filter(|v| !v.is_empty());
    if let (Some(c), Some(e)) = (&cand_mv, &exist_mv) {
        if c != e {
            return c > e;
        }
    }

    let cand_tv = candidate_tml_version_key(candidate);
    let exist_tv = candidate_tml_version_key(existing);
    if cand_tv != exist_tv {
        return cand_tv > exist_tv;
    }

    if let Some(ws_ids) = preferred_ws_ids {
        let c_pref = candidate
            .workshop_id
            .as_deref()
            .is_some_and(|id| ws_ids.contains(id));
        let e_pref = existing
            .workshop_id
            .as_deref()
            .is_some_and(|id| ws_ids.contains(id));
        if c_pref != e_pref {
            return c_pref;
        }
    }

    candidate.workshop_id.is_some() && existing.workshop_id.is_none()
}

/// Parse tModLoader's `(year, month)` version from an ASCII byte slice containing its embedded
/// informational version string (e.g. `b"1.4.4.9+2026.10.3.1|2026.10|stable"` -> `Some((2026, 10))`).
pub fn parse_tmodloader_info_version_bytes(bytes: &[u8]) -> Option<(u32, u32)> {
    // Look for `+<YYYY>.<M>.<patch>.<rev>|` (preceded by `1.4.` or similar).
    for (idx, &b) in bytes.iter().enumerate() {
        if b != b'+' {
            continue;
        }
        let rest = bytes.get(idx.saturating_add(1)..)?;
        let pipe_pos = rest.iter().take(24).position(|&c| c == b'|')?;
        let token = std::str::from_utf8(rest.get(..pipe_pos)?).ok()?;
        let mut parts = token.split('.');
        let year_s = parts.next()?;
        let month_s = parts.next()?;
        let _patch_s = parts.next()?;
        let _rev_s = parts.next()?;
        if parts.next().is_some() {
            continue;
        }
        if year_s.len() != 4 || !(1..=2).contains(&month_s.len()) {
            continue;
        }
        let Ok(year) = year_s.parse::<u32>() else {
            continue;
        };
        let Ok(month) = month_s.parse::<u32>() else {
            continue;
        };
        if (2020..=9999).contains(&year) && month <= 12 {
            return Some((year, month));
        }
    }
    None
}

/// Detect the `(year, month)` version (e.g. `(2026, 10)`) from a `tModLoader.dll` binary using a
/// bounded streaming scan (capped at 64 MiB, zero full-file allocation).
pub fn detect_tmodloader_dll_version(dll_path: &Path) -> Option<(u32, u32)> {
    const MAX_SCAN_BYTES: u64 = 64 * 1024 * 1024;
    const CHUNK_SIZE: usize = 64 * 1024;
    const OVERLAP: usize = 32;

    let meta = fs::symlink_metadata(dll_path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() == 0 {
        return None;
    }
    let mut file = File::open(dll_path).ok()?;
    let mut window = Vec::with_capacity(CHUNK_SIZE + OVERLAP);
    let mut chunk = [0u8; CHUNK_SIZE];
    let mut total_read = 0u64;

    while total_read < MAX_SCAN_BYTES {
        let n = file.read(&mut chunk).ok()?;
        if n == 0 {
            break;
        }
        total_read = total_read.saturating_add(u64::try_from(n).unwrap_or(0));
        if let Some(slice) = chunk.get(..n) {
            window.extend_from_slice(slice);
        }
        if let Some(ver) = parse_tmodloader_info_version_bytes(&window) {
            return Some(ver);
        }
        if window.len() > OVERLAP {
            let keep_from = window.len().saturating_sub(OVERLAP);
            window.drain(..keep_from);
        }
    }
    None
}

/// Validate a safe tModLoader internal mod name (`^[A-Za-z0-9_.-]{1,128}$`, no `..`, no leading `.`).
pub fn is_valid_mod_name(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 128
        || trimmed.starts_with('.')
        || trimmed.contains("..")
    {
        return false;
    }
    trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

/// Return `true` only if `url` matches
/// `https://github.com/tModLoader/tModLoader/releases/download/v<tag>/tModLoader.zip`.
pub fn is_allowed_tmodloader_github_url(url: &str) -> bool {
    if url.len() > 256 || !url.bytes().all(|b| b.is_ascii_graphic()) || url.contains('@') {
        return false;
    }
    let Some(rest) = url.strip_prefix(TMODLOADER_GITHUB_RELEASE_PREFIX) else {
        return false;
    };
    let Some(tag) = rest.strip_suffix("/tModLoader.zip") else {
        return false;
    };
    is_valid_release_tag_body(tag)
}

fn is_valid_release_tag_body(tag: &str) -> bool {
    if !(4..=32).contains(&tag.len()) || tag.contains("..") {
        return false;
    }
    let mut dot_count = 0usize;
    let mut prev_dot = true;
    for b in tag.bytes() {
        if b == b'.' {
            if prev_dot {
                return false;
            }
            dot_count = dot_count.saturating_add(1);
            prev_dot = true;
        } else if b.is_ascii_digit() {
            prev_dot = false;
        } else {
            return false;
        }
    }
    !prev_dot && (1..=4).contains(&dot_count)
}

/// Build and validate an official tModLoader GitHub Release URL from a release tag
/// (e.g. `"2025.06.3.0"` or `"v2025.06.3.0"`).
pub fn build_tmodloader_github_url(release_tag: &str) -> Result<String, TModLoaderError> {
    let trimmed = release_tag.trim();
    let clean = trimmed
        .strip_prefix('v')
        .or_else(|| trimmed.strip_prefix('V'))
        .unwrap_or(trimmed);
    if !is_valid_release_tag_body(clean) {
        return Err(TModLoaderError::InvalidReleaseTag(trimmed.to_owned()));
    }
    let url = format!("{TMODLOADER_GITHUB_RELEASE_PREFIX}{clean}/tModLoader.zip");
    if !is_allowed_tmodloader_github_url(&url) {
        return Err(TModLoaderError::DisallowedUrl);
    }
    Ok(url)
}

/// Parse the highest `Microsoft.NETCore.App` major version from `dotnet --list-runtimes` output.
pub fn parse_dotnet_major_versions(list_runtimes_output: &str) -> Option<u16> {
    let mut best: Option<u16> = None;
    for line in list_runtimes_output.lines().take(128) {
        let trimmed = line.trim();
        let Some(rest) = trimmed.strip_prefix("Microsoft.NETCore.App ") else {
            continue;
        };
        let version_token = rest.split_whitespace().next()?;
        let major_str = version_token.split('.').next()?;
        if let Ok(major) = major_str.parse::<u16>() {
            best = Some(best.map_or(major, |b| b.max(major)));
        }
    }
    best
}

/// Parse a major version number from a tModLoader bundled `dotnet/<version>` subdirectory name
/// (e.g. `"8.0.0"` -> `Some(8)`).
pub fn parse_dotnet_dir_major(dir_name: &str) -> Option<u16> {
    let first = dir_name.trim().split('.').next()?;
    let major: u16 = first.parse().ok()?;
    if major > 0 {
        Some(major)
    } else {
        None
    }
}

/// Inspect `<tmodloader_dir>/dotnet/` for tModLoader's bundled portable `.NET 8+` runtime.
pub fn detect_bundled_dotnet(tmodloader_dir: &Path) -> Option<(PathBuf, u16)> {
    let exe_name = if cfg!(windows) {
        "dotnet.exe"
    } else {
        "dotnet"
    };
    let dotnet_root = tmodloader_dir.join("dotnet");
    if !dotnet_root.is_dir() {
        return None;
    }

    // Modern tModLoader 1.4.4 places portable runtimes under `dotnet/<version>/dotnet.exe` (e.g. `dotnet/8.0.0/dotnet.exe`).
    let mut best: Option<(u16, String, PathBuf)> = None;
    if let Ok(entries) = fs::read_dir(&dotnet_root) {
        for entry in entries.flatten().take(32) {
            if !entry.file_type().is_ok_and(|ft| ft.is_dir()) {
                continue;
            }
            let dir_name = entry.file_name().to_string_lossy().into_owned();
            let Some(major) = parse_dotnet_dir_major(&dir_name) else {
                continue;
            };
            if major < TMODLOADER_REQUIRED_DOTNET_MAJOR {
                continue;
            }
            let candidate = entry.path().join(exe_name);
            let Ok(meta) = fs::symlink_metadata(&candidate) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.is_file() {
                continue;
            }
            let better = match &best {
                None => true,
                Some((b_maj, b_name, _)) => {
                    major > *b_maj || (major == *b_maj && dir_name > *b_name)
                }
            };
            if better {
                best = Some((major, dir_name, candidate));
            }
        }
    }
    if let Some((major, _, path)) = best {
        return Some((path, major));
    }

    // Fallback: flat `dotnet/dotnet.exe` layout.
    let flat = dotnet_root.join(exe_name);
    if let Ok(meta) = fs::symlink_metadata(&flat) {
        if !meta.file_type().is_symlink() && meta.is_file() {
            if let Some(major) = probe_dotnet_major(&flat) {
                if major >= TMODLOADER_REQUIRED_DOTNET_MAJOR {
                    return Some((flat, major));
                }
            }
        }
    }
    None
}

fn probe_dotnet_major(dotnet_exe: &Path) -> Option<u16> {
    let out = no_window_command(dotnet_exe)
        .arg("--list-runtimes")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    parse_dotnet_major_versions(&text)
}

/// Detect a host-installed `.NET 8+` runtime on `PATH` (`dotnet --list-runtimes`).
pub fn detect_system_dotnet() -> Option<(PathBuf, u16)> {
    let exe = PathBuf::from(if cfg!(windows) {
        "dotnet.exe"
    } else {
        "dotnet"
    });
    let major = probe_dotnet_major(&exe)?;
    if major >= TMODLOADER_REQUIRED_DOTNET_MAJOR {
        Some((exe, major))
    } else {
        None
    }
}

fn read_bounded_utf8(path: &Path, limit: usize) -> Result<String, TModLoaderError> {
    let meta = fs::symlink_metadata(path).map_err(|e| TModLoaderError::Io(e.to_string()))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(TModLoaderError::InvalidMod(
            "expected a regular non-symlink file".to_owned(),
        ));
    }
    let mut file = File::open(path).map_err(|e| TModLoaderError::Io(e.to_string()))?;
    let mut buf = Vec::new();
    let mut limited = (&mut file).take((limit as u64).saturating_add(1));
    limited
        .read_to_end(&mut buf)
        .map_err(|e| TModLoaderError::Io(e.to_string()))?;
    if buf.len() > limit {
        return Err(TModLoaderError::TooLarge {
            limit: u64::try_from(limit).unwrap_or(u64::MAX),
        });
    }
    String::from_utf8(buf).map_err(|e| TModLoaderError::Io(format!("non-UTF-8 file: {e}")))
}

fn discover_steam_library_roots() -> Vec<PathBuf> {
    let mut roots = vec![
        PathBuf::from(r"C:\Program Files (x86)\Steam"),
        PathBuf::from(r"C:\Program Files\Steam"),
    ];
    let mut extra = Vec::new();
    for root in &roots {
        let vdf = root.join("steamapps").join("libraryfolders.vdf");
        if let Ok(text) = read_bounded_utf8(&vdf, MAX_MOD_META_BYTES) {
            for lib in parse_steam_library_paths(&text) {
                if !roots.contains(&lib) && !extra.contains(&lib) {
                    extra.push(lib);
                }
            }
        }
    }
    roots.extend(extra);
    roots
}

/// Read-only scan of Steam libraries for existing `tModLoader` installations (`ADR-026`, zero elevation).
pub fn detect_local_tmodloader_installs() -> Vec<TModLoaderDetectedInstall> {
    let system_dotnet = detect_system_dotnet();
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();

    for root in discover_steam_library_roots() {
        let dir = root.join("steamapps").join("common").join("tModLoader");
        let dll = dir.join("tModLoader.dll");
        let Ok(meta) = fs::symlink_metadata(&dll) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            continue;
        }
        let clean_dir = format_terraria_config_path(&dir);
        if !seen.insert(clean_dir.to_ascii_lowercase()) {
            continue;
        }
        let resolved_dotnet = detect_bundled_dotnet(&dir).or_else(|| system_dotnet.clone());
        let (dotnet_path, dotnet_major) = match resolved_dotnet {
            Some((p, m)) => (Some(format_terraria_config_path(&p)), Some(m)),
            None => (None, None),
        };
        let tmodloader_version =
            detect_tmodloader_dll_version(&dll).map(|(y, m)| format!("{y}.{m}"));
        out.push(TModLoaderDetectedInstall {
            install_dir: clean_dir,
            dll_path: format_terraria_config_path(&dll),
            dotnet_path,
            dotnet_major,
            tmodloader_version,
            source_label: "Steam tModLoader".to_owned(),
        });
    }
    out
}

/// Validate a tModLoader installation directory (either a read-only Steam/local install or an
/// extracted `servers/<slug>/bin/` folder) and resolve its `.NET 8+` host executable.
///
/// Accepts either the tModLoader root directory or a direct path to `tModLoader.dll`.
pub fn validate_tmodloader_install_dir(
    dir_or_dll: &Path,
) -> Result<TModLoaderValidatedInstall, TModLoaderError> {
    let dir = if dir_or_dll
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.eq_ignore_ascii_case("tModLoader.dll"))
    {
        dir_or_dll
            .parent()
            .ok_or_else(|| {
                TModLoaderError::InvalidInstall("tModLoader.dll has no parent directory".to_owned())
            })?
            .to_path_buf()
    } else {
        dir_or_dll.to_path_buf()
    };

    let dir_meta = fs::symlink_metadata(&dir).map_err(|e| {
        TModLoaderError::InvalidInstall(format!("cannot inspect tModLoader directory: {e}"))
    })?;
    if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
        return Err(TModLoaderError::InvalidInstall(
            "tModLoader install path must be a regular directory (symlinks rejected)".to_owned(),
        ));
    }

    let dll_path = dir.join("tModLoader.dll");
    let dll_meta = fs::symlink_metadata(&dll_path).map_err(|_| {
        TModLoaderError::InvalidInstall(
            "tModLoader.dll was not found in the selected directory".to_owned(),
        )
    })?;
    if dll_meta.file_type().is_symlink() || !dll_meta.is_file() || dll_meta.len() == 0 {
        return Err(TModLoaderError::InvalidInstall(
            "tModLoader.dll must be a non-empty regular file (symlinks rejected)".to_owned(),
        ));
    }

    let resolved_dotnet = detect_bundled_dotnet(&dir)
        .or_else(|| {
            // If launching from an extracted GitHub ZIP (`servers/<slug>/bin/`), also reuse a
            // portable .NET 8+ runtime from a local Steam tModLoader install if present.
            detect_local_tmodloader_installs()
                .into_iter()
                .find_map(|inst| {
                    let major = inst.dotnet_major?;
                    let path = inst.dotnet_path?;
                    if major >= TMODLOADER_REQUIRED_DOTNET_MAJOR {
                        Some((PathBuf::from(path), major))
                    } else {
                        None
                    }
                })
        })
        .or_else(detect_system_dotnet);

    let Some((dotnet_path, dotnet_major)) = resolved_dotnet else {
        return Err(TModLoaderError::DotNetRuntimeMissing(
            "install .NET 8 Runtime or launch tModLoader once in Steam so its bundled dotnet/ runtime is initialized"
                .to_owned(),
        ));
    };

    Ok(TModLoaderValidatedInstall {
        install_dir: PathBuf::from(format_terraria_config_path(&dir)),
        dll_path: PathBuf::from(format_terraria_config_path(&dll_path)),
        dotnet_path: PathBuf::from(format_terraria_config_path(&dotnet_path)),
        dotnet_major,
    })
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn parse_sha256_hex(hex: &str) -> Result<[u8; 32], TModLoaderError> {
    let trimmed = hex.trim();
    if trimmed.len() != 64 {
        return Err(TModLoaderError::MalformedSha256);
    }
    let (pairs, rem) = trimmed.as_bytes().as_chunks::<2>();
    if !rem.is_empty() {
        return Err(TModLoaderError::MalformedSha256);
    }
    let mut out = [0u8; 32];
    for (idx, pair) in pairs.iter().enumerate() {
        let hi = pair.first().copied().and_then(hex_nibble);
        let lo = pair.last().copied().and_then(hex_nibble);
        match (hi, lo, out.get_mut(idx)) {
            (Some(h), Some(l), Some(slot)) => *slot = (h << 4) | l,
            _ => return Err(TModLoaderError::MalformedSha256),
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

/// Validate every archive entry path from `tar -tf` against zip-slip/traversal/bounds and verify
/// that `tModLoader.dll` is present (`ADR-026`, `SRV-002`).
pub fn validate_tmodloader_zip_entries(entries: &[String]) -> Result<Vec<String>, TModLoaderError> {
    if entries.is_empty() {
        return Err(TModLoaderError::UnsafeArchive(
            "archive is empty".to_owned(),
        ));
    }
    if entries.len() > MAX_TMODLOADER_ZIP_ENTRIES {
        return Err(TModLoaderError::UnsafeArchive(format!(
            "archive contains {} entries, over limit of {MAX_TMODLOADER_ZIP_ENTRIES}",
            entries.len()
        )));
    }

    let mut files = Vec::new();
    let mut found_dll = false;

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
            return Err(TModLoaderError::UnsafeArchive(format!(
                "disallowed path syntax in archive entry: {entry:?}"
            )));
        }
        let segments: Vec<&str> = entry.split('/').filter(|s| !s.is_empty()).collect();
        if segments.iter().any(|&seg| seg == ".." || seg == ".") {
            return Err(TModLoaderError::UnsafeArchive(format!(
                "path traversal segment in archive entry: {entry:?}"
            )));
        }
        if entry.ends_with('/') {
            continue;
        }
        if segments.len() > 10 {
            return Err(TModLoaderError::UnsafeArchive(format!(
                "archive entry exceeds max directory depth: {entry:?}"
            )));
        }
        if let Some(&last) = segments.last() {
            if last.eq_ignore_ascii_case("tModLoader.dll") && segments.len() == 1 {
                found_dll = true;
            }
        }
        // Skip default serverconfig.txt / batch/shell scripts so GTT's hardened config and launch
        // flags are always authoritative.
        let lower = entry.to_ascii_lowercase();
        if lower == "serverconfig.txt"
            || lower.ends_with(".bat")
            || lower.ends_with(".sh")
            || lower.starts_with("launchutils/")
        {
            continue;
        }
        files.push(entry.to_owned());
    }

    if !found_dll {
        return Err(TModLoaderError::UnsafeArchive(
            "archive did not contain root-level tModLoader.dll".to_owned(),
        ));
    }

    Ok(files)
}

/// Verify `part_zip_path` in constant time against `expected_sha256`, validate its archive entry
/// table against zip-slip via `tar -tf`, extract safe runtime files into `dest_bin_dir`, and
/// unconditionally remove `part_zip_path` (`ADR-026`, `SRV-002`, `SRV-010`).
pub fn verify_and_extract_tmodloader_zip(
    part_zip_path: &Path,
    dest_bin_dir: &Path,
    expected_sha256: &str,
) -> Result<TModLoaderExtractedRuntime, TModLoaderError> {
    let expected_bytes = parse_sha256_hex(expected_sha256)?;
    let expected_hex = to_hex(&expected_bytes);

    let result = (|| -> Result<TModLoaderExtractedRuntime, TModLoaderError> {
        let (actual_hex, _) = compute_file_sha256(part_zip_path, MAX_TMODLOADER_ZIP_BYTES)
            .map_err(|e| TModLoaderError::Io(e.to_string()))?;
        let actual_bytes = parse_sha256_hex(&actual_hex)?;
        let mut diff = 0u8;
        for (a, b) in actual_bytes.iter().zip(expected_bytes.iter()) {
            diff |= a ^ b;
        }
        if diff != 0 {
            return Err(TModLoaderError::DigestMismatch {
                expected: expected_hex.clone(),
                actual: actual_hex,
            });
        }

        let list_out = no_window_command("tar")
            .arg("-tf")
            .arg(part_zip_path)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .map_err(|e| TModLoaderError::Io(format!("failed to execute tar -tf: {e}")))?;
        if !list_out.status.success() {
            return Err(TModLoaderError::UnsafeArchive(
                "archive listing via tar -tf failed".to_owned(),
            ));
        }
        if list_out.stdout.len() > MAX_TMODLOADER_TAR_LIST_BYTES {
            return Err(TModLoaderError::UnsafeArchive(
                "archive listing exceeded 512 KiB bound".to_owned(),
            ));
        }
        let entries: Vec<String> = String::from_utf8_lossy(&list_out.stdout)
            .lines()
            .map(|l| l.trim().to_owned())
            .filter(|l| !l.is_empty())
            .collect();
        let selected = validate_tmodloader_zip_entries(&entries)?;

        let staging_dir = dest_bin_dir
            .parent()
            .unwrap_or(dest_bin_dir)
            .join(".tmodloader-extract-staging");
        if staging_dir.exists() {
            let _ = fs::remove_dir_all(&staging_dir);
        }
        fs::create_dir_all(&staging_dir).map_err(|e| TModLoaderError::Io(e.to_string()))?;

        let extract_res = (|| -> Result<TModLoaderExtractedRuntime, TModLoaderError> {
            let out = no_window_command("tar")
                .arg("-xf")
                .arg(part_zip_path)
                .arg("-C")
                .arg(&staging_dir)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .output()
                .map_err(|e| TModLoaderError::Io(format!("failed to execute tar -xf: {e}")))?;
            if !out.status.success() {
                return Err(TModLoaderError::UnsafeArchive(
                    "archive extraction via tar -xf failed".to_owned(),
                ));
            }

            fs::create_dir_all(dest_bin_dir).map_err(|e| TModLoaderError::Io(e.to_string()))?;
            let mut installed = 0usize;
            for entry in &selected {
                let src = staging_dir.join(entry);
                let meta = fs::symlink_metadata(&src).map_err(|e| {
                    TModLoaderError::UnsafeArchive(format!("missing extracted file '{entry}': {e}"))
                })?;
                if meta.file_type().is_symlink() || !meta.is_file() {
                    return Err(TModLoaderError::UnsafeArchive(
                        "extracted entry was a symlink or non-file".to_owned(),
                    ));
                }
                let dst = dest_bin_dir.join(entry);
                if let Some(parent) = dst.parent() {
                    fs::create_dir_all(parent).map_err(|e| TModLoaderError::Io(e.to_string()))?;
                }
                fs::copy(&src, &dst).map_err(|e| TModLoaderError::Io(e.to_string()))?;
                installed = installed.saturating_add(1);
            }

            let dll_path = dest_bin_dir.join("tModLoader.dll");
            if !dll_path.is_file() {
                return Err(TModLoaderError::UnsafeArchive(
                    "tModLoader.dll missing after extraction".to_owned(),
                ));
            }
            Ok(TModLoaderExtractedRuntime {
                dll_path,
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

/// Read validated mod internal names from `<mods_dir>/enabled.json` (returns empty vec if absent).
pub fn read_enabled_mods(mods_dir: &Path) -> Result<Vec<String>, TModLoaderError> {
    let path = mods_dir.join("enabled.json");
    if !path.exists() {
        return Ok(Vec::new());
    }
    let text = read_bounded_utf8(&path, MAX_MOD_META_BYTES)?;
    let raw: Vec<String> = serde_json::from_str(&text)
        .map_err(|e| TModLoaderError::InvalidMod(format!("invalid enabled.json: {e}")))?;
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for item in raw.into_iter().take(MAX_MODS_PER_SERVER) {
        let trimmed = item.trim();
        if is_valid_mod_name(trimmed) && seen.insert(trimmed.to_ascii_lowercase()) {
            out.push(trimmed.to_owned());
        }
    }
    Ok(out)
}

/// Atomically write validated mod names into `<mods_dir>/enabled.json`.
pub fn write_enabled_mods(mods_dir: &Path, enabled: &[String]) -> Result<(), TModLoaderError> {
    fs::create_dir_all(mods_dir).map_err(|e| TModLoaderError::Io(e.to_string()))?;
    let mut clean = Vec::new();
    let mut seen = BTreeSet::new();
    for name in enabled {
        let trimmed = name.trim();
        if !is_valid_mod_name(trimmed) {
            return Err(TModLoaderError::InvalidMod(format!(
                "invalid mod name '{trimmed}'"
            )));
        }
        if clean.len() >= MAX_MODS_PER_SERVER {
            return Err(TModLoaderError::InvalidMod(format!(
                "cannot enable more than {MAX_MODS_PER_SERVER} mods per server"
            )));
        }
        if seen.insert(trimmed.to_ascii_lowercase()) {
            clean.push(trimmed.to_owned());
        }
    }
    let bytes = serde_json::to_vec_pretty(&clean)
        .map_err(|e| TModLoaderError::Io(format!("failed serializing enabled.json: {e}")))?;
    let target = mods_dir.join("enabled.json");
    if let Ok(meta) = fs::symlink_metadata(&target) {
        if meta.file_type().is_symlink() {
            return Err(TModLoaderError::InvalidMod(
                "refusing to overwrite symlinked enabled.json".to_owned(),
            ));
        }
    }
    let tmp = mods_dir.join(".enabled.json.gtt.tmp");
    fs::write(&tmp, &bytes).map_err(|e| TModLoaderError::Io(e.to_string()))?;
    let _ = fs::remove_file(&target);
    if let Err(e) = fs::rename(&tmp, &target) {
        let _ = fs::remove_file(&tmp);
        return Err(TModLoaderError::Io(format!(
            "failed moving enabled.json into place: {e}"
        )));
    }
    Ok(())
}

/// List all `.tmod` files inside `mods_dir` alongside their `enabled.json` status and any
/// enabled mod names missing a `.tmod` file.
pub fn list_installed_mods(mods_dir: &Path) -> Result<TModLoaderServerModsStatus, TModLoaderError> {
    let enabled_list = read_enabled_mods(mods_dir)?;
    let enabled_lower: BTreeSet<String> = enabled_list
        .iter()
        .map(|s| s.to_ascii_lowercase())
        .collect();

    let mut installed = Vec::new();
    let mut installed_lower = BTreeSet::new();

    if mods_dir.is_dir() {
        let entries = fs::read_dir(mods_dir).map_err(|e| TModLoaderError::Io(e.to_string()))?;
        for entry in entries
            .flatten()
            .take(MAX_MODS_PER_SERVER.saturating_mul(2))
        {
            if installed.len() >= MAX_MODS_PER_SERVER {
                break;
            }
            let path = entry.path();
            let is_tmod = path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("tmod"));
            if !is_tmod {
                continue;
            }
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.is_file() {
                continue;
            }
            let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            if !is_valid_mod_name(stem) {
                continue;
            }
            let file_name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("")
                .to_owned();
            let lower = stem.to_ascii_lowercase();
            installed_lower.insert(lower.clone());
            let hdr = read_tmod_header(&path);
            installed.push(TModLoaderInstalledMod {
                mod_name: stem.to_owned(),
                file_name,
                size_bytes: meta.len(),
                mod_version: hdr.as_ref().map(|h| h.mod_version.clone()),
                built_tml_version: hdr.as_ref().map(|h| h.built_tml_version.clone()),
                enabled: enabled_lower.contains(&lower),
            });
        }
    }

    installed.sort_by_key(|a| a.mod_name.to_ascii_lowercase());

    let missing_enabled = enabled_list
        .into_iter()
        .filter(|name| !installed_lower.contains(&name.to_ascii_lowercase()))
        .collect();

    Ok(TModLoaderServerModsStatus {
        installed,
        missing_enabled,
    })
}

/// Enable or disable a mod inside `mods_dir/enabled.json`.
pub fn set_mod_enabled(
    mods_dir: &Path,
    mod_name: &str,
    enabled: bool,
) -> Result<TModLoaderServerModsStatus, TModLoaderError> {
    let clean = mod_name.trim();
    if !is_valid_mod_name(clean) {
        return Err(TModLoaderError::InvalidMod(format!(
            "invalid mod name '{clean}'"
        )));
    }
    let mut current = read_enabled_mods(mods_dir)?;
    current.retain(|m| !m.eq_ignore_ascii_case(clean));
    if enabled {
        current.push(clean.to_owned());
    }
    write_enabled_mods(mods_dir, &current)?;
    list_installed_mods(mods_dir)
}

/// Remove a `.tmod` file from `mods_dir` and remove it from `enabled.json`.
pub fn remove_installed_mod(
    mods_dir: &Path,
    mod_name: &str,
) -> Result<TModLoaderServerModsStatus, TModLoaderError> {
    let clean = mod_name.trim();
    if !is_valid_mod_name(clean) {
        return Err(TModLoaderError::InvalidMod(format!(
            "invalid mod name '{clean}'"
        )));
    }
    if mods_dir.is_dir() {
        let entries = fs::read_dir(mods_dir).map_err(|e| TModLoaderError::Io(e.to_string()))?;
        for entry in entries
            .flatten()
            .take(MAX_MODS_PER_SERVER.saturating_mul(2))
        {
            let path = entry.path();
            let is_match = path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("tmod"))
                && path
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .is_some_and(|s| s.eq_ignore_ascii_case(clean));
            if is_match {
                let meta =
                    fs::symlink_metadata(&path).map_err(|e| TModLoaderError::Io(e.to_string()))?;
                if !meta.file_type().is_symlink() && meta.is_file() {
                    fs::remove_file(&path).map_err(|e| TModLoaderError::Io(e.to_string()))?;
                }
            }
        }
    }
    let mut current = read_enabled_mods(mods_dir)?;
    current.retain(|m| !m.eq_ignore_ascii_case(clean));
    write_enabled_mods(mods_dir, &current)?;
    list_installed_mods(mods_dir)
}

fn validate_regular_tmod_file(path: &Path) -> Result<(String, fs::Metadata), TModLoaderError> {
    let is_tmod = path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("tmod"));
    if !is_tmod {
        return Err(TModLoaderError::InvalidMod(
            "selected file must end with .tmod".to_owned(),
        ));
    }
    let meta = fs::symlink_metadata(path)
        .map_err(|e| TModLoaderError::InvalidMod(format!("mod file not accessible: {e}")))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(TModLoaderError::InvalidMod(
            "mod file must be a regular non-symlink .tmod file".to_owned(),
        ));
    }
    if meta.len() == 0 {
        return Err(TModLoaderError::InvalidMod(
            "mod file is empty (0 bytes)".to_owned(),
        ));
    }
    if meta.len() > MAX_TMOD_FILE_BYTES {
        return Err(TModLoaderError::TooLarge {
            limit: MAX_TMOD_FILE_BYTES,
        });
    }
    let stem = path
        .file_stem()
        .and_then(|s| s.to_str())
        .ok_or_else(|| TModLoaderError::InvalidMod("invalid .tmod filename".to_owned()))?;
    if !is_valid_mod_name(stem) {
        return Err(TModLoaderError::InvalidMod(format!(
            "mod filename stem '{stem}' contains unsafe characters"
        )));
    }
    Ok((stem.to_owned(), meta))
}

/// Copy a host-selected `.tmod` file into the server's confined `mods/` folder and optionally
/// enable it in `enabled.json` (`SRV-010`, `ADR-026`).
pub fn import_tmod_file(
    source_tmod: &Path,
    mods_dir: &Path,
    enable: bool,
) -> Result<TModLoaderInstalledMod, TModLoaderError> {
    let (mod_name, meta) = validate_regular_tmod_file(source_tmod)?;
    let existing = list_installed_mods(mods_dir)?;
    let already_present = existing
        .installed
        .iter()
        .any(|m| m.mod_name.eq_ignore_ascii_case(&mod_name));
    if !already_present && existing.installed.len() >= MAX_MODS_PER_SERVER {
        return Err(TModLoaderError::InvalidMod(format!(
            "maximum of {MAX_MODS_PER_SERVER} mods per server reached"
        )));
    }

    fs::create_dir_all(mods_dir).map_err(|e| TModLoaderError::Io(e.to_string()))?;
    let file_name = format!("{mod_name}.tmod");
    let dest = mods_dir.join(&file_name);
    if let Ok(dst_meta) = fs::symlink_metadata(&dest) {
        if dst_meta.file_type().is_symlink() {
            return Err(TModLoaderError::InvalidMod(
                "refusing to overwrite symlinked .tmod file".to_owned(),
            ));
        }
    }
    fs::copy(source_tmod, &dest).map_err(|e| TModLoaderError::Io(e.to_string()))?;

    let mut enabled_mods = read_enabled_mods(mods_dir)?;
    if enable
        && !enabled_mods
            .iter()
            .any(|m| m.eq_ignore_ascii_case(&mod_name))
    {
        enabled_mods.push(mod_name.clone());
        write_enabled_mods(mods_dir, &enabled_mods)?;
    }

    let is_enabled = enabled_mods
        .iter()
        .any(|m| m.eq_ignore_ascii_case(&mod_name));
    let hdr = read_tmod_header(&dest);

    Ok(TModLoaderInstalledMod {
        mod_name,
        file_name,
        size_bytes: meta.len(),
        mod_version: hdr.as_ref().map(|h| h.mod_version.clone()),
        built_tml_version: hdr.as_ref().map(|h| h.built_tml_version.clone()),
        enabled: is_enabled,
    })
}

fn parse_install_txt(path: &Path) -> Vec<String> {
    let Ok(text) = read_bounded_utf8(path, MAX_MOD_META_BYTES) else {
        return Vec::new();
    };
    let mut ids = Vec::new();
    let mut seen = BTreeSet::new();
    for line in text.lines().take(MAX_MODS_PER_SERVER) {
        let trimmed = line.trim();
        if !trimmed.is_empty()
            && trimmed.len() <= 20
            && trimmed.bytes().all(|b| b.is_ascii_digit())
            && seen.insert(trimmed.to_owned())
        {
            ids.push(trimmed.to_owned());
        }
    }
    ids
}

fn read_pack_enabled_and_install(pack_dir: &Path) -> Option<(Vec<String>, Vec<String>)> {
    // tModLoader 1.4.4 saves ModPacks as `<PackName>/Mods/enabled.json` + `<PackName>/Mods/install.txt`;
    // older/exported packs may place them directly in `<PackName>/enabled.json`.
    let nested_mods = pack_dir.join("Mods");
    let enabled_path = if nested_mods.join("enabled.json").is_file() {
        nested_mods.join("enabled.json")
    } else if pack_dir.join("enabled.json").is_file() {
        pack_dir.join("enabled.json")
    } else {
        return None;
    };
    let text = read_bounded_utf8(&enabled_path, MAX_MOD_META_BYTES).ok()?;
    let raw: Vec<String> = serde_json::from_str(&text).ok()?;
    let mut enabled = Vec::new();
    let mut seen = BTreeSet::new();
    for item in raw.into_iter().take(MAX_MODS_PER_SERVER) {
        let t = item.trim();
        if is_valid_mod_name(t) && seen.insert(t.to_ascii_lowercase()) {
            enabled.push(t.to_owned());
        }
    }
    let install_path = if nested_mods.join("install.txt").is_file() {
        nested_mods.join("install.txt")
    } else {
        pack_dir.join("install.txt")
    };
    let workshop_ids = parse_install_txt(&install_path);
    Some((enabled, workshop_ids))
}

/// Scan the given `(source_label, ModPacks_dir)` pairs for saved tModLoader ModPacks.
pub fn detect_tmodloader_modpacks_in_dirs(
    dirs: &[(&str, PathBuf)],
) -> Vec<TModLoaderDetectedModPack> {
    let mut found = Vec::new();
    let mut seen = BTreeSet::new();

    for (label, dir) in dirs {
        let Ok(entries) = fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.flatten().take(128) {
            if found.len() >= MAX_DETECTED_MODPACKS {
                break;
            }
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.is_dir() {
                continue;
            }
            let Some((enabled_mods, workshop_ids)) = read_pack_enabled_and_install(&path) else {
                continue;
            };
            let clean_dir = format_terraria_config_path(&path);
            if !seen.insert(clean_dir.to_ascii_lowercase()) {
                continue;
            }
            let name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("ModPack")
                .chars()
                .filter(|c| !c.is_control())
                .take(64)
                .collect();
            let has_mod_configs =
                path.join("ModConfigs").is_dir() || path.join("Mods").join("ModConfigs").is_dir();
            found.push(TModLoaderDetectedModPack {
                name,
                pack_dir: clean_dir,
                enabled_mods,
                workshop_ids,
                has_mod_configs,
                source_label: (*label).to_owned(),
            });
        }
    }
    found.sort_by_key(|a| a.name.to_ascii_lowercase());
    found
}

fn tmodloader_documents_roots() -> Vec<(&'static str, PathBuf)> {
    let mut roots = Vec::new();
    if let Ok(profile) = std::env::var("USERPROFILE") {
        let base = PathBuf::from(&profile);
        roots.push((
            "tModLoader Saves",
            base.join("Documents")
                .join("My Games")
                .join("Terraria")
                .join("tModLoader"),
        ));
        roots.push((
            "OneDrive tModLoader Saves",
            base.join("OneDrive")
                .join("Documents")
                .join("My Games")
                .join("Terraria")
                .join("tModLoader"),
        ));
    }
    if let Ok(onedrive) = std::env::var("OneDrive") {
        roots.push((
            "OneDrive tModLoader Saves",
            PathBuf::from(onedrive)
                .join("Documents")
                .join("My Games")
                .join("Terraria")
                .join("tModLoader"),
        ));
    }
    roots
}

/// Auto-detect saved tModLoader ModPacks under standard Windows `My Games\Terraria\tModLoader\ModPacks`
/// and OneDrive equivalents.
pub fn detect_local_tmodloader_modpacks() -> Vec<TModLoaderDetectedModPack> {
    let dirs: Vec<(&str, PathBuf)> = tmodloader_documents_roots()
        .into_iter()
        .map(|(label, root)| (label, root.join("ModPacks")))
        .collect();
    detect_tmodloader_modpacks_in_dirs(&dirs)
}

/// Scan local `Mods/` directories and Steam Workshop `1281930` directories for `.tmod` files,
/// filtering out preview sentinel folders (`9999.0` / `.NET 10`) and sorting `YYYY.M` folders
/// numerically descending.
pub fn detect_tmodloader_mods_in_dirs(
    local_dirs: &[(&str, PathBuf)],
    workshop_roots: &[(&str, PathBuf)],
) -> Vec<TModLoaderDetectedMod> {
    detect_tmodloader_mods_in_dirs_for_version(local_dirs, workshop_roots, None)
}

/// Scan local `Mods/` directories and Steam Workshop `1281930` directories for `.tmod` files
/// compatible with `max_tml_version` (`(year, month)`).
///
/// Matches tModLoader's own `ModOrganizer` selection: parses each Workshop version folder as
/// numeric `(year, month)`, excludes folders newer than `max_tml_version` (or sentinel preview
/// folders `year >= 9000` such as `9999.0` when `max_tml_version` is `None`), and picks the
/// highest compatible `(year, month)` numerically (so `2026.10 > 2026.9` and `2024.12 > 2024.5`).
pub fn detect_tmodloader_mods_in_dirs_for_version(
    local_dirs: &[(&str, PathBuf)],
    workshop_roots: &[(&str, PathBuf)],
    max_tml_version: Option<(u32, u32)>,
) -> Vec<TModLoaderDetectedMod> {
    let mut found = Vec::new();
    let mut seen_paths = BTreeSet::new();

    // 1. Direct local `.tmod` files (`Documents\My Games\Terraria\tModLoader\Mods`).
    for (label, dir) in local_dirs {
        let Ok(entries) = fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.flatten().take(256) {
            if found.len() >= MAX_DETECTED_MODS {
                break;
            }
            let path = entry.path();
            let Ok((mod_name, meta)) = validate_regular_tmod_file(&path) else {
                continue;
            };
            let clean = format_terraria_config_path(&path);
            if !seen_paths.insert(clean.to_ascii_lowercase()) {
                continue;
            }
            let file_name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("")
                .to_owned();
            let hdr = read_tmod_header(&path);
            if let Some(built) = hdr
                .as_ref()
                .and_then(|h| parse_tml_year_month(&h.built_tml_version))
            {
                if !is_tml_version_compatible(built, max_tml_version) {
                    continue;
                }
            }
            found.push(TModLoaderDetectedMod {
                mod_name,
                file_name,
                tmod_path: clean,
                size_bytes: meta.len(),
                workshop_id: None,
                workshop_version: None,
                mod_version: hdr.as_ref().map(|h| h.mod_version.clone()),
                built_tml_version: hdr.as_ref().map(|h| h.built_tml_version.clone()),
                source_label: (*label).to_owned(),
            });
        }
    }

    // 2. Steam Workshop `steamapps/workshop/content/1281930/<workshop_id>/<YYYY.M>/*.tmod`.
    for (label, ws_root) in workshop_roots {
        let Ok(item_entries) = fs::read_dir(ws_root) else {
            continue;
        };
        for item_entry in item_entries.flatten().take(512) {
            if found.len() >= MAX_DETECTED_MODS {
                break;
            }
            let item_dir = item_entry.path();
            let Ok(item_meta) = fs::symlink_metadata(&item_dir) else {
                continue;
            };
            if item_meta.file_type().is_symlink() || !item_meta.is_dir() {
                continue;
            }
            let Some(ws_id) = item_dir.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if !ws_id.bytes().all(|b| b.is_ascii_digit()) {
                continue;
            }

            // Pick the numerically highest compatible `(year, month)` subdir containing a `.tmod`
            // file (`(2026, 10) > (2026, 9)`), skipping future/preview folders like `9999.0`.
            let mut version_dirs: Vec<((u32, u32), String, PathBuf)> = Vec::new();
            let mut direct_tmods: Vec<PathBuf> = Vec::new();
            if let Ok(sub_entries) = fs::read_dir(&item_dir) {
                for sub in sub_entries.flatten().take(64) {
                    let sp = sub.path();
                    let Ok(sm) = fs::symlink_metadata(&sp) else {
                        continue;
                    };
                    if sm.file_type().is_symlink() {
                        continue;
                    }
                    if sm.is_dir() {
                        let name = sub.file_name().to_string_lossy().into_owned();
                        if let Some((y, m)) = parse_workshop_version_dir(&name) {
                            if is_tml_version_compatible((y, m), max_tml_version) {
                                version_dirs.push(((y, m), name, sp));
                            }
                        }
                    } else if sm.is_file()
                        && sp
                            .extension()
                            .and_then(|e| e.to_str())
                            .is_some_and(|e| e.eq_ignore_ascii_case("tmod"))
                    {
                        direct_tmods.push(sp);
                    }
                }
            }
            version_dirs.sort_by_key(|a| std::cmp::Reverse(a.0));

            let mut picked_files = Vec::new();
            let mut picked_ver: Option<String> = None;
            for (_, vname, vdir) in &version_dirs {
                if let Ok(vfiles) = fs::read_dir(vdir) {
                    for vf in vfiles.flatten().take(16) {
                        let vp = vf.path();
                        if vp
                            .extension()
                            .and_then(|e| e.to_str())
                            .is_some_and(|e| e.eq_ignore_ascii_case("tmod"))
                        {
                            picked_files.push(vp);
                        }
                    }
                }
                if !picked_files.is_empty() {
                    picked_ver = Some(vname.clone());
                    break;
                }
            }
            if picked_files.is_empty() {
                picked_files = direct_tmods;
            }

            for tmod_path in picked_files {
                if found.len() >= MAX_DETECTED_MODS {
                    break;
                }
                let Ok((mod_name, meta)) = validate_regular_tmod_file(&tmod_path) else {
                    continue;
                };
                let clean = format_terraria_config_path(&tmod_path);
                if !seen_paths.insert(clean.to_ascii_lowercase()) {
                    continue;
                }
                let file_name = tmod_path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("")
                    .to_owned();
                let hdr = read_tmod_header(&tmod_path);
                if let Some(built) = hdr
                    .as_ref()
                    .and_then(|h| parse_tml_year_month(&h.built_tml_version))
                {
                    if !is_tml_version_compatible(built, max_tml_version) {
                        continue;
                    }
                }
                found.push(TModLoaderDetectedMod {
                    mod_name,
                    file_name,
                    tmod_path: clean,
                    size_bytes: meta.len(),
                    workshop_id: Some(ws_id.to_owned()),
                    workshop_version: picked_ver.clone(),
                    mod_version: hdr.as_ref().map(|h| h.mod_version.clone()),
                    built_tml_version: hdr.as_ref().map(|h| h.built_tml_version.clone()),
                    source_label: (*label).to_owned(),
                });
            }
        }
    }

    found.sort_by_key(|a| a.mod_name.to_ascii_lowercase());
    found
}

/// Auto-detect local `Documents\My Games\Terraria\tModLoader\Mods` and Steam Workshop (`1281930`)
/// `.tmod` files on the host PC, filtering Workshop versions against `max_tml_version` if known
/// (or automatically probing the local Steam `tModLoader.dll` version when `None`).
pub fn detect_local_tmodloader_mods_for_version(
    max_tml_version: Option<(u32, u32)>,
) -> Vec<TModLoaderDetectedMod> {
    let effective_ver = max_tml_version.or_else(|| {
        detect_local_tmodloader_installs()
            .into_iter()
            .find_map(|inst| detect_tmodloader_dll_version(Path::new(&inst.dll_path)))
    });
    let local_dirs: Vec<(&str, PathBuf)> = tmodloader_documents_roots()
        .into_iter()
        .map(|(label, root)| (label, root.join("Mods")))
        .collect();
    let workshop_roots: Vec<(&str, PathBuf)> = discover_steam_library_roots()
        .into_iter()
        .map(|root| {
            (
                "Steam Workshop",
                root.join("steamapps")
                    .join("workshop")
                    .join("content")
                    .join(TMODLOADER_STEAM_APP_ID),
            )
        })
        .collect();
    detect_tmodloader_mods_in_dirs_for_version(&local_dirs, &workshop_roots, effective_ver)
}

/// Auto-detect local `Documents\My Games\Terraria\tModLoader\Mods` and Steam Workshop (`1281930`)
/// `.tmod` files compatible with the locally installed Steam tModLoader version.
pub fn detect_local_tmodloader_mods() -> Vec<TModLoaderDetectedMod> {
    detect_local_tmodloader_mods_for_version(None)
}

/// Refresh every `.tmod` currently staged in `mods_dir` from the newest compatible build in
/// `available_mods` (replacing incompatible/outdated copies such as `9999.0` or older Workshop
/// versions), and optionally re-enable all staged mods in `enabled.json`.
///
/// When `verify_hashes` is `true`, performs full SHA-256 comparison even when size and header
/// metadata match (used by manual **Resync Compatible Builds**). When `verify_hashes` is `false`,
/// uses fast size + `.tmod` header version + mtime comparison (suitable for automatic sync on
/// every server start without hashing hundreds of MiB of unchanged music mods).
pub fn refresh_installed_mods_from_sources_with_mode(
    mods_dir: &Path,
    available_mods: &[TModLoaderDetectedMod],
    target_version: Option<(u32, u32)>,
    reenable_disabled: bool,
    verify_hashes: bool,
) -> Result<TModLoaderModsRefreshResult, TModLoaderError> {
    let current = list_installed_mods(mods_dir)?;
    let mut by_name: BTreeMap<String, &TModLoaderDetectedMod> = BTreeMap::new();
    for m in available_mods {
        let key = m.mod_name.to_ascii_lowercase();
        match by_name.get(&key) {
            None => {
                by_name.insert(key, m);
            }
            Some(existing) if is_better_mod_candidate(m, existing, None) => {
                by_name.insert(key, m);
            }
            Some(_) => {}
        }
    }

    let mut updated_mods = Vec::new();
    let mut unchanged_mods = Vec::new();

    for installed in &current.installed {
        let key = installed.mod_name.to_ascii_lowercase();
        let Some(src) = by_name.get(&key) else {
            unchanged_mods.push(installed.mod_name.clone());
            continue;
        };
        let dst_path = mods_dir.join(&installed.file_name);
        let src_path = Path::new(&src.tmod_path);

        let header_differs = (src.mod_version.is_some()
            && src.mod_version != installed.mod_version)
            || (src.built_tml_version.is_some()
                && src.built_tml_version != installed.built_tml_version);

        let needs_copy = if src.size_bytes != installed.size_bytes || header_differs {
            true
        } else if verify_hashes {
            match (
                compute_file_sha256(src_path, MAX_TMOD_FILE_BYTES),
                compute_file_sha256(&dst_path, MAX_TMOD_FILE_BYTES),
            ) {
                (Ok((h1, _)), Ok((h2, _))) => h1 != h2,
                _ => true,
            }
        } else {
            let src_mtime = fs::metadata(src_path).and_then(|m| m.modified()).ok();
            let dst_mtime = fs::metadata(&dst_path).and_then(|m| m.modified()).ok();
            matches!((src_mtime, dst_mtime), (Some(s), Some(d)) if s > d)
        };

        if needs_copy {
            let _ = import_tmod_file(src_path, mods_dir, false)?;
            updated_mods.push(installed.mod_name.clone());
        } else {
            unchanged_mods.push(installed.mod_name.clone());
        }
    }

    let mut reenabled_mods = Vec::new();
    if reenable_disabled {
        let mut enabled = read_enabled_mods(mods_dir)?;
        for installed in &current.installed {
            if !enabled
                .iter()
                .any(|e| e.eq_ignore_ascii_case(&installed.mod_name))
            {
                enabled.push(installed.mod_name.clone());
                reenabled_mods.push(installed.mod_name.clone());
            }
        }
        if !reenabled_mods.is_empty() {
            write_enabled_mods(mods_dir, &enabled)?;
        }
    }

    Ok(TModLoaderModsRefreshResult {
        target_version: target_version.map(|(y, m)| format!("{y}.{m}")),
        updated_mods,
        unchanged_mods,
        reenabled_mods,
    })
}

/// Refresh every `.tmod` currently staged in `mods_dir` using full SHA-256 verification.
pub fn refresh_installed_mods_from_sources(
    mods_dir: &Path,
    available_mods: &[TModLoaderDetectedMod],
    target_version: Option<(u32, u32)>,
    reenable_disabled: bool,
) -> Result<TModLoaderModsRefreshResult, TModLoaderError> {
    refresh_installed_mods_from_sources_with_mode(
        mods_dir,
        available_mods,
        target_version,
        reenable_disabled,
        true,
    )
}

/// Import a local tModLoader ModPack into `server_dir/mods/` (and optional `ModConfigs/` into
/// `server_dir/tml-data/ModConfigs/`), resolving each enabled mod from `available_mods`.
pub fn import_tmodloader_modpack(
    pack_dir: &Path,
    server_dir: &Path,
    available_mods: &[TModLoaderDetectedMod],
) -> Result<TModLoaderModPackImportResult, TModLoaderError> {
    let meta = fs::symlink_metadata(pack_dir).map_err(|e| {
        TModLoaderError::InvalidMod(format!("cannot inspect ModPack directory: {e}"))
    })?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(TModLoaderError::InvalidMod(
            "ModPack path must be a regular directory (symlinks rejected)".to_owned(),
        ));
    }
    let Some((enabled_mods, workshop_ids)) = read_pack_enabled_and_install(pack_dir) else {
        return Err(TModLoaderError::InvalidMod(
            "selected ModPack does not contain a valid enabled.json".to_owned(),
        ));
    };

    let pack_name: String = pack_dir
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("ModPack")
        .chars()
        .filter(|c| !c.is_control())
        .take(64)
        .collect();

    let ws_set: BTreeSet<String> = workshop_ids.into_iter().collect();

    // Index available mods by lowercase mod_name, always picking the genuinely newest compatible
    // version (breaking ties via the pack's `install.txt` Workshop ID and Steam Workshop preference).
    let mut by_name: BTreeMap<String, &TModLoaderDetectedMod> = BTreeMap::new();
    for m in available_mods {
        let key = m.mod_name.to_ascii_lowercase();
        match by_name.get(&key) {
            None => {
                by_name.insert(key, m);
            }
            Some(existing) if is_better_mod_candidate(m, existing, Some(&ws_set)) => {
                by_name.insert(key, m);
            }
            Some(_) => {}
        }
    }

    let mods_dir = server_dir.join("mods");
    fs::create_dir_all(&mods_dir).map_err(|e| TModLoaderError::Io(e.to_string()))?;

    let mut imported_mods = Vec::new();
    let mut missing_mods = Vec::new();
    for mod_name in &enabled_mods {
        let key = mod_name.to_ascii_lowercase();
        if let Some(found) = by_name.get(&key) {
            let _ = import_tmod_file(Path::new(&found.tmod_path), &mods_dir, false)?;
            imported_mods.push(mod_name.clone());
        } else {
            // Also check if the `.tmod` is already staged inside `servers/<slug>/mods/`.
            let existing = mods_dir.join(format!("{mod_name}.tmod"));
            if existing.is_file() {
                imported_mods.push(mod_name.clone());
            } else {
                missing_mods.push(mod_name.clone());
            }
        }
    }

    // Write the pack's `enabled.json` verbatim so all enabled mods are active on next boot.
    write_enabled_mods(&mods_dir, &enabled_mods)?;

    // Copy optional `ModConfigs/*.json` into `servers/<slug>/tml-data/ModConfigs/`.
    let mut configs_copied = 0usize;
    let src_configs = if pack_dir.join("ModConfigs").is_dir() {
        Some(pack_dir.join("ModConfigs"))
    } else if pack_dir.join("Mods").join("ModConfigs").is_dir() {
        Some(pack_dir.join("Mods").join("ModConfigs"))
    } else {
        None
    };
    if let Some(cfg_src) = src_configs {
        let cfg_dst = server_dir.join("tml-data").join("ModConfigs");
        fs::create_dir_all(&cfg_dst).map_err(|e| TModLoaderError::Io(e.to_string()))?;
        if let Ok(entries) = fs::read_dir(&cfg_src) {
            for entry in entries.flatten().take(MAX_MODCONFIG_FILES) {
                let p = entry.path();
                let Ok(cm) = fs::symlink_metadata(&p) else {
                    continue;
                };
                if cm.file_type().is_symlink()
                    || !cm.is_file()
                    || cm.len() > MAX_MODCONFIG_FILE_BYTES
                {
                    continue;
                }
                let is_json = p
                    .extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("json"));
                if !is_json {
                    continue;
                }
                let target = cfg_dst.join(entry.file_name());
                if fs::copy(&p, &target).is_ok() {
                    configs_copied = configs_copied.saturating_add(1);
                }
            }
        }
    }

    Ok(TModLoaderModPackImportResult {
        pack_name,
        imported_mods,
        missing_mods,
        configs_copied,
    })
}

/// Auto-detect local tModLoader `.wld` worlds under `Documents\My Games\Terraria\tModLoader\Worlds`
/// and OneDrive equivalents (`ADR-026`).
pub fn detect_local_tmodloader_worlds() -> Vec<TerrariaDetectedWorld> {
    let dirs: Vec<(&str, PathBuf)> = tmodloader_documents_roots()
        .into_iter()
        .map(|(label, root)| (label, root.join("Worlds")))
        .collect();
    detect_terraria_worlds_in_dirs(&dirs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_tmodloader_github_https_allow_list() {
        assert!(is_allowed_tmodloader_github_url(
            "https://github.com/tModLoader/tModLoader/releases/download/v2025.06.3.0/tModLoader.zip"
        ));
        assert_eq!(
            build_tmodloader_github_url("v2025.06.3.0"),
            Ok("https://github.com/tModLoader/tModLoader/releases/download/v2025.06.3.0/tModLoader.zip".to_owned())
        );
        assert_eq!(
            build_tmodloader_github_url("2025.06.3.0"),
            Ok("https://github.com/tModLoader/tModLoader/releases/download/v2025.06.3.0/tModLoader.zip".to_owned())
        );
        assert!(!is_allowed_tmodloader_github_url(
            "http://github.com/tModLoader/tModLoader/releases/download/v2025.06.3.0/tModLoader.zip"
        ));
        assert!(!is_allowed_tmodloader_github_url(
            "https://github.com@evil.example/tModLoader/tModLoader/releases/download/v2025.06.3.0/tModLoader.zip"
        ));
        assert!(!is_allowed_tmodloader_github_url(
            "https://github.com/tModLoader/tModLoader/releases/download/v../evil/tModLoader.zip"
        ));
        assert!(matches!(
            build_tmodloader_github_url("bad-tag"),
            Err(TModLoaderError::InvalidReleaseTag(_))
        ));
    }

    #[test]
    fn parses_dotnet_runtimes_and_rejects_old_versions() {
        let out = "Microsoft.AspNetCore.App 6.0.25 [C:\\Program Files\\dotnet]\n\
                   Microsoft.NETCore.App 6.0.25 [C:\\Program Files\\dotnet]\n\
                   Microsoft.NETCore.App 8.0.12 [C:\\Program Files\\dotnet]\n";
        assert_eq!(parse_dotnet_major_versions(out), Some(8));
        assert_eq!(
            parse_dotnet_major_versions("Microsoft.NETCore.App 6.0.25 [C:\\dotnet]\n"),
            Some(6)
        );
        assert_eq!(parse_dotnet_dir_major("8.0.0"), Some(8));
        assert_eq!(parse_dotnet_dir_major("not-a-ver"), None);
    }

    #[test]
    fn rejects_zip_slip_and_requires_root_tmodloader_dll() {
        let good = vec![
            "tModLoader.dll".to_owned(),
            "Libraries/FNA/FNA.dll".to_owned(),
            "LaunchUtils/InstallDotNet.sh".to_owned(),
            "start-tModLoaderServer.bat".to_owned(),
            "serverconfig.txt".to_owned(),
        ];
        assert_eq!(
            validate_tmodloader_zip_entries(&good),
            Ok(vec![
                "tModLoader.dll".to_owned(),
                "Libraries/FNA/FNA.dll".to_owned(),
            ])
        );

        let slip = vec!["tModLoader.dll".to_owned(), "../evil.dll".to_owned()];
        assert!(matches!(
            validate_tmodloader_zip_entries(&slip),
            Err(TModLoaderError::UnsafeArchive(_))
        ));

        let missing = vec!["Libraries/FNA/FNA.dll".to_owned()];
        assert!(matches!(
            validate_tmodloader_zip_entries(&missing),
            Err(TModLoaderError::UnsafeArchive(_))
        ));
    }

    #[test]
    fn validates_mod_names() {
        assert!(is_valid_mod_name("CalamityMod"));
        assert!(is_valid_mod_name("BossChecklist_1.4"));
        assert!(!is_valid_mod_name(""));
        assert!(!is_valid_mod_name("../evil"));
        assert!(!is_valid_mod_name("a/b"));
        assert!(!is_valid_mod_name(".hidden"));
    }
}
