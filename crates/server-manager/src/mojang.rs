//! Optional official Mojang `piston-meta` version manifest parsing and SHA-1 verification
//! (`ADR-024`, `PNL-007`, `SRV-002`).
//!
//! Enforces strict HTTPS host allow-listing (`piston-meta.mojang.com`, `piston-data.mojang.com`),
//! bounded manifest/artifact sizes, and constant-time SHA-1 verification of a staged `.part` file
//! before atomically renaming it into `server.jar`. Pinned SHA-256 verification via
//! [`crate::verify`] remains intact for locally supplied artifacts.

use std::fmt;
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;

use serde::{Deserialize, Serialize};
use sha1::{Digest as Sha1Digest, Sha1};

/// Official Mojang release version manifest v2 URL (HTTPS-only).
pub const MOJANG_VERSION_MANIFEST_URL: &str =
    "https://piston-meta.mojang.com/mc/game/version_manifest_v2.json";

/// Maximum accepted bytes for `version_manifest_v2.json` (`4 MiB`).
pub const MAX_MANIFEST_BYTES: usize = 4 * 1024 * 1024;

/// Maximum accepted bytes for an individual version JSON (`512 KiB`).
pub const MAX_VERSION_JSON_BYTES: usize = 512 * 1024;

/// Maximum accepted bytes for a downloaded `server.jar` (`256 MiB`).
pub const MAX_SERVER_JAR_BYTES: u64 = 256 * 1024 * 1024;

/// Allowed Mojang HTTPS origins (exact host + trailing slash).
const ALLOWED_MOJANG_PREFIXES: &[&str] = &[
    "https://piston-meta.mojang.com/",
    "https://piston-data.mojang.com/",
];

const HEX: [char; 16] = [
    '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f',
];

/// Summary of a Minecraft release from `version_manifest_v2.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MojangVersionSummary {
    /// Release ID (e.g. `"1.21.4"`).
    pub id: String,
    /// Release type (`"release"` or `"snapshot"`).
    #[serde(rename = "type")]
    pub version_type: String,
    /// Allow-listed HTTPS URL of the version metadata JSON.
    pub url: String,
    /// Release timestamp (RFC 3339).
    #[serde(rename = "releaseTime", default)]
    pub release_time: String,
}

/// Verified server download descriptor extracted from a Mojang version JSON.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MojangServerArtifact {
    /// Allow-listed HTTPS download URL on `piston-data.mojang.com` / `piston-meta.mojang.com`.
    pub url: String,
    /// Expected 40-hex-char SHA-1 digest published by Mojang.
    pub sha1: String,
    /// Expected size in bytes.
    pub size: u64,
    /// Required Java major version declared by `javaVersion.majorVersion` (`SRV-018`).
    pub java_major_version: u16,
}

/// Errors produced by Mojang manifest validation or SHA-1 verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MojangError {
    /// URL is not HTTPS on an allow-listed Mojang host.
    DisallowedUrl,
    /// Payload exceeded size bound.
    TooLarge {
        /// Configured cap in bytes.
        limit: u64,
    },
    /// Manifest or version JSON was invalid or missing `downloads.server`.
    InvalidJson(String),
    /// Expected SHA-1 digest was not 40 hex characters.
    MalformedSha1,
    /// Downloaded file digest or byte length did not match the manifest.
    DigestMismatch {
        /// Published expected SHA-1.
        expected: String,
        /// Observed SHA-1 of the staged file.
        actual: String,
    },
    /// Filesystem I/O error.
    Io(String),
}

impl fmt::Display for MojangError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DisallowedUrl => f.write_str(
                "URL is not on allow-listed Mojang HTTPS hosts (piston-meta / piston-data)",
            ),
            Self::TooLarge { limit } => write!(f, "Mojang payload exceeded {limit} bytes"),
            Self::InvalidJson(msg) => write!(f, "invalid Mojang metadata JSON: {msg}"),
            Self::MalformedSha1 => f.write_str("expected 40-character hex SHA-1 digest"),
            Self::DigestMismatch { expected, actual } => {
                write!(
                    f,
                    "server.jar SHA-1 mismatch: expected {expected}, got {actual}"
                )
            }
            Self::Io(msg) => write!(f, "I/O error: {msg}"),
        }
    }
}

impl std::error::Error for MojangError {}

/// Return `true` only if `url` is a clean HTTPS URL on `piston-meta.mojang.com` or
/// `piston-data.mojang.com` without whitespace, `@` userinfo, or control characters.
pub fn is_allowed_mojang_url(url: &str) -> bool {
    if url.len() > 512 || !url.bytes().all(|b| b.is_ascii_graphic()) || url.contains('@') {
        return false;
    }
    ALLOWED_MOJANG_PREFIXES.iter().any(|p| url.starts_with(p))
}

#[derive(Deserialize)]
struct RawManifest {
    #[serde(default)]
    versions: Vec<MojangVersionSummary>,
}

/// Parse `version_manifest_v2.json` and return up to `max_releases` stable `"release"` entries
/// whose URLs pass [`is_allowed_mojang_url`].
pub fn parse_release_manifest(
    raw: &[u8],
    max_releases: usize,
) -> Result<Vec<MojangVersionSummary>, MojangError> {
    if raw.len() > MAX_MANIFEST_BYTES {
        return Err(MojangError::TooLarge {
            limit: u64::try_from(MAX_MANIFEST_BYTES).unwrap_or(u64::MAX),
        });
    }
    let parsed: RawManifest =
        serde_json::from_slice(raw).map_err(|e| MojangError::InvalidJson(e.to_string()))?;
    let cap = max_releases.min(100);
    Ok(parsed
        .versions
        .into_iter()
        .filter(|v| v.version_type == "release" && is_allowed_mojang_url(&v.url))
        .take(cap)
        .collect())
}

#[derive(Deserialize)]
struct RawVersionJson {
    downloads: Option<RawDownloads>,
    #[serde(rename = "javaVersion")]
    java_version: Option<RawJavaVersion>,
}

#[derive(Deserialize)]
struct RawDownloads {
    server: Option<RawDownloadEntry>,
}

#[derive(Deserialize)]
struct RawDownloadEntry {
    url: String,
    sha1: String,
    size: u64,
}

#[derive(Deserialize)]
struct RawJavaVersion {
    #[serde(rename = "majorVersion")]
    major_version: u16,
}

/// Parse an individual Mojang version JSON into a validated [`MojangServerArtifact`].
pub fn parse_version_server_artifact(raw: &[u8]) -> Result<MojangServerArtifact, MojangError> {
    if raw.len() > MAX_VERSION_JSON_BYTES {
        return Err(MojangError::TooLarge {
            limit: u64::try_from(MAX_VERSION_JSON_BYTES).unwrap_or(u64::MAX),
        });
    }
    let parsed: RawVersionJson =
        serde_json::from_slice(raw).map_err(|e| MojangError::InvalidJson(e.to_string()))?;
    let entry = parsed
        .downloads
        .and_then(|d| d.server)
        .ok_or_else(|| MojangError::InvalidJson("missing downloads.server".to_owned()))?;
    if !is_allowed_mojang_url(&entry.url) {
        return Err(MojangError::DisallowedUrl);
    }
    if entry.size == 0 || entry.size > MAX_SERVER_JAR_BYTES {
        return Err(MojangError::TooLarge {
            limit: MAX_SERVER_JAR_BYTES,
        });
    }
    let _ = parse_sha1_hex(&entry.sha1)?;
    let java_major_version = parsed.java_version.map(|j| j.major_version).unwrap_or(21);
    Ok(MojangServerArtifact {
        url: entry.url,
        sha1: entry.sha1.trim().to_ascii_lowercase(),
        size: entry.size,
        java_major_version,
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

fn parse_sha1_hex(hex: &str) -> Result<[u8; 20], MojangError> {
    let trimmed = hex.trim();
    if trimmed.len() != 40 {
        return Err(MojangError::MalformedSha1);
    }
    let (pairs, rem) = trimmed.as_bytes().as_chunks::<2>();
    if !rem.is_empty() {
        return Err(MojangError::MalformedSha1);
    }
    let mut out = [0u8; 20];
    for (idx, pair) in pairs.iter().enumerate() {
        let hi = pair.first().copied().and_then(hex_nibble);
        let lo = pair.last().copied().and_then(hex_nibble);
        match (hi, lo, out.get_mut(idx)) {
            (Some(h), Some(l), Some(slot)) => *slot = (h << 4) | l,
            _ => return Err(MojangError::MalformedSha1),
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

/// Stream-verify `part_path` against `expected_sha1` (and optional `expected_size`), delete
/// `part_path` on failure, and move it to `dest_path` only on exact match (`SRV-002`, `PNL-007`).
pub fn verify_and_install_sha1(
    part_path: &Path,
    dest_path: &Path,
    expected_sha1: &str,
    expected_size: Option<u64>,
) -> Result<String, MojangError> {
    let expected_bytes = parse_sha1_hex(expected_sha1)?;
    let expected_hex = to_hex(&expected_bytes);

    let check_res = (|| -> Result<String, MojangError> {
        let mut file = File::open(part_path).map_err(|e| MojangError::Io(e.to_string()))?;
        let mut hasher = Sha1::new();
        let mut buf = [0u8; 64 * 1024];
        let mut total = 0u64;
        loop {
            let n = file
                .read(&mut buf)
                .map_err(|e| MojangError::Io(e.to_string()))?;
            if n == 0 {
                break;
            }
            total = total.saturating_add(u64::try_from(n).unwrap_or(0));
            if total > MAX_SERVER_JAR_BYTES {
                return Err(MojangError::TooLarge {
                    limit: MAX_SERVER_JAR_BYTES,
                });
            }
            if let Some(slice) = buf.get(..n) {
                hasher.update(slice);
            }
        }
        if let Some(want_size) = expected_size {
            if total != want_size {
                return Err(MojangError::DigestMismatch {
                    expected: expected_hex.clone(),
                    actual: format!("size_mismatch({total}!={want_size})"),
                });
            }
        }
        let actual_raw = hasher.finalize();
        let mut diff = 0u8;
        for (a, b) in actual_raw.iter().zip(expected_bytes.iter()) {
            diff |= a ^ b;
        }
        let actual_hex = to_hex(actual_raw.as_slice());
        if diff != 0 {
            return Err(MojangError::DigestMismatch {
                expected: expected_hex.clone(),
                actual: actual_hex,
            });
        }
        Ok(actual_hex)
    })();

    let verified_hex = match check_res {
        Ok(h) => h,
        Err(err) => {
            let _ = fs::remove_file(part_path);
            return Err(err);
        }
    };

    if let Some(parent) = dest_path.parent() {
        fs::create_dir_all(parent).map_err(|e| MojangError::Io(e.to_string()))?;
    }
    if dest_path.exists() {
        let _ = fs::remove_file(dest_path);
    }
    fs::rename(part_path, dest_path).map_err(|e| MojangError::Io(e.to_string()))?;
    Ok(verified_hex)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_mojang_https_allow_list() {
        assert!(is_allowed_mojang_url(MOJANG_VERSION_MANIFEST_URL));
        assert!(is_allowed_mojang_url(
            "https://piston-data.mojang.com/v1/objects/abc/server.jar"
        ));
        assert!(!is_allowed_mojang_url(
            "http://piston-data.mojang.com/v1/objects/abc/server.jar"
        ));
        assert!(!is_allowed_mojang_url(
            "https://piston-meta.mojang.com@evil.example/manifest.json"
        ));
        assert!(!is_allowed_mojang_url("https://evil.example/server.jar"));
    }

    #[test]
    fn deletes_part_file_on_sha1_mismatch_and_installs_on_match() {
        let dir = std::env::temp_dir().join("gtt-mojang-sha1-test");
        let _ = fs::create_dir_all(&dir);
        let part = dir.join("server.jar.part");
        let dest = dir.join("server.jar");
        let _ = fs::remove_file(&dest);

        // SHA-1("hello") = aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d
        let _ = fs::write(&part, b"tampered");
        let err = verify_and_install_sha1(
            &part,
            &dest,
            "aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d",
            Some(5),
        );
        assert!(err.is_err());
        assert!(!part.exists());
        assert!(!dest.exists());

        let _ = fs::write(&part, b"hello");
        let ok = verify_and_install_sha1(
            &part,
            &dest,
            "aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d",
            Some(5),
        );
        assert_eq!(
            ok,
            Ok("aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d".to_owned())
        );
        assert!(!part.exists());
        assert!(dest.is_file());
        let _ = fs::remove_dir_all(&dir);
    }
}
