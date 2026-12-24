//! Fail-closed runtime configuration for the `gtt-control-plane` HTTP server binary (`T-133`,
//! `PNL-008`, `AGENTS.md` §7).

use std::fmt;
use std::net::SocketAddr;
use std::path::PathBuf;

/// Known insecure placeholder signing key from `AuthRouteConfig::default()` (`routes/auth.rs`).
pub const INSECURE_DEFAULT_SIGNING_KEY: [u8; 32] = [0x5Au8; 32];

/// Validated runtime configuration loaded from environment variables.
#[derive(Clone)]
pub struct ControlPlaneServerConfig {
    /// PostgreSQL connection string (`DATABASE_URL`).
    pub database_url: String,
    /// Socket address to bind (`GTT_BIND_ADDR`, default `127.0.0.1:8080`).
    pub bind_addr: SocketAddr,
    /// 32-byte HMAC-SHA256 signing key (`GTT_ACCESS_TOKEN_SIGNING_KEY`, 64 hex chars).
    pub access_token_signing_key: [u8; 32],
    /// Optional exact CORS `Origin` allowed for the web panel (`GTT_PANEL_ORIGIN`).
    pub panel_origin: Option<String>,
    /// Directory containing static web panel assets (`GTT_PANEL_DIR`, default `apps/panel`).
    pub panel_dir: PathBuf,
    /// Directory containing declarative game profiles (`GTT_PROFILES_DIR`, default `profiles`).
    pub profiles_dir: PathBuf,
    /// Directory containing shared desktop design tokens (`apps/desktop/src/tokens.css`).
    pub tokens_css_path: PathBuf,
    /// Debug-only flag enabling local dev sign-in without an external OIDC provider.
    /// Always `false` in release builds (`AGENTS.md` §7).
    pub dev_auth_enabled: bool,
}

impl fmt::Debug for ControlPlaneServerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ControlPlaneServerConfig")
            .field("database_url", &"[REDACTED]")
            .field("bind_addr", &self.bind_addr)
            .field("access_token_signing_key", &"[REDACTED]")
            .field("panel_origin", &self.panel_origin)
            .field("panel_dir", &self.panel_dir)
            .field("profiles_dir", &self.profiles_dir)
            .field("dev_auth_enabled", &self.dev_auth_enabled)
            .finish()
    }
}

/// Configuration validation error returned before binding any listener.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigError {
    /// Required environment variable is missing or empty.
    Missing(&'static str),
    /// Environment variable value is invalid or insecure.
    Invalid(&'static str, &'static str),
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Missing(var) => write!(f, "required environment variable {var} is not set"),
            Self::Invalid(var, reason) => write!(f, "invalid {var}: {reason}"),
        }
    }
}

impl std::error::Error for ConfigError {}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Parse a 64-hex-character (32-byte) signing key, rejecting weak/constant keys and
/// [`INSECURE_DEFAULT_SIGNING_KEY`] (`PNL-008`).
pub fn parse_signing_key_hex(raw: &str) -> Result<[u8; 32], ConfigError> {
    let trimmed = raw.trim();
    if trimmed.len() != 64 {
        return Err(ConfigError::Invalid(
            "GTT_ACCESS_TOKEN_SIGNING_KEY",
            "must be exactly 64 hex characters (32 bytes)",
        ));
    }
    let (pairs, rem) = trimmed.as_bytes().as_chunks::<2>();
    if !rem.is_empty() {
        return Err(ConfigError::Invalid(
            "GTT_ACCESS_TOKEN_SIGNING_KEY",
            "must be valid hex",
        ));
    }
    let mut key = [0u8; 32];
    for (idx, pair) in pairs.iter().enumerate() {
        let hi = pair.first().copied().and_then(hex_nibble);
        let lo = pair.last().copied().and_then(hex_nibble);
        match (hi, lo, key.get_mut(idx)) {
            (Some(h), Some(l), Some(slot)) => *slot = (h << 4) | l,
            _ => {
                return Err(ConfigError::Invalid(
                    "GTT_ACCESS_TOKEN_SIGNING_KEY",
                    "contains non-hex character",
                ));
            }
        }
    }
    if key == INSECURE_DEFAULT_SIGNING_KEY {
        return Err(ConfigError::Invalid(
            "GTT_ACCESS_TOKEN_SIGNING_KEY",
            "refusing insecure default placeholder signing key",
        ));
    }
    if let Some(&first) = key.first() {
        if key.iter().all(|&b| b == first) {
            return Err(ConfigError::Invalid(
                "GTT_ACCESS_TOKEN_SIGNING_KEY",
                "refusing constant-byte weak signing key",
            ));
        }
    }
    Ok(key)
}

impl ControlPlaneServerConfig {
    /// Load configuration using a lookup closure (for deterministic tests and `std::env::var`).
    pub fn from_lookup<F>(mut get: F) -> Result<Self, ConfigError>
    where
        F: FnMut(&str) -> Option<String>,
    {
        let database_url = get("DATABASE_URL")
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .ok_or(ConfigError::Missing("DATABASE_URL"))?;

        let key_hex = get("GTT_ACCESS_TOKEN_SIGNING_KEY")
            .filter(|s| !s.trim().is_empty())
            .ok_or(ConfigError::Missing("GTT_ACCESS_TOKEN_SIGNING_KEY"))?;
        let access_token_signing_key = parse_signing_key_hex(&key_hex)?;

        let bind_raw = get("GTT_BIND_ADDR").unwrap_or_else(|| "127.0.0.1:8080".to_owned());
        let bind_addr: SocketAddr = bind_raw.trim().parse().map_err(|_| {
            ConfigError::Invalid("GTT_BIND_ADDR", "must be a valid ip:port socket address")
        })?;

        let panel_origin = get("GTT_PANEL_ORIGIN")
            .map(|s| s.trim().trim_end_matches('/').to_owned())
            .filter(|s| !s.is_empty());
        if let Some(ref origin) = panel_origin {
            if origin == "*" || (!origin.starts_with("https://") && !origin.starts_with("http://"))
            {
                return Err(ConfigError::Invalid(
                    "GTT_PANEL_ORIGIN",
                    "must be an exact http(s):// origin, never '*'",
                ));
            }
        }

        let panel_dir =
            PathBuf::from(get("GTT_PANEL_DIR").unwrap_or_else(|| "apps/panel".to_owned()));
        let profiles_dir =
            PathBuf::from(get("GTT_PROFILES_DIR").unwrap_or_else(|| "profiles".to_owned()));
        let tokens_css_path = PathBuf::from(
            get("GTT_TOKENS_CSS_PATH").unwrap_or_else(|| "apps/desktop/src/tokens.css".to_owned()),
        );

        let dev_auth_enabled = cfg!(debug_assertions)
            && get("GTT_DEV_AUTH").is_some_and(|v| v.trim() == "1" || v.trim() == "true");

        Ok(Self {
            database_url,
            bind_addr,
            access_token_signing_key,
            panel_origin,
            panel_dir,
            profiles_dir,
            tokens_css_path,
            dev_auth_enabled,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fails_closed_on_missing_or_weak_signing_key() {
        assert!(matches!(
            ControlPlaneServerConfig::from_lookup(
                |k| (k == "DATABASE_URL").then(|| "postgres://localhost/db".to_owned())
            ),
            Err(ConfigError::Missing("GTT_ACCESS_TOKEN_SIGNING_KEY"))
        ));
        assert!(parse_signing_key_hex(&"5a".repeat(32)).is_err());
        assert!(parse_signing_key_hex(&"00".repeat(32)).is_err());
        assert!(parse_signing_key_hex("abcd").is_err());
        assert!(parse_signing_key_hex(
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        )
        .is_ok());
    }

    #[test]
    fn rejects_wildcard_panel_origin() {
        let res = ControlPlaneServerConfig::from_lookup(|k| match k {
            "DATABASE_URL" => Some("postgres://localhost/db".to_owned()),
            "GTT_ACCESS_TOKEN_SIGNING_KEY" => {
                Some("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_owned())
            }
            "GTT_PANEL_ORIGIN" => Some("*".to_owned()),
            _ => None,
        });
        assert!(res.is_err());
    }
}
