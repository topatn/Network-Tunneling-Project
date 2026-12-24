//! Safe, allow-listed `server.properties` editor and Minecraft whitelist helper (`ADR-024`,
//! `PNL-006`, `SRV-004`, `SRV-005`, `GAME-008`).
//!
//! Protected security/binding keys (`server-ip`, `server-port`, `enable-rcon`, `rcon.port`,
//! `rcon.password`, `enable-query`, `query.port`, `eula`) can **never** be modified through
//! this module.

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::io::Read;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::config::MAX_CONFIG_BYTES;

/// Keys structurally protected from gameplay-settings updates (`SRV-004`, `SRV-005`, `GAME-008`).
pub const PROTECTED_PROPERTY_KEYS: &[&str] = &[
    "server-ip",
    "server-port",
    "enable-rcon",
    "rcon.port",
    "rcon.password",
    "enable-query",
    "query.port",
    "eula",
];

/// Allow-listed gameplay, world, performance, access, and resource-pack keys surfaced in the
/// categorized Aternos-style settings UI (`PNL-006`).
pub const EDITABLE_PROPERTY_KEYS: &[&str] = &[
    // Gameplay & rules
    "motd",
    "max-players",
    "difficulty",
    "gamemode",
    "hardcore",
    "force-gamemode",
    "pvp",
    "allow-flight",
    "enable-command-block",
    "spawn-protection",
    // World & spawning
    "level-seed",
    "level-type",
    "generate-structures",
    "allow-nether",
    "spawn-animals",
    "spawn-monsters",
    "spawn-npcs",
    // Performance & limits
    "view-distance",
    "simulation-distance",
    "entity-broadcast-range-percentage",
    "player-idle-timeout",
    // Access & resource pack
    "white-list",
    "enforce-whitelist",
    "online-mode",
    "require-resource-pack",
    "resource-pack",
    "resource-pack-sha1",
];

/// Allowed Minecraft `level-type` values.
pub const ALLOWED_LEVEL_TYPES: &[&str] = &[
    "minecraft:normal",
    "minecraft:flat",
    "minecraft:large_biomes",
    "minecraft:amplified",
    "minecraft:single_biome_surface",
];

/// Errors produced when reading or updating `server.properties` or `whitelist.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SettingsError {
    /// I/O error.
    Io(String),
    /// File exceeded [`MAX_CONFIG_BYTES`].
    TooLarge {
        /// Maximum allowed bytes.
        limit: usize,
    },
    /// Attempted to edit a protected key (`server-ip`, `server-port`, `enable-rcon`, etc.).
    ProtectedKey(String),
    /// Attempted to edit a key outside [`EDITABLE_PROPERTY_KEYS`].
    UnknownKey(String),
    /// Value failed validation (range, enum, or control character).
    InvalidValue {
        /// Property key.
        key: String,
        /// Short validation message.
        reason: &'static str,
    },
}

impl fmt::Display for SettingsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(msg) => write!(f, "settings I/O error: {msg}"),
            Self::TooLarge { limit } => write!(f, "settings file exceeded {limit} bytes"),
            Self::ProtectedKey(k) => {
                write!(f, "property '{k}' is protected and cannot be modified here")
            }
            Self::UnknownKey(k) => {
                write!(f, "property '{k}' is not on the editable allow-list")
            }
            Self::InvalidValue { key, reason } => write!(f, "invalid value for '{key}': {reason}"),
        }
    }
}

impl std::error::Error for SettingsError {}

/// Editable gameplay, world, performance, access, and resource-pack settings read from
/// `server.properties`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MinecraftSettings {
    /// Message of the day (<= 59 chars).
    pub motd: String,
    /// Maximum players (`1..=100`).
    pub max_players: u16,
    /// `peaceful | easy | normal | hard`.
    pub difficulty: String,
    /// `survival | creative | adventure | spectator`.
    pub gamemode: String,
    /// Hardcore mode (spectator on death).
    pub hardcore: bool,
    /// Force default gamemode on every join.
    pub force_gamemode: bool,
    /// Player-vs-player toggle.
    pub pvp: bool,
    /// Allow flight in survival mode.
    pub allow_flight: bool,
    /// Enable command blocks.
    pub enable_command_block: bool,
    /// Spawn protection radius in blocks (`0..=64`).
    pub spawn_protection: u16,
    /// Optional world seed (<= 128 chars).
    pub level_seed: String,
    /// World generator preset (`minecraft:normal`, `minecraft:flat`, etc.).
    pub level_type: String,
    /// Generate villages/structures.
    pub generate_structures: bool,
    /// Allow travel to the Nether.
    pub allow_nether: bool,
    /// Spawn passive animals.
    pub spawn_animals: bool,
    /// Spawn hostile monsters.
    pub spawn_monsters: bool,
    /// Spawn villagers/NPCs.
    pub spawn_npcs: bool,
    /// View distance (`2..=32`).
    pub view_distance: u8,
    /// Simulation distance (`3..=32`).
    pub simulation_distance: u8,
    /// Entity broadcast range percentage (`10..=1000`).
    pub entity_broadcast_range_percentage: u16,
    /// Kick idle players after N minutes (`0..=1440`, `0` = disabled).
    pub player_idle_timeout: u16,
    /// Enable whitelist.
    pub white_list: bool,
    /// Kick non-whitelisted players on reload.
    pub enforce_whitelist: bool,
    /// Verify Mojang/Microsoft accounts (`SRV-013`, default `true`).
    pub online_mode: bool,
    /// Require clients to accept the server resource pack.
    pub require_resource_pack: bool,
    /// Optional HTTPS resource pack URL (<= 256 chars, or empty).
    pub resource_pack: String,
    /// Optional 40-char hex SHA-1 digest for `resource_pack` (or empty).
    pub resource_pack_sha1: String,
}

impl Default for MinecraftSettings {
    fn default() -> Self {
        Self {
            motd: "A GTT Managed Minecraft Server".to_owned(),
            max_players: 20,
            difficulty: "normal".to_owned(),
            gamemode: "survival".to_owned(),
            hardcore: false,
            force_gamemode: false,
            pvp: true,
            allow_flight: false,
            enable_command_block: false,
            spawn_protection: 16,
            level_seed: String::new(),
            level_type: "minecraft:normal".to_owned(),
            generate_structures: true,
            allow_nether: true,
            spawn_animals: true,
            spawn_monsters: true,
            spawn_npcs: true,
            view_distance: 10,
            simulation_distance: 10,
            entity_broadcast_range_percentage: 100,
            player_idle_timeout: 0,
            white_list: false,
            enforce_whitelist: false,
            online_mode: true,
            require_resource_pack: false,
            resource_pack: String::new(),
            resource_pack_sha1: String::new(),
        }
    }
}

/// Entry stored in `whitelist.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WhitelistEntry {
    /// Player UUID string.
    pub uuid: String,
    /// Minecraft username (`^[A-Za-z0-9_]{3,16}$`).
    pub name: String,
}

/// Validate a Minecraft Java username (`^[A-Za-z0-9_]{3,16}$`).
pub fn is_valid_minecraft_username(name: &str) -> bool {
    (3..=16).contains(&name.len()) && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Validate an optional HTTPS resource-pack URL (empty string clears it).
pub fn is_valid_resource_pack_url(raw: &str) -> bool {
    if raw.is_empty() {
        return true;
    }
    raw.starts_with("https://")
        && raw.len() > "https://".len()
        && raw.len() <= 256
        && raw.bytes().all(|b| b.is_ascii_graphic())
}

/// Validate an optional 40-char hexadecimal SHA-1 digest (empty string clears it).
pub fn is_valid_resource_pack_sha1(raw: &str) -> bool {
    raw.is_empty() || (raw.len() == 40 && raw.bytes().all(|b| b.is_ascii_hexdigit()))
}

fn normalize_level_type(raw: &str) -> Option<&'static str> {
    // Minecraft server.properties escapes colons as `\:` when written by Java Properties.
    let unescaped = raw.replace("\\:", ":");
    let lower = unescaped.trim().to_ascii_lowercase();
    let canonical = match lower.as_str() {
        "normal" | "default" | "minecraft:normal" => "minecraft:normal",
        "flat" | "minecraft:flat" => "minecraft:flat",
        "large_biomes" | "largebiomes" | "minecraft:large_biomes" => "minecraft:large_biomes",
        "amplified" | "minecraft:amplified" => "minecraft:amplified",
        "single_biome_surface" | "minecraft:single_biome_surface" => {
            "minecraft:single_biome_surface"
        }
        _ => return None,
    };
    Some(canonical)
}

fn validate_key_value(key: &str, value: &str) -> Result<String, SettingsError> {
    if PROTECTED_PROPERTY_KEYS.contains(&key) {
        return Err(SettingsError::ProtectedKey(key.to_owned()));
    }
    if !EDITABLE_PROPERTY_KEYS.contains(&key) {
        return Err(SettingsError::UnknownKey(key.to_owned()));
    }
    if value.chars().any(char::is_control) {
        return Err(SettingsError::InvalidValue {
            key: key.to_owned(),
            reason: "must not contain control characters or newlines",
        });
    }
    let trimmed = value.trim();
    match key {
        "motd" => {
            if trimmed.chars().count() > 59 {
                return Err(SettingsError::InvalidValue {
                    key: key.to_owned(),
                    reason: "must be at most 59 characters",
                });
            }
            Ok(trimmed.to_owned())
        }
        "level-seed" => {
            if trimmed.chars().count() > 128 {
                return Err(SettingsError::InvalidValue {
                    key: key.to_owned(),
                    reason: "must be at most 128 characters",
                });
            }
            Ok(trimmed.to_owned())
        }
        "level-type" => normalize_level_type(trimmed)
            .map(str::to_owned)
            .ok_or_else(|| SettingsError::InvalidValue {
                key: key.to_owned(),
                reason: "must be minecraft:normal, minecraft:flat, minecraft:large_biomes, minecraft:amplified, or minecraft:single_biome_surface",
            }),
        "max-players" => match trimmed.parse::<u16>() {
            Ok(n) if (1..=100).contains(&n) => Ok(n.to_string()),
            _ => Err(SettingsError::InvalidValue {
                key: key.to_owned(),
                reason: "must be an integer between 1 and 100",
            }),
        },
        "spawn-protection" => match trimmed.parse::<u16>() {
            Ok(n) if n <= 64 => Ok(n.to_string()),
            _ => Err(SettingsError::InvalidValue {
                key: key.to_owned(),
                reason: "must be an integer between 0 and 64",
            }),
        },
        "view-distance" => match trimmed.parse::<u8>() {
            Ok(n) if (2..=32).contains(&n) => Ok(n.to_string()),
            _ => Err(SettingsError::InvalidValue {
                key: key.to_owned(),
                reason: "must be an integer between 2 and 32",
            }),
        },
        "simulation-distance" => match trimmed.parse::<u8>() {
            Ok(n) if (3..=32).contains(&n) => Ok(n.to_string()),
            _ => Err(SettingsError::InvalidValue {
                key: key.to_owned(),
                reason: "must be an integer between 3 and 32",
            }),
        },
        "entity-broadcast-range-percentage" => match trimmed.parse::<u16>() {
            Ok(n) if (10..=1000).contains(&n) => Ok(n.to_string()),
            _ => Err(SettingsError::InvalidValue {
                key: key.to_owned(),
                reason: "must be an integer between 10 and 1000",
            }),
        },
        "player-idle-timeout" => match trimmed.parse::<u16>() {
            Ok(n) if n <= 1440 => Ok(n.to_string()),
            _ => Err(SettingsError::InvalidValue {
                key: key.to_owned(),
                reason: "must be an integer between 0 and 1440",
            }),
        },
        "difficulty" => match trimmed {
            "peaceful" | "easy" | "normal" | "hard" => Ok(trimmed.to_owned()),
            _ => Err(SettingsError::InvalidValue {
                key: key.to_owned(),
                reason: "must be peaceful, easy, normal, or hard",
            }),
        },
        "gamemode" => match trimmed {
            "survival" | "creative" | "adventure" | "spectator" => Ok(trimmed.to_owned()),
            _ => Err(SettingsError::InvalidValue {
                key: key.to_owned(),
                reason: "must be survival, creative, adventure, or spectator",
            }),
        },
        "hardcore"
        | "force-gamemode"
        | "pvp"
        | "allow-flight"
        | "enable-command-block"
        | "generate-structures"
        | "allow-nether"
        | "spawn-animals"
        | "spawn-monsters"
        | "spawn-npcs"
        | "white-list"
        | "enforce-whitelist"
        | "online-mode"
        | "require-resource-pack" => match trimmed {
            "true" | "false" => Ok(trimmed.to_owned()),
            _ => Err(SettingsError::InvalidValue {
                key: key.to_owned(),
                reason: "must be true or false",
            }),
        },
        "resource-pack" => {
            if is_valid_resource_pack_url(trimmed) {
                Ok(trimmed.to_owned())
            } else {
                Err(SettingsError::InvalidValue {
                    key: key.to_owned(),
                    reason: "must be empty or an https:// URL up to 256 characters",
                })
            }
        }
        "resource-pack-sha1" => {
            if is_valid_resource_pack_sha1(trimmed) {
                Ok(trimmed.to_ascii_lowercase())
            } else {
                Err(SettingsError::InvalidValue {
                    key: key.to_owned(),
                    reason: "must be empty or a 40-character hex SHA-1 digest",
                })
            }
        }
        _ => Err(SettingsError::UnknownKey(key.to_owned())),
    }
}

fn read_bounded_text(path: &Path) -> Result<String, SettingsError> {
    let mut file = fs::File::open(path).map_err(|e| SettingsError::Io(e.to_string()))?;
    let mut buf = Vec::new();
    let mut limited = (&mut file).take((MAX_CONFIG_BYTES as u64).saturating_add(1));
    limited
        .read_to_end(&mut buf)
        .map_err(|e| SettingsError::Io(e.to_string()))?;
    if buf.len() > MAX_CONFIG_BYTES {
        return Err(SettingsError::TooLarge {
            limit: MAX_CONFIG_BYTES,
        });
    }
    String::from_utf8(buf).map_err(|e| SettingsError::Io(format!("non-UTF-8 file: {e}")))
}

/// Read editable gameplay settings from `server.properties` (defaults used for absent keys).
pub fn read_minecraft_settings(path: &Path) -> Result<MinecraftSettings, SettingsError> {
    let mut settings = MinecraftSettings::default();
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
                "motd" => settings.motd = val.chars().take(59).collect(),
                "max-players" => {
                    if let Ok(n) = val.parse::<u16>() {
                        if (1..=100).contains(&n) {
                            settings.max_players = n;
                        }
                    }
                }
                "difficulty" if matches!(val, "peaceful" | "easy" | "normal" | "hard") => {
                    settings.difficulty = val.to_owned();
                }
                "gamemode"
                    if matches!(val, "survival" | "creative" | "adventure" | "spectator") =>
                {
                    settings.gamemode = val.to_owned();
                }
                "hardcore" => settings.hardcore = val == "true",
                "force-gamemode" => settings.force_gamemode = val == "true",
                "pvp" => settings.pvp = val == "true",
                "allow-flight" => settings.allow_flight = val == "true",
                "enable-command-block" => settings.enable_command_block = val == "true",
                "spawn-protection" => {
                    if let Ok(n) = val.parse::<u16>() {
                        if n <= 64 {
                            settings.spawn_protection = n;
                        }
                    }
                }
                "level-seed" => settings.level_seed = val.chars().take(128).collect(),
                "level-type" => {
                    if let Some(norm) = normalize_level_type(val) {
                        settings.level_type = norm.to_owned();
                    }
                }
                "generate-structures" => settings.generate_structures = val != "false",
                "allow-nether" => settings.allow_nether = val != "false",
                "spawn-animals" => settings.spawn_animals = val != "false",
                "spawn-monsters" => settings.spawn_monsters = val != "false",
                "spawn-npcs" => settings.spawn_npcs = val != "false",
                "view-distance" => {
                    if let Ok(n) = val.parse::<u8>() {
                        if (2..=32).contains(&n) {
                            settings.view_distance = n;
                        }
                    }
                }
                "simulation-distance" => {
                    if let Ok(n) = val.parse::<u8>() {
                        if (3..=32).contains(&n) {
                            settings.simulation_distance = n;
                        }
                    }
                }
                "entity-broadcast-range-percentage" => {
                    if let Ok(n) = val.parse::<u16>() {
                        if (10..=1000).contains(&n) {
                            settings.entity_broadcast_range_percentage = n;
                        }
                    }
                }
                "player-idle-timeout" => {
                    if let Ok(n) = val.parse::<u16>() {
                        if n <= 1440 {
                            settings.player_idle_timeout = n;
                        }
                    }
                }
                "white-list" => settings.white_list = val == "true",
                "enforce-whitelist" => settings.enforce_whitelist = val == "true",
                "online-mode" => settings.online_mode = val != "false",
                "require-resource-pack" => settings.require_resource_pack = val == "true",
                "resource-pack" => {
                    let unescaped = val.replace("\\:", ":");
                    if is_valid_resource_pack_url(&unescaped) {
                        settings.resource_pack = unescaped;
                    }
                }
                "resource-pack-sha1" if is_valid_resource_pack_sha1(val) => {
                    settings.resource_pack_sha1 = val.to_ascii_lowercase();
                }
                _ => {}
            }
        }
    }
    Ok(settings)
}

/// Apply an allow-listed patch to `server.properties`, preserving all protected keys untouched.
pub fn patch_minecraft_settings(
    path: &Path,
    patch: &BTreeMap<String, String>,
) -> Result<MinecraftSettings, SettingsError> {
    let mut validated = BTreeMap::new();
    for (k, v) in patch {
        let key = k.trim();
        let clean_val = validate_key_value(key, v)?;
        validated.insert(key.to_owned(), clean_val);
    }

    let existing = if path.is_file() {
        read_bounded_text(path)?
    } else {
        "server-ip=127.0.0.1\nenable-rcon=false\nenable-query=false\n".to_owned()
    };

    let mut out_lines = Vec::new();
    let mut seen = BTreeMap::new();
    for line in existing.lines() {
        let trimmed = line.trim();
        if !trimmed.is_empty() && !trimmed.starts_with('#') {
            if let Some((k, _)) = trimmed.split_once('=') {
                let key = k.trim();
                if let Some(new_val) = validated.get(key) {
                    out_lines.push(format!("{key}={new_val}"));
                    seen.insert(key.to_owned(), true);
                    continue;
                }
            }
        }
        out_lines.push(line.to_owned());
    }

    for (k, v) in &validated {
        if !seen.contains_key(k) {
            out_lines.push(format!("{k}={v}"));
        }
    }

    let mut rendered = out_lines.join("\n");
    rendered.push('\n');
    if rendered.len() > MAX_CONFIG_BYTES {
        return Err(SettingsError::TooLarge {
            limit: MAX_CONFIG_BYTES,
        });
    }

    fs::write(path, rendered.as_bytes()).map_err(|e| SettingsError::Io(e.to_string()))?;
    read_minecraft_settings(path)
}

/// Read `whitelist.json` from a server directory (returns empty vec if absent).
pub fn read_whitelist(path: &Path) -> Result<Vec<WhitelistEntry>, SettingsError> {
    if !path.is_file() {
        return Ok(Vec::new());
    }
    let text = read_bounded_text(path)?;
    serde_json::from_str(&text)
        .map_err(|e| SettingsError::Io(format!("invalid whitelist.json: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_protected_keys_and_control_characters() {
        let dir = std::env::temp_dir().join("gtt-settings-test-protected");
        let _ = fs::create_dir_all(&dir);
        let props = dir.join("server.properties");
        let _ = fs::write(
            &props,
            "server-ip=127.0.0.1\nserver-port=25565\nenable-rcon=false\nenable-query=false\nmotd=Old\n",
        );

        for protected in [
            "server-ip",
            "server-port",
            "enable-rcon",
            "enable-query",
            "eula",
        ] {
            let mut bad = BTreeMap::new();
            bad.insert(protected.to_owned(), "true".to_owned());
            assert_eq!(
                patch_minecraft_settings(&props, &bad),
                Err(SettingsError::ProtectedKey(protected.to_owned()))
            );
        }

        let mut bad_nl = BTreeMap::new();
        bad_nl.insert("motd".to_owned(), "hi\nenable-rcon=true".to_owned());
        assert!(matches!(
            patch_minecraft_settings(&props, &bad_nl),
            Err(SettingsError::InvalidValue { .. })
        ));

        let mut bad_pack = BTreeMap::new();
        bad_pack.insert(
            "resource-pack".to_owned(),
            "http://insecure.example/pack.zip".to_owned(),
        );
        assert!(matches!(
            patch_minecraft_settings(&props, &bad_pack),
            Err(SettingsError::InvalidValue { .. })
        ));

        let mut bad_sha1 = BTreeMap::new();
        bad_sha1.insert("resource-pack-sha1".to_owned(), "not-a-sha1".to_owned());
        assert!(matches!(
            patch_minecraft_settings(&props, &bad_sha1),
            Err(SettingsError::InvalidValue { .. })
        ));

        let mut ok = BTreeMap::new();
        ok.insert("motd".to_owned(), "Friends SMP".to_owned());
        ok.insert("max-players".to_owned(), "12".to_owned());
        ok.insert("white-list".to_owned(), "true".to_owned());
        ok.insert("hardcore".to_owned(), "true".to_owned());
        ok.insert("allow-flight".to_owned(), "true".to_owned());
        ok.insert("spawn-protection".to_owned(), "8".to_owned());
        ok.insert("view-distance".to_owned(), "12".to_owned());
        ok.insert("simulation-distance".to_owned(), "8".to_owned());
        ok.insert("level-seed".to_owned(), "987654321".to_owned());
        ok.insert("level-type".to_owned(), "minecraft:amplified".to_owned());
        ok.insert(
            "entity-broadcast-range-percentage".to_owned(),
            "125".to_owned(),
        );
        ok.insert("player-idle-timeout".to_owned(), "30".to_owned());
        ok.insert(
            "resource-pack".to_owned(),
            "https://packs.example.com/smp.zip".to_owned(),
        );
        ok.insert(
            "resource-pack-sha1".to_owned(),
            "0123456789abcdef0123456789abcdef01234567".to_owned(),
        );
        let updated = patch_minecraft_settings(&props, &ok);
        assert!(updated.is_ok());
        if let Ok(s) = updated {
            assert_eq!(s.motd, "Friends SMP");
            assert_eq!(s.max_players, 12);
            assert!(s.white_list);
            assert!(s.hardcore);
            assert!(s.allow_flight);
            assert_eq!(s.spawn_protection, 8);
            assert_eq!(s.view_distance, 12);
            assert_eq!(s.simulation_distance, 8);
            assert_eq!(s.level_seed, "987654321");
            assert_eq!(s.level_type, "minecraft:amplified");
            assert_eq!(s.entity_broadcast_range_percentage, 125);
            assert_eq!(s.player_idle_timeout, 30);
            assert_eq!(s.resource_pack, "https://packs.example.com/smp.zip");
            assert_eq!(
                s.resource_pack_sha1,
                "0123456789abcdef0123456789abcdef01234567"
            );
        }
        if let Ok(raw) = fs::read_to_string(&props) {
            assert!(raw.contains("server-ip=127.0.0.1"));
            assert!(raw.contains("enable-rcon=false"));
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn validates_minecraft_usernames() {
        assert!(is_valid_minecraft_username("Alex_123"));
        assert!(!is_valid_minecraft_username("ab"));
        assert!(!is_valid_minecraft_username("name with space"));
        assert!(!is_valid_minecraft_username("name\nop all"));
    }
}
