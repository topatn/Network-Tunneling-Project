//! Windows-only Radmin VPN assisted mode integration (`ADR-024`, `PNL-003`, `E-21`).
//!
//! Radmin VPN does not offer an official CLI, REST API, or SDK and runs natively only on Windows.
//! GTT therefore uses **no GUI automation**: the host creates or joins a Radmin room in Radmin's
//! GUI, while this module reads the `Radmin VPN` (`Famatech Radmin VPN Ethernet Adapter`) IPv4
//! address (`26.0.0.0/8`) via bounded `netsh` output without elevation and forwards enabled TCP
//! mappings to the host's loopback game server (`127.0.0.1:25565`).

use std::fmt;
use std::io::Read;
use std::net::{Ipv4Addr, SocketAddr};
use std::process::Stdio;

use crate::no_window_command;
use std::thread;
use std::time::{Duration, Instant};

use gtt_protocol::Protocol;

use crate::lifecycle::{PlayersSeenSnapshot, PublicMappingEndpoint};
use crate::overlay_forwarder::{
    OverlayBindMode, OverlayForwarderError, OverlayForwarderMetrics, OverlayTcpForwarder,
};
use crate::target_policy::ValidatedLocalTargetTable;

/// Maximum accepted byte length from `netsh interface ipv4 show addresses` (`128 KiB`).
pub const MAX_RADMIN_OUTPUT_BYTES: usize = 128 * 1024;

/// Default timeout when querying the Windows network adapter via `netsh` (`5 seconds`).
pub const DEFAULT_RADMIN_CLI_TIMEOUT: Duration = Duration::from_secs(5);

/// Mandatory flat-LAN security disclosure surfaced in Radmin VPN assisted mode (`PNL-003`).
pub const RADMIN_FLAT_LAN_SECURITY_NOTE: &str = "Radmin VPN creates a flat virtual LAN (26.0.0.0/8) without per-port ACLs. GTT binds only enabled game ports on your Radmin IP and keeps Minecraft on 127.0.0.1, but peers in the same Radmin room may reach other apps listening on 0.0.0.0. Restrict access with Windows Firewall and enable Minecraft's whitelist.";

/// Returns `true` if `ip` is within the Radmin VPN `26.0.0.0/8` range.
pub const fn is_radmin_ipv4(ip: Ipv4Addr) -> bool {
    ip.octets()[0] == 26
}

/// Detected local Radmin VPN adapter status (`E-21`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RadminNodeStatus {
    /// True if a `Radmin VPN` adapter block was observed.
    pub adapter_present: bool,
    /// Detected interface name (e.g. `"Radmin VPN"`), if present.
    pub adapter_name: Option<String>,
    /// Validated `26.0.0.0/8` IPv4 address assigned to the adapter, if connected.
    pub radmin_ipv4: Option<Ipv4Addr>,
    /// Mandatory flat-LAN security disclosure.
    pub security_note: &'static str,
}

impl RadminNodeStatus {
    /// Require that Radmin VPN is present and has a valid `26.0.0.0/8` IPv4 address.
    pub fn require_ready(&self) -> Result<Ipv4Addr, RadminError> {
        if !self.adapter_present {
            return Err(RadminError::AdapterNotFound);
        }
        self.radmin_ipv4.ok_or(RadminError::NotConnected)
    }
}

/// Errors produced when detecting Radmin VPN or starting [`RadminForwarder`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RadminError {
    /// Radmin VPN assisted mode is supported natively only on Windows.
    UnsupportedPlatform,
    /// No `Radmin VPN` / `Famatech Radmin VPN` adapter was detected.
    AdapterNotFound,
    /// Adapter exists, but no `26.0.0.0/8` IPv4 address is currently assigned.
    NotConnected,
    /// Running the Windows adapter query failed or timed out.
    ProbeFailed {
        /// Diagnostic failure detail.
        reason: String,
    },
    /// Probe output exceeded [`MAX_RADMIN_OUTPUT_BYTES`].
    OutputTooLarge {
        /// Observed byte count.
        bytes: usize,
    },
    /// No TCP mappings are enabled in [`ValidatedLocalTargetTable`].
    NoEnabledTcpMappings,
    /// Binding the TCP forwarder on the Radmin interface failed.
    ListenerBindFailed {
        /// Mapping key.
        mapping_key: String,
        /// Target socket address.
        bind_addr: SocketAddr,
        /// OS error reason.
        reason: String,
    },
    /// Engine session state machine rejected the transition.
    InvalidSessionState {
        /// Transition failure reason.
        reason: String,
    },
}

impl RadminError {
    /// Machine-readable lowercase error code (`AGENTS.md` §4).
    pub const fn code(&self) -> &'static str {
        match self {
            Self::UnsupportedPlatform => "radmin_unsupported_platform",
            Self::AdapterNotFound => "radmin_adapter_not_found",
            Self::NotConnected => "radmin_not_connected",
            Self::ProbeFailed { .. } => "radmin_probe_failed",
            Self::OutputTooLarge { .. } => "radmin_output_too_large",
            Self::NoEnabledTcpMappings => "radmin_no_enabled_tcp_mappings",
            Self::ListenerBindFailed { .. } => "radmin_listener_bind_failed",
            Self::InvalidSessionState { .. } => "invalid_state_transition",
        }
    }
}

impl fmt::Display for RadminError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedPlatform => {
                f.write_str("Radmin VPN assisted mode is supported only on Windows")
            }
            Self::AdapterNotFound => f.write_str(
                "Radmin VPN adapter was not found; install Radmin VPN and start its service",
            ),
            Self::NotConnected => f.write_str(
                "Radmin VPN adapter has no 26.x.x.x IPv4 address; open Radmin VPN and connect",
            ),
            Self::ProbeFailed { reason } => {
                write!(f, "failed to inspect Radmin VPN network adapter: {reason}")
            }
            Self::OutputTooLarge { bytes } => write!(
                f,
                "adapter query output ({bytes} bytes) exceeded {MAX_RADMIN_OUTPUT_BYTES} bytes"
            ),
            Self::NoEnabledTcpMappings => {
                f.write_str("no enabled TCP mappings found to expose over Radmin VPN")
            }
            Self::ListenerBindFailed {
                mapping_key,
                bind_addr,
                reason,
            } => write!(
                f,
                "failed to bind Radmin listener for '{mapping_key}' on {bind_addr}: {reason}"
            ),
            Self::InvalidSessionState { reason } => {
                write!(f, "cannot start Radmin VPN forwarder: {reason}")
            }
        }
    }
}

impl std::error::Error for RadminError {}

/// Parse `netsh interface ipv4 show addresses` output (`E-21`).
///
/// Matches a section header `Configuration for interface "<name>"` containing `radmin`
/// (case-insensitive) and extracts the first valid `26.0.0.0/8` IPv4 token within that section.
pub fn parse_netsh_ipv4_addresses(raw: &str) -> Result<RadminNodeStatus, RadminError> {
    if raw.len() > MAX_RADMIN_OUTPUT_BYTES {
        return Err(RadminError::OutputTooLarge { bytes: raw.len() });
    }

    let mut in_radmin_section = false;
    let mut adapter_present = false;
    let mut adapter_name = None;
    let mut radmin_ipv4 = None;

    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("Configuration for interface ") {
            let name = rest.trim().trim_matches('"').trim();
            if name.to_ascii_lowercase().contains("radmin") {
                in_radmin_section = true;
                adapter_present = true;
                if adapter_name.is_none() {
                    adapter_name = Some(name.to_owned());
                }
            } else {
                in_radmin_section = false;
            }
            continue;
        }

        if in_radmin_section && radmin_ipv4.is_none() && trimmed.to_ascii_lowercase().contains("ip")
        {
            if let Some((_, rhs)) = trimmed.split_once(':') {
                let candidate = rhs
                    .split_whitespace()
                    .next()
                    .unwrap_or("")
                    .trim_matches(|c: char| !c.is_ascii_digit() && c != '.');
                if let Ok(ip) = candidate.parse::<Ipv4Addr>() {
                    if is_radmin_ipv4(ip) {
                        radmin_ipv4 = Some(ip);
                    }
                }
            }
        }
    }

    Ok(RadminNodeStatus {
        adapter_present,
        adapter_name,
        radmin_ipv4,
        security_note: RADMIN_FLAT_LAN_SECURITY_NOTE,
    })
}

/// Abstraction for querying local Radmin VPN status.
pub trait RadminDetector {
    /// Query current Radmin VPN adapter state.
    fn query_status(&self) -> Result<RadminNodeStatus, RadminError>;
}

/// Deterministic in-memory [`RadminDetector`] for tests.
#[derive(Debug, Clone)]
pub struct StaticRadminDetector {
    result: Result<RadminNodeStatus, RadminError>,
}

impl StaticRadminDetector {
    /// Construct from captured `netsh interface ipv4 show addresses` output.
    pub fn from_netsh(raw: &str) -> Self {
        Self {
            result: parse_netsh_ipv4_addresses(raw),
        }
    }

    /// Construct returning a pre-built status.
    pub fn from_status(status: RadminNodeStatus) -> Self {
        Self { result: Ok(status) }
    }

    /// Construct returning a specific error.
    pub fn from_error(err: RadminError) -> Self {
        Self { result: Err(err) }
    }
}

impl RadminDetector for StaticRadminDetector {
    fn query_status(&self) -> Result<RadminNodeStatus, RadminError> {
        self.result.clone()
    }
}

/// Production [`RadminDetector`] querying Windows `netsh` without elevation (`E-21`).
#[derive(Debug, Clone, Default)]
pub struct WindowsRadminDetector;

impl RadminDetector for WindowsRadminDetector {
    fn query_status(&self) -> Result<RadminNodeStatus, RadminError> {
        if !cfg!(windows) {
            return Err(RadminError::UnsupportedPlatform);
        }

        let mut child = no_window_command("netsh")
            .args(["interface", "ipv4", "show", "addresses"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| RadminError::ProbeFailed {
                reason: e.to_string(),
            })?;

        let mut stdout_pipe = child.stdout.take();
        let reader = thread::spawn(move || -> Result<Vec<u8>, std::io::Error> {
            let mut buf = Vec::new();
            if let Some(mut pipe) = stdout_pipe.take() {
                let mut limited = (&mut pipe).take((MAX_RADMIN_OUTPUT_BYTES as u64) + 1);
                limited.read_to_end(&mut buf)?;
            }
            Ok(buf)
        });

        let deadline = Instant::now() + DEFAULT_RADMIN_CLI_TIMEOUT;
        let status = loop {
            match child.try_wait() {
                Ok(Some(s)) => break s,
                Ok(None) => {
                    if Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        return Err(RadminError::ProbeFailed {
                            reason: "netsh timed out".to_owned(),
                        });
                    }
                    thread::sleep(Duration::from_millis(20));
                }
                Err(e) => {
                    return Err(RadminError::ProbeFailed {
                        reason: e.to_string(),
                    });
                }
            }
        };

        let raw_bytes = reader
            .join()
            .map_err(|_| RadminError::ProbeFailed {
                reason: "stdout reader thread panicked".to_owned(),
            })?
            .map_err(|e| RadminError::ProbeFailed {
                reason: e.to_string(),
            })?;

        if raw_bytes.len() > MAX_RADMIN_OUTPUT_BYTES {
            return Err(RadminError::OutputTooLarge {
                bytes: raw_bytes.len(),
            });
        }
        if !status.success() && raw_bytes.is_empty() {
            return Err(RadminError::ProbeFailed {
                reason: format!("netsh exited with status {status}"),
            });
        }

        let text = String::from_utf8_lossy(&raw_bytes);
        parse_netsh_ipv4_addresses(&text)
    }
}

/// Bind mode alias for [`RadminForwarder`].
pub type RadminBindMode = OverlayBindMode;

/// Bound endpoint metadata for an active Radmin VPN assisted mapping.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RadminShareEndpoint {
    /// Wire index (`0..=7`).
    pub index: u16,
    /// Profile mapping key (e.g. `"game"`).
    pub mapping_key: String,
    /// Transport protocol (`Protocol::Tcp`).
    pub protocol: Protocol,
    /// Host's `26.0.0.0/8` Radmin IPv4 address.
    pub radmin_ipv4: Ipv4Addr,
    /// Exposed TCP port on the Radmin adapter.
    pub public_port: u16,
    /// Actual bound listener socket address.
    pub bound_listener_addr: SocketAddr,
}

impl RadminShareEndpoint {
    /// Convert to a [`PublicMappingEndpoint`] for [`crate::lifecycle::EngineStatusSnapshot`].
    pub fn to_public_mapping_endpoint(&self) -> PublicMappingEndpoint {
        PublicMappingEndpoint {
            index: self.index,
            mapping_key: self.mapping_key.clone(),
            protocol: self.protocol,
            relay_host: self.radmin_ipv4.to_string(),
            public_port: self.public_port,
        }
    }
}

/// Bounded TCP forwarder exposing enabled mappings on the host's Radmin VPN IPv4 (`ADR-024`).
#[derive(Debug)]
pub struct RadminForwarder {
    inner: OverlayTcpForwarder,
    endpoints: Vec<RadminShareEndpoint>,
}

impl RadminForwarder {
    /// Start Radmin TCP forwarder listeners for all enabled TCP mappings in `target_table`.
    pub fn start(
        target_table: &ValidatedLocalTargetTable,
        node_status: &RadminNodeStatus,
        bind_mode: RadminBindMode,
        max_tcp_flows: u16,
    ) -> Result<Self, RadminError> {
        let radmin_ipv4 = node_status.require_ready()?;
        let inner = OverlayTcpForwarder::start(target_table, radmin_ipv4, bind_mode, max_tcp_flows)
            .map_err(|err| match err {
                OverlayForwarderError::NoEnabledTcpMappings => RadminError::NoEnabledTcpMappings,
                OverlayForwarderError::ListenerBindFailed {
                    mapping_key,
                    bind_addr,
                    reason,
                } => RadminError::ListenerBindFailed {
                    mapping_key,
                    bind_addr,
                    reason,
                },
            })?;

        let endpoints = inner
            .mappings()
            .iter()
            .map(|m| RadminShareEndpoint {
                index: m.index,
                mapping_key: m.mapping_key.clone(),
                protocol: m.protocol,
                radmin_ipv4,
                public_port: m.public_port,
                bound_listener_addr: m.bound_listener_addr,
            })
            .collect();

        Ok(Self { inner, endpoints })
    }

    /// Borrow bound Radmin endpoints.
    pub fn endpoints(&self) -> &[RadminShareEndpoint] {
        &self.endpoints
    }

    /// Read current traffic metrics.
    pub fn metrics(&self) -> OverlayForwarderMetrics {
        self.inner.metrics()
    }

    /// Build a [`PlayersSeenSnapshot`] (`FR-012`, `UX-002`).
    pub fn players_seen_snapshot(&self) -> PlayersSeenSnapshot {
        self.inner.players_seen_snapshot()
    }

    /// Stop all forwarder listener threads cleanly.
    pub fn stop(&mut self) {
        self.inner.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_windows_netsh_radmin_section() {
        let sample = r#"
Configuration for interface "Ethernet"
    DHCP enabled:                         Yes
    IP Address:                           192.168.1.42

Configuration for interface "Radmin VPN"
    DHCP enabled:                         Yes
    IP Address:                           26.88.14.9
    Subnet Prefix:                        26.0.0.0/8 (mask 255.0.0.0)

Configuration for interface "Loopback Pseudo-Interface 1"
    IP Address:                           127.0.0.1
"#;
        let parsed = parse_netsh_ipv4_addresses(sample);
        assert!(parsed.is_ok());
        if let Ok(status) = parsed {
            assert!(status.adapter_present);
            assert_eq!(status.adapter_name.as_deref(), Some("Radmin VPN"));
            assert_eq!(status.radmin_ipv4, Some(Ipv4Addr::new(26, 88, 14, 9)));
            assert_eq!(status.require_ready(), Ok(Ipv4Addr::new(26, 88, 14, 9)));
        }
    }

    #[test]
    fn detects_disconnected_missing_and_non_26_ips() {
        let disconnected = "Configuration for interface \"Radmin VPN\"\n    DHCP enabled: Yes\n";
        let res = parse_netsh_ipv4_addresses(disconnected).and_then(|s| s.require_ready());
        assert_eq!(res, Err(RadminError::NotConnected));

        let missing = "Configuration for interface \"Ethernet\"\n    IP Address: 192.168.1.2\n";
        let res = parse_netsh_ipv4_addresses(missing).and_then(|s| s.require_ready());
        assert_eq!(res, Err(RadminError::AdapterNotFound));

        let wrong_cidr =
            "Configuration for interface \"Radmin VPN\"\n    IP Address: 169.254.1.2\n";
        let res = parse_netsh_ipv4_addresses(wrong_cidr).and_then(|s| s.require_ready());
        assert_eq!(res, Err(RadminError::NotConnected));
    }
}
