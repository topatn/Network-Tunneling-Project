//! Shared bounded TCP overlay forwarder used by both Tailscale Node Sharing (`ADR-022`) and
//! Radmin VPN assisted mode (`ADR-024`).
//!
//! Binds listeners strictly for enabled TCP mappings in [`ValidatedLocalTargetTable`] on the
//! chosen overlay IPv4 address (or a loopback address in tests) and forwards accepted streams to
//! the host's configured local target (`127.0.0.1:25565`). Peer source IP addresses are kept only
//! in a bounded in-memory set (`MAX_OVERLAY_PEERS_TRACKED`) to compute `distinct_sources` and are
//! never logged or persisted (`PRIV-002`, `INV-5`).

use std::collections::HashSet;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use gtt_protocol::Protocol;

use crate::lifecycle::{PlayersSeenSnapshot, OBSERVED_TRAFFIC_LABEL};
use crate::target_policy::ValidatedLocalTargetTable;
use crate::tcp::{
    bridge_engine_tcp_streams, DEFAULT_ENGINE_TCP_IO_TIMEOUT, DEFAULT_LOCAL_DIAL_TIMEOUT,
};

/// Maximum distinct peer source IPs tracked in memory per overlay session (`AGENTS.md` §4).
pub const MAX_OVERLAY_PEERS_TRACKED: usize = 256;

/// Listener bind mode for [`OverlayTcpForwarder`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OverlayBindMode {
    /// Production mode: bind on `overlay_ipv4:<mapping_local_port>`.
    OverlayInterface,
    /// Production mode with an explicit overlay listen port for the primary TCP mapping
    /// (`overlay_ipv4:<bind_port>`), while forwarding to the local server's configured target
    /// (`127.0.0.1:<mapping_local_port>`). Allows Tailscale and Radmin forwarders to run
    /// concurrently on separate ports.
    OverlayInterfaceWithPort {
        /// Overlay TCP listen port (`1024..=65535`).
        bind_port: u16,
    },
    /// Integration-test mode: bind on `bind_ip:bind_port` (e.g. `127.0.0.1:0`).
    LoopbackForTest {
        /// Loopback IP to bind.
        bind_ip: Ipv4Addr,
        /// Port to bind (`0` for ephemeral).
        bind_port: u16,
    },
}

/// One bound listener owned by [`OverlayTcpForwarder`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundOverlayMapping {
    /// Wire index (`0..=7`).
    pub index: u16,
    /// Profile mapping key (e.g. `"game"`).
    pub mapping_key: String,
    /// Transport protocol (`Protocol::Tcp`).
    pub protocol: Protocol,
    /// Advertised overlay port.
    pub public_port: u16,
    /// Actual OS socket address bound by the listener.
    pub bound_listener_addr: SocketAddr,
}

/// Live traffic counters tracked by [`OverlayTcpForwarder`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OverlayForwarderMetrics {
    /// Currently open TCP streams from overlay peers to the local game server.
    pub active_tcp_flows: u32,
    /// Distinct peer IP count observed during this session (capped at [`MAX_OVERLAY_PEERS_TRACKED`]).
    pub distinct_sources: u32,
    /// Total connections that dialed the local target successfully.
    pub total_connected: u64,
    /// Total connections refused (local target unreachable or flow cap reached).
    pub total_refused: u64,
    /// Total bytes forwarded from peers to the local server.
    pub bytes_to_local: u64,
    /// Total bytes forwarded from the local server to peers.
    pub bytes_from_local: u64,
}

/// Failure when starting [`OverlayTcpForwarder`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OverlayForwarderError {
    /// No TCP mappings are enabled in [`ValidatedLocalTargetTable`].
    NoEnabledTcpMappings,
    /// Binding a TCP listener failed.
    ListenerBindFailed {
        /// Mapping key that failed to bind.
        mapping_key: String,
        /// Target socket address.
        bind_addr: SocketAddr,
        /// OS error message.
        reason: String,
    },
}

#[derive(Debug, Default)]
struct SharedOverlayMetrics {
    active_tcp_flows: u32,
    distinct_peers: HashSet<IpAddr>,
    total_connected: u64,
    total_refused: u64,
    bytes_to_local: u64,
    bytes_from_local: u64,
}

/// Bounded TCP forwarder bridging an overlay interface to host-local targets.
pub struct OverlayTcpForwarder {
    mappings: Vec<BoundOverlayMapping>,
    stop_flag: Arc<AtomicBool>,
    metrics: Arc<Mutex<SharedOverlayMetrics>>,
    accept_threads: Vec<JoinHandle<()>>,
}

impl fmt::Debug for OverlayTcpForwarder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OverlayTcpForwarder")
            .field("mappings", &self.mappings)
            .field("stopped", &self.stop_flag.load(Ordering::SeqCst))
            .field("metrics", &self.metrics())
            .finish()
    }
}

impl OverlayTcpForwarder {
    /// Start listeners for every enabled TCP mapping in `target_table`.
    pub fn start(
        target_table: &ValidatedLocalTargetTable,
        overlay_ipv4: Ipv4Addr,
        bind_mode: OverlayBindMode,
        max_tcp_flows: u16,
    ) -> Result<Self, OverlayForwarderError> {
        let max_flows = u32::from(max_tcp_flows.clamp(1, 4096));
        let enabled_tcp: Vec<_> = target_table
            .targets()
            .into_iter()
            .enumerate()
            .filter(|(_, m)| m.enabled() && m.protocol() == Protocol::Tcp)
            .collect();

        if enabled_tcp.is_empty() {
            return Err(OverlayForwarderError::NoEnabledTcpMappings);
        }

        let stop_flag = Arc::new(AtomicBool::new(false));
        let metrics = Arc::new(Mutex::new(SharedOverlayMetrics::default()));
        let mut mappings = Vec::with_capacity(enabled_tcp.len());
        let mut accept_threads = Vec::with_capacity(enabled_tcp.len());

        for (pos, (idx, mapping)) in enabled_tcp.into_iter().enumerate() {
            let local_target_addr = mapping.local_addr();
            let desired_bind_addr = match bind_mode {
                OverlayBindMode::OverlayInterface => {
                    SocketAddr::new(IpAddr::V4(overlay_ipv4), local_target_addr.port())
                }
                OverlayBindMode::OverlayInterfaceWithPort { bind_port } => {
                    let listen_port = if pos == 0 {
                        bind_port
                    } else {
                        local_target_addr.port()
                    };
                    SocketAddr::new(IpAddr::V4(overlay_ipv4), listen_port)
                }
                OverlayBindMode::LoopbackForTest { bind_ip, bind_port } => {
                    SocketAddr::new(IpAddr::V4(bind_ip), bind_port)
                }
            };

            let listener = TcpListener::bind(desired_bind_addr).map_err(|err| {
                stop_flag.store(true, Ordering::SeqCst);
                OverlayForwarderError::ListenerBindFailed {
                    mapping_key: mapping.mapping_key().to_owned(),
                    bind_addr: desired_bind_addr,
                    reason: err.to_string(),
                }
            })?;

            let bound_addr = listener.local_addr().map_err(|err| {
                stop_flag.store(true, Ordering::SeqCst);
                OverlayForwarderError::ListenerBindFailed {
                    mapping_key: mapping.mapping_key().to_owned(),
                    bind_addr: desired_bind_addr,
                    reason: err.to_string(),
                }
            })?;

            let _ = listener.set_nonblocking(true);

            let public_port = match bind_mode {
                OverlayBindMode::OverlayInterface => local_target_addr.port(),
                OverlayBindMode::OverlayInterfaceWithPort { bind_port } => {
                    if pos == 0 {
                        bind_port
                    } else {
                        local_target_addr.port()
                    }
                }
                OverlayBindMode::LoopbackForTest { .. } => bound_addr.port(),
            };

            mappings.push(BoundOverlayMapping {
                index: mapping
                    .wire_index()
                    .unwrap_or_else(|| u16::try_from(idx).unwrap_or(0)),
                mapping_key: mapping.mapping_key().to_owned(),
                protocol: Protocol::Tcp,
                public_port,
                bound_listener_addr: bound_addr,
            });

            let thread_stop = Arc::clone(&stop_flag);
            let thread_metrics = Arc::clone(&metrics);
            accept_threads.push(thread::spawn(move || {
                run_accept_loop(
                    listener,
                    local_target_addr,
                    max_flows,
                    thread_stop,
                    thread_metrics,
                );
            }));
        }

        Ok(Self {
            mappings,
            stop_flag,
            metrics,
            accept_threads,
        })
    }

    /// Borrow all bound overlay mappings.
    pub fn mappings(&self) -> &[BoundOverlayMapping] {
        &self.mappings
    }

    /// Snapshot current traffic metrics.
    pub fn metrics(&self) -> OverlayForwarderMetrics {
        let Ok(guard) = self.metrics.lock() else {
            return OverlayForwarderMetrics::default();
        };
        OverlayForwarderMetrics {
            active_tcp_flows: guard.active_tcp_flows,
            distinct_sources: u32::try_from(guard.distinct_peers.len()).unwrap_or(u32::MAX),
            total_connected: guard.total_connected,
            total_refused: guard.total_refused,
            bytes_to_local: guard.bytes_to_local,
            bytes_from_local: guard.bytes_from_local,
        }
    }

    /// Build a [`PlayersSeenSnapshot`] (`FR-012`, `UX-002`).
    pub fn players_seen_snapshot(&self) -> PlayersSeenSnapshot {
        let m = self.metrics();
        PlayersSeenSnapshot {
            distinct_sources: m.distinct_sources,
            tcp_flows: m.active_tcp_flows,
            udp_flows: 0,
            label: OBSERVED_TRAFFIC_LABEL,
        }
    }

    /// Stop all listener threads cleanly.
    pub fn stop(&mut self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        for ep in &self.mappings {
            let _ = TcpStream::connect_timeout(&ep.bound_listener_addr, Duration::from_millis(50));
        }
        for handle in self.accept_threads.drain(..) {
            let _ = handle.join();
        }
    }
}

impl Drop for OverlayTcpForwarder {
    fn drop(&mut self) {
        self.stop();
    }
}

fn run_accept_loop(
    listener: TcpListener,
    local_target_addr: SocketAddr,
    max_flows: u32,
    stop_flag: Arc<AtomicBool>,
    metrics: Arc<Mutex<SharedOverlayMetrics>>,
) {
    while !stop_flag.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((guest_stream, peer_addr)) => {
                if stop_flag.load(Ordering::SeqCst) {
                    let _ = guest_stream.shutdown(Shutdown::Both);
                    break;
                }

                let mut allow = false;
                if let Ok(mut guard) = metrics.lock() {
                    if guard.active_tcp_flows < max_flows {
                        guard.active_tcp_flows = guard.active_tcp_flows.saturating_add(1);
                        allow = true;
                    } else {
                        guard.total_refused = guard.total_refused.saturating_add(1);
                    }
                }

                if !allow {
                    let _ = guest_stream.shutdown(Shutdown::Both);
                    continue;
                }

                let worker_metrics = Arc::clone(&metrics);
                let peer_ip = peer_addr.ip();
                thread::spawn(move || {
                    bridge_peer(guest_stream, peer_ip, local_target_addr, worker_metrics);
                });
            }
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(10));
            }
            Err(_) => {
                thread::sleep(Duration::from_millis(20));
            }
        }
    }
}

fn bridge_peer(
    guest_stream: TcpStream,
    peer_ip: IpAddr,
    local_target_addr: SocketAddr,
    metrics: Arc<Mutex<SharedOverlayMetrics>>,
) {
    let _ = guest_stream.set_nonblocking(false);
    let _ = guest_stream.set_read_timeout(Some(DEFAULT_ENGINE_TCP_IO_TIMEOUT));
    let _ = guest_stream.set_write_timeout(Some(DEFAULT_ENGINE_TCP_IO_TIMEOUT));

    let Ok(local_stream) =
        TcpStream::connect_timeout(&local_target_addr, DEFAULT_LOCAL_DIAL_TIMEOUT)
    else {
        let _ = guest_stream.shutdown(Shutdown::Both);
        if let Ok(mut guard) = metrics.lock() {
            guard.active_tcp_flows = guard.active_tcp_flows.saturating_sub(1);
            guard.total_refused = guard.total_refused.saturating_add(1);
        }
        return;
    };

    let _ = local_stream.set_read_timeout(Some(DEFAULT_ENGINE_TCP_IO_TIMEOUT));
    let _ = local_stream.set_write_timeout(Some(DEFAULT_ENGINE_TCP_IO_TIMEOUT));

    if let Ok(mut guard) = metrics.lock() {
        guard.total_connected = guard.total_connected.saturating_add(1);
        if guard.distinct_peers.len() < MAX_OVERLAY_PEERS_TRACKED {
            guard.distinct_peers.insert(peer_ip);
        }
    }

    let (to_local, from_local) =
        bridge_engine_tcp_streams(guest_stream, local_stream).unwrap_or((0, 0));

    if let Ok(mut guard) = metrics.lock() {
        guard.active_tcp_flows = guard.active_tcp_flows.saturating_sub(1);
        guard.bytes_to_local = guard.bytes_to_local.saturating_add(to_local);
        guard.bytes_from_local = guard.bytes_from_local.saturating_add(from_local);
    }
}
