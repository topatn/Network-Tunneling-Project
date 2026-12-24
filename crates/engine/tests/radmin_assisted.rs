//! Integration tests for Radmin VPN assisted forwarding and panel secret redaction (`T-131`,
//! `ADR-024`, `PNL-003`).

use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::thread;
use std::time::Duration;

use gtt_engine::{
    redact_diagnostic_text, EngineLifecycle, MappingTargetInput, RadminBindMode,
    SessionConnectivityMode, StaticRadminDetector, StaticTailscaleDetector, TailscaleBindMode,
    REDACTED_INVITATION_MARKER, REDACTED_TOKEN_MARKER,
};
use gtt_profiles::Registry;
use gtt_protocol::EngineSessionState;

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn radmin_assisted_mode_forwards_tcp_over_loopback_and_stops_cleanly() -> TestResult {
    let echo = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let echo_port = echo.local_addr()?.port();
    let echo_thread = thread::spawn(move || {
        if let Ok((mut s, _)) = echo.accept() {
            let mut buf = [0u8; 64];
            if let Ok(n) = s.read(&mut buf) {
                if let Some(slice) = buf.get(..n) {
                    let _ = s.write_all(slice);
                }
            }
        }
    });

    let registry = Registry::load_dir(std::path::Path::new("../../profiles"))?;
    let profile = registry
        .get("minecraft-java")
        .ok_or("missing minecraft-java profile")?;
    let mut engine = EngineLifecycle::configure(
        profile,
        &[MappingTargetInput {
            mapping_key: "game".to_owned(),
            local_host: "127.0.0.1".to_owned(),
            local_port: echo_port,
            enabled: true,
            confirm_non_loopback: false,
        }],
        "0.1.0",
    )
    .map_err(|e| format!("{e:?}"))?;

    let detector = StaticRadminDetector::from_netsh(
        "Configuration for interface \"Radmin VPN\"\n    IP Address: 26.44.55.66\n",
    );
    let endpoints = engine.start_via_radmin_with_bind_mode(
        &detector,
        RadminBindMode::LoopbackForTest {
            bind_ip: Ipv4Addr::LOCALHOST,
            bind_port: 0,
        },
    )?;
    assert_eq!(endpoints.len(), 1);
    let ep = endpoints.first().ok_or("missing endpoint")?;
    assert_eq!(ep.radmin_ipv4, Ipv4Addr::new(26, 44, 55, 66));
    assert_eq!(
        engine.connectivity_mode(),
        SessionConnectivityMode::RadminVpnAssisted
    );
    assert_eq!(engine.get_status().tunnel_state, EngineSessionState::Active);

    let mut client = TcpStream::connect_timeout(&ep.bound_listener_addr, Duration::from_secs(2))?;
    client.write_all(b"ping-radmin")?;
    let mut reply = [0u8; 32];
    let n = client.read(&mut reply)?;
    assert_eq!(reply.get(..n), Some(&b"ping-radmin"[..]));
    drop(client);
    let _ = echo_thread.join();

    thread::sleep(Duration::from_millis(30));
    let seen = engine.poll_overlay_players_seen();
    assert!(seen.distinct_sources >= 1);

    let _ = engine.stop("test_done")?;
    assert_eq!(
        engine.get_status().tunnel_state,
        EngineSessionState::Stopped
    );
    Ok(())
}

#[test]
fn diagnostics_redact_panel_tokens_and_tailscale_invite_urls() {
    let sample = "token=tskey-api-abc123XYZ agent=gtt_ha_secret999 invite=gtt_sinv_joinme42 \
                  url=https://login.tailscale.com/admin/invite/TopSecretInvite \
                  bare gtt_ui_session888";
    let redacted = redact_diagnostic_text(sample);
    assert!(!redacted.contains("tskey-api-abc123XYZ"));
    assert!(!redacted.contains("gtt_ha_secret999"));
    assert!(!redacted.contains("gtt_sinv_joinme42"));
    assert!(!redacted.contains("TopSecretInvite"));
    assert!(!redacted.contains("gtt_ui_session888"));
    assert!(redacted.contains(REDACTED_TOKEN_MARKER));
    assert!(redacted.contains(REDACTED_INVITATION_MARKER));
}

#[test]
fn tailscale_and_radmin_run_simultaneously_on_separate_ports_and_stop_independently() -> TestResult
{
    let echo = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let echo_port = echo.local_addr()?.port();
    let echo_thread = thread::spawn(move || {
        for _ in 0..3 {
            if let Ok((mut s, _)) = echo.accept() {
                let mut buf = [0u8; 64];
                if let Ok(n) = s.read(&mut buf) {
                    if let Some(slice) = buf.get(..n) {
                        let _ = s.write_all(slice);
                    }
                }
            }
        }
    });

    let registry = Registry::load_dir(std::path::Path::new("../../profiles"))?;
    let profile = registry
        .get("minecraft-java")
        .ok_or("missing minecraft-java profile")?;
    let mut engine = EngineLifecycle::configure(
        profile,
        &[MappingTargetInput {
            mapping_key: "game".to_owned(),
            local_host: "127.0.0.1".to_owned(),
            local_port: echo_port,
            enabled: true,
            confirm_non_loopback: false,
        }],
        "0.1.0",
    )
    .map_err(|e| format!("{e:?}"))?;

    let ts_detector = StaticTailscaleDetector::from_json(
        r#"{
            "BackendState": "Running",
            "Self": {
                "ID": "node-dual-1",
                "HostName": "host-pc",
                "DNSName": "host-pc.tailnet.ts.net.",
                "TailscaleIPs": ["100.88.1.10"],
                "Online": true
            }
        }"#,
    );
    let rad_detector = StaticRadminDetector::from_netsh(
        "Configuration for interface \"Radmin VPN\"\n    IP Address: 26.88.1.10\n",
    );

    // Start Tailscale on an ephemeral loopback port, then start Radmin on a separate port.
    let ts_eps = engine.start_via_tailscale_with_bind_mode(
        &ts_detector,
        TailscaleBindMode::LoopbackForTest {
            bind_ip: Ipv4Addr::LOCALHOST,
            bind_port: 0,
        },
    )?;
    let rad_eps = engine.start_via_radmin_with_bind_mode(
        &rad_detector,
        RadminBindMode::LoopbackForTest {
            bind_ip: Ipv4Addr::LOCALHOST,
            bind_port: 0,
        },
    )?;

    assert!(engine.is_tailscale_forwarder_active());
    assert!(engine.is_radmin_forwarder_active());
    assert_eq!(engine.public_endpoints().len(), 2);

    let ts_ep = ts_eps.first().ok_or("missing tailscale endpoint")?;
    let rad_ep = rad_eps.first().ok_or("missing radmin endpoint")?;
    assert_ne!(ts_ep.public_port, rad_ep.public_port);

    // Traffic flows through BOTH forwarders at the same time.
    let mut ts_client =
        TcpStream::connect_timeout(&ts_ep.bound_listener_addr, Duration::from_secs(2))?;
    ts_client.write_all(b"via-tailscale")?;
    let mut buf = [0u8; 32];
    let n = ts_client.read(&mut buf)?;
    assert_eq!(buf.get(..n), Some(&b"via-tailscale"[..]));
    drop(ts_client);

    let mut rad_client =
        TcpStream::connect_timeout(&rad_ep.bound_listener_addr, Duration::from_secs(2))?;
    rad_client.write_all(b"via-radmin-1")?;
    let n = rad_client.read(&mut buf)?;
    assert_eq!(buf.get(..n), Some(&b"via-radmin-1"[..]));
    drop(rad_client);

    // Stopping Tailscale leaves Radmin running and forwarding cleanly.
    assert!(engine.stop_tailscale_forwarder());
    assert!(!engine.is_tailscale_forwarder_active());
    assert!(engine.is_radmin_forwarder_active());
    assert_eq!(engine.get_status().tunnel_state, EngineSessionState::Active);
    assert_eq!(engine.public_endpoints().len(), 1);

    let mut rad_client2 =
        TcpStream::connect_timeout(&rad_ep.bound_listener_addr, Duration::from_secs(2))?;
    rad_client2.write_all(b"via-radmin-2")?;
    let n = rad_client2.read(&mut buf)?;
    assert_eq!(buf.get(..n), Some(&b"via-radmin-2"[..]));
    drop(rad_client2);

    // Stopping the remaining forwarder transitions the session to Stopped.
    assert!(engine.stop_radmin_forwarder());
    assert!(!engine.is_radmin_forwarder_active());
    assert_eq!(
        engine.get_status().tunnel_state,
        EngineSessionState::Stopped
    );
    let _ = echo_thread.join();
    Ok(())
}
