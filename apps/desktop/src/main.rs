//! Standalone native desktop application executable for Game Tunnel Tooling (GTT)
//! (`T-070`, `T-073`, `T-080`–`T-088`, `T-100`, `T-101`, `T-102`, `ADR-005`, `DESIGN.md`).
//!
//! Runs directly as a pure-Rust native GUI application (`eframe`/`egui` + AccessKit) calling
//! [`EngineBridge`] in-process with **zero HTML, zero CSS/JS, zero WebView2, and zero browser
//! launching**. Also provides non-interactive CLI subcommands (`--self-check`, `--verify-webview2`,
//! `--install-per-user`, `--uninstall-per-user`) and a `--headless` / `--no-open` JSON-only
//! loopback API mode for Linux `systemd` and automated E2E tests.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::env;
use std::fs;
use std::io::Write;
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::ExitCode;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use gtt_desktop::engine_bridge::{load_bundled_profiles, EngineBridge};
use gtt_desktop::http_server::{
    generate_session_token, is_allowed_loopback_origin, is_headless_session_request_allowed,
    read_http_request, verify_session_token, HttpReadError,
};
use gtt_desktop::packaging::{
    verify_manifest_as_invoker, PerUserInstaller, PerUserPaths, UninstallOptions, Uninstaller,
    WebView2Probe, APPLICATION_MANIFEST_XML,
};
use gtt_desktop::ui::theme::verify_design_contrast_pairs;

fn flag_value<'a>(args: &'a [String], flag: &str) -> Option<&'a str> {
    args.windows(2)
        .find(|w| w.first().map(String::as_str) == Some(flag))
        .and_then(|w| w.get(1))
        .map(String::as_str)
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();

    // 1. `--self-check`: verify `asInvoker` manifest, bundled game profiles, and WCAG AA tokens.
    if args.iter().any(|a| a == "--self-check") {
        if let Err(e) = verify_manifest_as_invoker(APPLICATION_MANIFEST_XML) {
            eprintln!("[ERROR] Self-check failed: {e}");
            return ExitCode::FAILURE;
        }
        if let Err(e) = verify_design_contrast_pairs() {
            eprintln!("[ERROR] Self-check failed: {e}");
            return ExitCode::FAILURE;
        }
        let profiles = load_bundled_profiles();
        if profiles.is_empty() {
            eprintln!("[ERROR] Self-check failed: no bundled game profiles loaded");
            return ExitCode::FAILURE;
        }
        println!(
            "{{\"status\":\"ok\",\"version\":{:?},\"ui_mode\":\"native_egui\",\"execution_level\":\"asInvoker\",\"profiles\":{}}}",
            env!("CARGO_PKG_VERSION"),
            profiles.len()
        );
        return ExitCode::SUCCESS;
    }

    // 2. `--verify-webview2`: keep structured probe CLI for installer/packaging compatibility.
    if args.iter().any(|a| a == "--verify-webview2") {
        let probe = WebView2Probe::from_host_system();
        let status = probe.evaluate();
        match serde_json::to_string_pretty(&status) {
            Ok(json) => {
                println!("{json}");
                return ExitCode::SUCCESS;
            }
            Err(e) => {
                eprintln!("[ERROR] Failed to serialize WebView2 status: {e}");
                return ExitCode::FAILURE;
            }
        }
    }

    // 3. `--install-per-user <localappdata_dir> [--version <ver>]` (`T-100`, `INST-001`, `SEC-012`).
    if let Some(base_dir) = flag_value(&args, "--install-per-user") {
        let version = flag_value(&args, "--version").unwrap_or("0.1.0");
        let paths = match PerUserPaths::from_local_app_data(Path::new(base_dir)) {
            Ok(p) => p,
            Err(e) => {
                eprintln!("[ERROR] Invalid per-user install path: {e}");
                return ExitCode::FAILURE;
            }
        };
        let current_exe = match env::current_exe() {
            Ok(p) => p,
            Err(e) => {
                eprintln!("[ERROR] Could not resolve current executable path: {e}");
                return ExitCode::FAILURE;
            }
        };
        let binary_bytes = match fs::read(&current_exe) {
            Ok(b) => b,
            Err(e) => {
                eprintln!("[ERROR] Could not read current executable bytes: {e}");
                return ExitCode::FAILURE;
            }
        };
        let probe = WebView2Probe::from_host_system();
        match PerUserInstaller::install(&paths, version, &binary_bytes, &probe) {
            Ok(receipt) => {
                if let Ok(json) = serde_json::to_string_pretty(&receipt) {
                    println!("{json}");
                }
                return ExitCode::SUCCESS;
            }
            Err(e) => {
                eprintln!("[ERROR] Per-user installation failed: {e}");
                return ExitCode::FAILURE;
            }
        }
    }

    // 4. `--uninstall-per-user <localappdata_dir> [--remove-user-data]` (`T-102`, `INST-004`, `SRV-010`).
    if let Some(base_dir) = flag_value(&args, "--uninstall-per-user") {
        let remove_user_data = args.iter().any(|a| a == "--remove-user-data");
        let paths = match PerUserPaths::from_local_app_data(Path::new(base_dir)) {
            Ok(p) => p,
            Err(e) => {
                eprintln!("[ERROR] Invalid per-user uninstall path: {e}");
                return ExitCode::FAILURE;
            }
        };
        let options = UninstallOptions { remove_user_data };
        match Uninstaller::uninstall(&paths, options, |_| {}) {
            Ok(report) => {
                if let Ok(json) = serde_json::to_string_pretty(&report) {
                    println!("{json}");
                }
                return ExitCode::SUCCESS;
            }
            Err(e) => {
                eprintln!("[ERROR] Per-user uninstallation failed: {e}");
                return ExitCode::FAILURE;
            }
        }
    }

    // 5. Initialize in-process EngineBridge coordinator (`T-070`, `T-073`, `contracts.md` §13).
    let bridge = match EngineBridge::new() {
        Ok(b) => Arc::new(b),
        Err(e) => {
            eprintln!("[ERROR] Could not initialize EngineBridge: {e}");
            return ExitCode::FAILURE;
        }
    };
    let agent_stop = bridge.start_host_agent_worker();

    // 6. Headless JSON API mode (`--headless` / `--no-open`) for Linux systemd & E2E tests.
    let headless = args.iter().any(|a| a == "--headless" || a == "--no-open");
    if headless {
        let code = run_headless_api(&args, Arc::clone(&bridge));
        agent_stop.store(true, Ordering::Relaxed);
        return code;
    }

    // 7. Default mode: launch pure-Rust native standalone GUI window (zero HTML / zero browser).
    let result = gtt_desktop::ui::run_native_app(Arc::clone(&bridge));
    agent_stop.store(true, Ordering::Relaxed);
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("[ERROR] {e}");
            ExitCode::FAILURE
        }
    }
}

fn run_headless_api(args: &[String], bridge: Arc<EngineBridge>) -> ExitCode {
    let allow_lan_ui = args.iter().any(|a| a == "--allow-lan-ui");
    let bind_host = flag_value(args, "--host").unwrap_or("127.0.0.1");
    let target_port: Option<u16> = flag_value(args, "--port").and_then(|p| p.parse().ok());

    if !matches!(bind_host, "127.0.0.1" | "localhost" | "::1") && !allow_lan_ui {
        eprintln!(
            "[ERROR] Refusing to bind headless API to non-loopback host '{bind_host}' without --allow-lan-ui (PNL-008)."
        );
        return ExitCode::FAILURE;
    }

    let listener = match target_port {
        Some(p) => match TcpListener::bind((bind_host, p)) {
            Ok(l) => l,
            Err(e) => {
                eprintln!("[ERROR] Could not bind to requested host {bind_host}:{p}: {e}");
                return ExitCode::FAILURE;
            }
        },
        None => {
            let mut bound = None;
            for p in 5173..=5180 {
                if let Ok(l) = TcpListener::bind((bind_host, p)) {
                    bound = Some(l);
                    break;
                }
            }
            match bound {
                Some(l) => l,
                None => match TcpListener::bind((bind_host, 0)) {
                    Ok(l) => l,
                    Err(e) => {
                        eprintln!("[ERROR] Could not bind listener on {bind_host}: {e}");
                        return ExitCode::FAILURE;
                    }
                },
            }
        }
    };

    let local_addr = match listener.local_addr() {
        Ok(addr) => addr,
        Err(e) => {
            eprintln!("[ERROR] Could not get local address: {e}");
            return ExitCode::FAILURE;
        }
    };

    let port = local_addr.port();
    let url = format!("http://{bind_host}:{port}");
    let session_token = Arc::new(generate_session_token());

    println!("[INFO] GTT headless JSON API listening on {url}");
    println!("Engine API URL: {url}");

    for stream_res in listener.incoming() {
        match stream_res {
            Ok(stream) => {
                let bridge_clone = Arc::clone(&bridge);
                let token_clone = Arc::clone(&session_token);
                thread::spawn(move || {
                    handle_headless_connection(stream, &bridge_clone, port, &token_clone);
                });
            }
            Err(e) => {
                eprintln!("[WARN] Failed to accept stream: {e}");
            }
        }
    }

    ExitCode::SUCCESS
}

fn handle_headless_connection(
    mut stream: TcpStream,
    bridge: &EngineBridge,
    bound_port: u16,
    session_token: &str,
) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));

    let req = match read_http_request(&mut stream) {
        Ok(r) => r,
        Err(e) => {
            let (status, msg) = match e {
                HttpReadError::PayloadTooLarge { .. } => {
                    ("413 Payload Too Large", "413 Payload Too Large")
                }
                HttpReadError::HeaderTooLarge => (
                    "431 Request Header Fields Too Large",
                    "431 Request Header Fields Too Large",
                ),
                _ => ("400 Bad Request", "400 Bad Request"),
            };
            let resp = format!(
                "HTTP/1.1 {status}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{msg}",
                msg.len()
            );
            let _ = stream.write_all(resp.as_bytes());
            return;
        }
    };

    let method = req.method.as_str();
    let clean_path = req.path.as_str();

    // 1. JSON health root (zero HTML).
    if clean_path == "/" && matches!(method, "GET" | "HEAD") {
        let body =
            b"{\"status\":\"ok\",\"mode\":\"headless\",\"engine_api\":\"/api/engine/status\"}";
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nX-Content-Type-Options: nosniff\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
            body.len()
        );
        let _ = stream.write_all(resp.as_bytes());
        if method == "GET" {
            let _ = stream.write_all(body);
        }
        return;
    }

    // 2. Non-browser headless session bootstrap endpoint (rejects any Origin header, `PNL-008`).
    if clean_path == "/api/session" && matches!(method, "GET" | "HEAD") {
        if !is_headless_session_request_allowed(req.origin.as_deref()) {
            let msg = b"{\"error\":\"browser origin not allowed on headless session endpoint\"}";
            let resp = format!(
                "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nX-Content-Type-Options: nosniff\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
                msg.len()
            );
            let _ = stream.write_all(resp.as_bytes());
            if method == "GET" {
                let _ = stream.write_all(msg);
            }
            return;
        }
        let body = format!(
            "{{\"status\":\"ok\",\"mode\":\"headless\",\"session_token\":\"{session_token}\"}}"
        );
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nX-Content-Type-Options: nosniff\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
            body.len()
        );
        let _ = stream.write_all(resp.as_bytes());
        if method == "GET" {
            let _ = stream.write_all(body.as_bytes());
        }
        return;
    }

    // 3. Engine API endpoints (`/api/engine/*`, `contracts.md` §13, `PNL-008`).
    if clean_path.starts_with("/api/engine") {
        let origin_ref = req.origin.as_deref();
        if !is_allowed_loopback_origin(origin_ref, bound_port) {
            let msg = b"{\"error\":\"origin not allowed\"}";
            let resp = format!(
                "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nX-Content-Type-Options: nosniff\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
                msg.len()
            );
            let _ = stream.write_all(resp.as_bytes());
            let _ = stream.write_all(msg);
            return;
        }
        let cors_header = match origin_ref {
            Some(origin) => format!(
                "Access-Control-Allow-Origin: {origin}\r\nVary: Origin\r\nAccess-Control-Allow-Methods: GET, POST, DELETE, OPTIONS\r\nAccess-Control-Allow-Headers: Content-Type, Authorization, X-GTT-Session\r\n"
            ),
            None => String::new(),
        };
        if method == "OPTIONS" {
            let resp = format!(
                "HTTP/1.1 204 No Content\r\n{cors_header}X-Content-Type-Options: nosniff\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            let _ = stream.write_all(resp.as_bytes());
            return;
        }
        if !verify_session_token(req.session_token.as_deref(), session_token) {
            let msg = b"{\"error\":\"missing or invalid X-GTT-Session token\"}";
            let resp = format!(
                "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\n{cors_header}X-Content-Type-Options: nosniff\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
                msg.len()
            );
            let _ = stream.write_all(resp.as_bytes());
            if method != "HEAD" {
                let _ = stream.write_all(msg);
            }
            return;
        }
        let (status, content_type, body) =
            bridge.handle_http_request(method, clean_path, &req.body);
        let status_text = match status {
            200 => "OK",
            201 => "Created",
            204 => "No Content",
            400 => "Bad Request",
            401 => "Unauthorized",
            403 => "Forbidden",
            404 => "Not Found",
            502 => "Bad Gateway",
            _ => "Internal Server Error",
        };
        let header = format!(
            "HTTP/1.1 {status} {status_text}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n{cors_header}X-Content-Type-Options: nosniff\r\nCache-Control: no-store\r\nReferrer-Policy: no-referrer\r\nConnection: close\r\n\r\n",
            body.len()
        );
        let _ = stream.write_all(header.as_bytes());
        if method != "HEAD" {
            let _ = stream.write_all(&body);
        }
        return;
    }

    let msg = b"{\"error\":\"not_found\"}";
    let resp = format!(
        "HTTP/1.1 404 Not Found\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        msg.len()
    );
    let _ = stream.write_all(resp.as_bytes());
    if method != "HEAD" {
        let _ = stream.write_all(msg);
    }
}
