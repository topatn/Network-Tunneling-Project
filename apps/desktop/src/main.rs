//! Standalone native Windows desktop application executable for Game Tunnel Tooling (GTT)
//! (`T-070`, `T-073`, `T-080`, `T-081`, `T-100`, `T-101`, `T-102`, `ADR-005`, `DESIGN.md`).
//!
//! Embeds all frontend assets (HTML, tokens.css, app.css, app.js) and the Windows `asInvoker`
//! application manifest into the binary, provides CLI entrypoints for per-user installation,
//! WebView2 runtime detection, startup self-checks, and clean uninstallation, and hosts an
//! in-memory loopback HTTP server and Engine bridge on `127.0.0.1` for the standalone WebView2/Edge window.

use std::env;
use std::fs;
use std::io::Write;
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::{Command, ExitCode};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use gtt_desktop::engine_bridge::EngineBridge;
use gtt_desktop::http_server::{
    generate_session_token, inject_session_meta, is_allowed_loopback_origin, read_http_request,
    verify_session_token, HttpReadError,
};
use gtt_desktop::packaging::{
    verify_manifest_as_invoker, PerUserInstaller, PerUserPaths, UninstallOptions, Uninstaller,
    WebView2Probe, APPLICATION_MANIFEST_XML,
};

const INDEX_HTML: &str = include_str!("../index.html");
const TOKENS_CSS: &str = include_str!("tokens.css");
const APP_CSS: &str = include_str!("app.css");
const APP_JS: &str = include_str!("app.js");
const PANEL_EXT_JS: &str = include_str!("panel-ext.js");

fn flag_value<'a>(args: &'a [String], flag: &str) -> Option<&'a str> {
    args.windows(2)
        .find(|w| w.first().map(String::as_str) == Some(flag))
        .and_then(|w| w.get(1))
        .map(String::as_str)
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();

    // 1. `--self-check`: verify embedded assets + `asInvoker` manifest policy (`T-100`, `T-101`).
    if args.iter().any(|a| a == "--self-check") {
        if let Err(e) = verify_manifest_as_invoker(APPLICATION_MANIFEST_XML) {
            eprintln!("[ERROR] Self-check failed: {e}");
            return ExitCode::FAILURE;
        }
        if INDEX_HTML.is_empty()
            || TOKENS_CSS.is_empty()
            || APP_CSS.is_empty()
            || APP_JS.is_empty()
            || PANEL_EXT_JS.is_empty()
        {
            eprintln!("[ERROR] Self-check failed: embedded UI assets are empty");
            return ExitCode::FAILURE;
        }
        println!(
            "{{\"status\":\"ok\",\"version\":{:?},\"execution_level\":\"asInvoker\"}}",
            env!("CARGO_PKG_VERSION")
        );
        return ExitCode::SUCCESS;
    }

    // 2. `--verify-webview2`: probe Evergreen WebView2 runtime status (`T-100`, `INST-005`).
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

    // 3. `--install-per-user <localappdata_dir> [--version <ver>]`: install per-user (`T-100`, `INST-001`, `SEC-012`).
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

    let no_open = args.iter().any(|a| a == "--no-open" || a == "--headless");
    let allow_lan_ui = args.iter().any(|a| a == "--allow-lan-ui");
    let bind_host = flag_value(&args, "--host").unwrap_or("127.0.0.1");
    let target_port: Option<u16> = flag_value(&args, "--port").and_then(|p| p.parse().ok());

    if !matches!(bind_host, "127.0.0.1" | "localhost" | "::1") && !allow_lan_ui {
        eprintln!(
            "[ERROR] Refusing to bind desktop shell to non-loopback host '{bind_host}' without --allow-lan-ui (PNL-008)."
        );
        return ExitCode::FAILURE;
    }

    // 5. Initialize EngineBridge coordinator (`T-070`, `T-073`, `contracts.md` §13)
    let bridge = match EngineBridge::new() {
        Ok(b) => Arc::new(b),
        Err(e) => {
            eprintln!("[ERROR] Could not initialize EngineBridge: {e}");
            return ExitCode::FAILURE;
        }
    };

    // Bind listener (try target port, then 5173..=5180, then auto-assigned 0)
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
    let agent_stop = bridge.start_host_agent_worker();

    println!("\n======================================================");
    println!(" Game Tunnel Tooling (GTT) Desktop Shell Running!     ");
    println!(" Web UI URL: {url}                                    ");
    println!(" Engine API: {url}/api/engine/status                  ");
    println!(" Keep this console window open while using GTT.       ");
    println!(" Press Ctrl+C to stop.                                ");
    println!("======================================================\n");

    // Launch standalone window in app mode if requested
    if !no_open {
        launch_window(&url);
    } else {
        println!("[INFO] Running in headless mode (--no-open). Access via {url}");
    }

    // Serve incoming connections on listener
    for stream_res in listener.incoming() {
        match stream_res {
            Ok(stream) => {
                let bridge_clone = Arc::clone(&bridge);
                let token_clone = Arc::clone(&session_token);
                thread::spawn(move || {
                    handle_connection(stream, &bridge_clone, port, &token_clone);
                });
            }
            Err(e) => {
                eprintln!("[WARN] Failed to accept stream: {e}");
            }
        }
    }

    agent_stop.store(true, Ordering::Relaxed);
    ExitCode::SUCCESS
}

fn handle_connection(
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

    // 1. Dispatch Engine API endpoints (`/api/engine/*`, `contracts.md` §13, `PNL-008`)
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
        let content_len = body.len();
        let header = format!(
            "HTTP/1.1 {status} {status_text}\r\nContent-Type: {content_type}\r\nContent-Length: {content_len}\r\n{cors_header}X-Content-Type-Options: nosniff\r\nCache-Control: no-store\r\nReferrer-Policy: no-referrer\r\nConnection: close\r\n\r\n"
        );
        let _ = stream.write_all(header.as_bytes());
        if method != "HEAD" {
            let _ = stream.write_all(&body);
        }
        return;
    }

    if method != "GET" && method != "HEAD" {
        let response = "HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n";
        let _ = stream.write_all(response.as_bytes());
        return;
    }

    // 2. Dispatch embedded static frontend assets
    if matches!(clean_path, "/" | "/index.html") {
        let rendered = inject_session_meta(INDEX_HTML, session_token);
        let header = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nReferrer-Policy: no-referrer\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
            rendered.len()
        );
        let _ = stream.write_all(header.as_bytes());
        if method == "GET" {
            let _ = stream.write_all(rendered.as_bytes());
        }
        return;
    }

    let (content_type, body) = match clean_path {
        "/src/tokens.css" => ("text/css; charset=utf-8", TOKENS_CSS),
        "/src/app.css" => ("text/css; charset=utf-8", APP_CSS),
        "/src/app.js" => ("application/javascript; charset=utf-8", APP_JS),
        "/src/panel-ext.js" => ("application/javascript; charset=utf-8", PANEL_EXT_JS),
        _ => {
            let response = "HTTP/1.1 404 Not Found\r\nContent-Length: 13\r\n\r\n404 Not Found";
            let _ = stream.write_all(response.as_bytes());
            return;
        }
    };

    let content_len = body.len();
    let header = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {content_len}\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n"
    );

    let _ = stream.write_all(header.as_bytes());
    if method == "GET" {
        let _ = stream.write_all(body.as_bytes());
    }
}

fn launch_window(url: &str) {
    if cfg!(windows) {
        let edge_paths = [
            "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe",
            "C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe",
        ];

        let user_data_dir = env::var("LOCALAPPDATA")
            .map(|p| Path::new(&p).join("GTT").join("webview-profile"))
            .unwrap_or_else(|_| env::temp_dir().join("gtt-webview-profile"));

        let _ = fs::create_dir_all(&user_data_dir);
        let user_data_arg = format!("--user-data-dir={}", user_data_dir.display());

        for path in edge_paths {
            if Path::new(path).exists() {
                println!("[INFO] Opening GTT standalone window via WebView2/Edge...");
                let app_arg = format!("--app={url}");
                if Command::new(path)
                    .args([
                        &app_arg,
                        &user_data_arg,
                        "--window-size=980,720",
                        "--no-first-run",
                        "--no-default-browser-check",
                    ])
                    .spawn()
                    .is_ok()
                {
                    return;
                }
            }
        }

        // Windows fallback: system browser
        println!("[INFO] Opening in default web browser: {url}");
        let _ = Command::new("cmd").args(["/c", "start", url]).spawn();
    } else {
        // Linux / Unix desktop environments: try app-mode browser first, then xdg-open
        let linux_app_browsers = [
            "google-chrome",
            "chromium-browser",
            "chromium",
            "microsoft-edge",
            "brave-browser",
        ];
        let app_arg = format!("--app={url}");
        for browser in linux_app_browsers {
            if Command::new(browser)
                .args([&app_arg, "--window-size=980,720", "--no-first-run"])
                .spawn()
                .is_ok()
            {
                println!("[INFO] Opening GTT standalone window via {browser}...");
                return;
            }
        }

        println!("[INFO] Opening in default web browser via xdg-open: {url}");
        let _ = Command::new("xdg-open").arg(url).spawn();
    }
}
