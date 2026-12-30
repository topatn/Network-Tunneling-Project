//! Concrete [`HttpTransport`] implementation backed by the OS-provided `curl` binary
//! (`ADR-024`, `SEC-010`).
//!
//! ## Why `curl` via `--config -` (`stdin`)
//!
//! * Windows 10/11 ships `C:\WINDOWS\system32\curl.exe` backed by Schannel (native OS certificate
//!   store); Linux ships `curl` backed by system TLS. No C compiler (`gcc`/`cmake`/`nasm`) is
//!   required to build `ring`/`aws-lc-rs`, and `openssl` stays banned from `Cargo.lock`
//!   (`deny.toml`).
//! * Every header (including `Authorization`) and URL is fed through `curl --config -` over
//!   `stdin` rather than command-line arguments so bearer tokens never appear in process listings.
//! * Enforces `--proto =https --proto-redir =https` and `--tlsv1.2` by default (never disables
//!   certificate verification). `http://127.0.0.1` / `http://localhost` is permitted **only**
//!   when explicitly enabled via [`ProcessHttpsTransport::new_allow_loopback_http_for_dev`] in
//!   debug builds.

use std::io::{Read, Write};
use std::path::Path;
use std::process::Stdio;

use crate::no_window_command;
use std::thread;
use std::time::{Duration, Instant};

use crate::api_client::{HttpRequest, HttpResponse, HttpTransport, TransportError};

/// Process-backed HTTPS transport using the system `curl` executable.
#[derive(Debug, Clone)]
pub struct ProcessHttpsTransport {
    binary_path: String,
    allow_loopback_http: bool,
}

impl Default for ProcessHttpsTransport {
    fn default() -> Self {
        Self::new()
    }
}

impl ProcessHttpsTransport {
    /// Construct a strict HTTPS-only transport (default for production and Tailscale/Mojang APIs).
    pub fn new() -> Self {
        let win_sys = r"C:\WINDOWS\system32\curl.exe";
        let binary_path = if cfg!(windows) && Path::new(win_sys).is_file() {
            win_sys.to_owned()
        } else {
            "curl".to_owned()
        };
        Self {
            binary_path,
            allow_loopback_http: false,
        }
    }

    /// Construct a transport with an explicit `curl` binary path (strict HTTPS-only).
    pub fn with_binary(path: impl Into<String>) -> Self {
        Self {
            binary_path: path.into(),
            allow_loopback_http: false,
        }
    }

    /// Permit `http://127.0.0.1:...` and `http://localhost:...` for local development/tests only.
    ///
    /// Non-loopback URLs are still strictly required to use `https://`.
    #[cfg(any(debug_assertions, test))]
    pub fn new_allow_loopback_http_for_dev() -> Self {
        let mut t = Self::new();
        t.allow_loopback_http = true;
        t
    }

    fn validate_url(&self, url: &str) -> Result<bool, TransportError> {
        if url.is_empty() || url.len() > 2048 || url.bytes().any(|b| !b.is_ascii_graphic()) {
            return Err(TransportError::Network("invalid request URL".to_owned()));
        }
        if url.starts_with("https://") {
            return Ok(true);
        }
        if self.allow_loopback_http
            && (url.starts_with("http://127.0.0.1:")
                || url.starts_with("http://localhost:")
                || url.starts_with("http://[::1]:"))
        {
            return Ok(false);
        }
        Err(TransportError::Network(
            "URL must start with https:// (SEC-010)".to_owned(),
        ))
    }
}

fn curl_escape_quoted(value: &str) -> Result<String, TransportError> {
    if value.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
        return Err(TransportError::Network(
            "control character in HTTP header or URL".to_owned(),
        ));
    }
    let mut out = String::with_capacity(value.len().saturating_add(4));
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            other => out.push(other),
        }
    }
    Ok(out)
}

fn parse_status_and_headers(
    raw_headers: &[u8],
) -> Result<(u16, Vec<(String, String)>), TransportError> {
    let text = String::from_utf8_lossy(raw_headers);
    let mut last_status = 0u16;
    let mut current_headers = Vec::new();
    let mut final_headers = Vec::new();

    for line in text.lines() {
        let trimmed = line.trim_end_matches('\r');
        if trimmed.is_empty() {
            if last_status != 0 {
                final_headers = std::mem::take(&mut current_headers);
            }
            continue;
        }
        if trimmed.starts_with("HTTP/") {
            let mut parts = trimmed.split_whitespace();
            let _ = parts.next();
            if let Some(code_str) = parts.next() {
                if let Ok(code) = code_str.parse::<u16>() {
                    last_status = code;
                    current_headers.clear();
                }
            }
            continue;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            current_headers.push((k.trim().to_owned(), v.trim().to_owned()));
        }
    }
    if !current_headers.is_empty() && final_headers.is_empty() {
        final_headers = current_headers;
    }
    if !(100..=599).contains(&last_status) {
        return Err(TransportError::Network(
            "missing HTTP status line in response".to_owned(),
        ));
    }
    Ok((last_status, final_headers))
}

fn find_header_body_split(raw: &[u8]) -> Option<usize> {
    // When curl uses `--include`, one or more HTTP header blocks precede the body.
    // Skip any 1xx/redirect blocks until the final `\r\n\r\n`.
    let mut offset = 0usize;
    let mut last_end = None;
    while let Some(slice) = raw.get(offset..) {
        if !slice.starts_with(b"HTTP/") {
            break;
        }
        let Some(pos) = slice.windows(4).position(|w| w == b"\r\n\r\n") else {
            break;
        };
        let end = offset.saturating_add(pos).saturating_add(4);
        last_end = Some(end);
        offset = end;
    }
    last_end
}

impl HttpTransport for ProcessHttpsTransport {
    fn send(&mut self, request: &HttpRequest) -> Result<HttpResponse, TransportError> {
        let https_only = self.validate_url(&request.url)?;
        let connect_secs = request.connect_timeout.as_secs().max(1);
        let max_secs = request.request_timeout.as_secs().max(connect_secs);

        // Build curl config fed exclusively over stdin (never in argv).
        let mut cfg = String::with_capacity(512);
        cfg.push_str("silent\nshow-error\ninclude\nno-buffer\n");
        if https_only {
            cfg.push_str("proto = \"=https\"\nproto-redir = \"=https\"\ntlsv1.2\n");
        } else {
            cfg.push_str("proto = \"=http,https\"\nproto-redir = \"=http,https\"\n");
        }
        cfg.push_str(&format!("connect-timeout = {connect_secs}\n"));
        cfg.push_str(&format!("max-time = {max_secs}\n"));
        cfg.push_str(&format!("request = \"{}\"\n", request.method.as_str()));
        cfg.push_str(&format!(
            "url = \"{}\"\n",
            curl_escape_quoted(&request.url)?
        ));
        for (k, v) in &request.headers {
            let escaped = curl_escape_quoted(&format!("{k}: {v}"))?;
            cfg.push_str(&format!("header = \"{escaped}\"\n"));
        }

        // Write optional request body to a temp file only if binary; otherwise encode as a quoted
        // config string using `--data-raw` when valid UTF-8 and small (keeps secrets in stdin pipe).
        if let Some(body) = &request.body {
            let body_str = std::str::from_utf8(body).map_err(|_| {
                TransportError::Network("request body must be UTF-8 JSON".to_owned())
            })?;
            let escaped_body = curl_escape_quoted(body_str)?;
            cfg.push_str(&format!("data-raw = \"{escaped_body}\"\n"));
        }

        let mut child = no_window_command(&self.binary_path)
            .args(["--config", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| TransportError::Network(format!("failed to spawn curl: {e}")))?;

        if let Some(mut stdin_pipe) = child.stdin.take() {
            let _ = stdin_pipe.write_all(cfg.as_bytes());
        }
        // Best-effort clear config buffer containing Authorization headers.
        let mut cfg_bytes = cfg.into_bytes();
        cfg_bytes.fill(0);

        let max_total = request.max_response_body_bytes.saturating_add(64 * 1024);
        let mut stdout_pipe = child.stdout.take();
        let out_handle = thread::spawn(move || -> Result<Vec<u8>, std::io::Error> {
            let mut buf = Vec::new();
            if let Some(mut pipe) = stdout_pipe.take() {
                let mut limited = (&mut pipe).take((max_total as u64).saturating_add(1));
                limited.read_to_end(&mut buf)?;
            }
            Ok(buf)
        });

        let mut stderr_pipe = child.stderr.take();
        let err_handle = thread::spawn(move || -> Vec<u8> {
            let mut buf = Vec::new();
            if let Some(mut pipe) = stderr_pipe.take() {
                let _ = (&mut pipe).take(4096).read_to_end(&mut buf);
            }
            buf
        });

        let deadline = Instant::now() + Duration::from_secs(max_secs.saturating_add(2));
        let status = loop {
            match child.try_wait() {
                Ok(Some(s)) => break s,
                Ok(None) => {
                    if Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        return Err(TransportError::RequestTimeout);
                    }
                    thread::sleep(Duration::from_millis(15));
                }
                Err(e) => return Err(TransportError::Network(e.to_string())),
            }
        };

        let raw = out_handle
            .join()
            .map_err(|_| TransportError::Network("curl stdout thread panicked".to_owned()))?
            .map_err(|e| TransportError::Network(e.to_string()))?;
        let stderr_bytes = err_handle.join().unwrap_or_default();

        if !status.success() {
            let code = status.code().unwrap_or(-1);
            let msg = String::from_utf8_lossy(&stderr_bytes)
                .chars()
                .filter(|c| !c.is_control())
                .take(200)
                .collect::<String>();
            return match code {
                28 => Err(TransportError::RequestTimeout),
                35 | 51 | 58 | 60 | 77 | 83 | 90 | 91 => {
                    Err(TransportError::TlsCertificateInvalid(msg))
                }
                _ => Err(TransportError::Network(format!("curl exit {code}: {msg}"))),
            };
        }

        let Some(split) = find_header_body_split(&raw) else {
            return Err(TransportError::Network(
                "malformed HTTP response from curl".to_owned(),
            ));
        };
        let header_bytes = raw.get(..split).unwrap_or(&[]);
        let body_bytes = raw.get(split..).unwrap_or(&[]);
        if body_bytes.len() > request.max_response_body_bytes {
            return Err(TransportError::ResponseTooLarge {
                limit: request.max_response_body_bytes,
            });
        }

        let (http_status, headers) = parse_status_and_headers(header_bytes)?;
        Ok(HttpResponse {
            status: http_status,
            headers,
            body: body_bytes.to_vec(),
        })
    }
}

/// Stream an HTTPS binary artifact (such as a verified Mojang `server.jar`) directly to
/// `dest_part_path` using the OS `curl` binary without buffering the entire file in RAM
/// (`SRV-002`, `PNL-007`). Enforces HTTPS-only (`--proto =https --proto-redir =https`),
/// `--tlsv1.2`, `--max-filesize`, and a hard timeout.
pub fn download_https_to_file(
    url: &str,
    dest_part_path: &Path,
    max_bytes: u64,
    timeout: Duration,
) -> Result<(), TransportError> {
    let transport = ProcessHttpsTransport::new();
    let _ = transport.validate_url(url)?;
    let max_secs = timeout.as_secs().clamp(5, 600);
    let dest_str = dest_part_path
        .to_str()
        .ok_or_else(|| TransportError::Network("non-UTF-8 destination path".to_owned()))?;

    let mut cfg = String::with_capacity(512);
    cfg.push_str("silent\nshow-error\nfail\nlocation\n");
    cfg.push_str("proto = \"=https\"\nproto-redir = \"=https\"\ntlsv1.2\n");
    cfg.push_str(&format!("max-filesize = {max_bytes}\n"));
    cfg.push_str("connect-timeout = 10\n");
    cfg.push_str(&format!("max-time = {max_secs}\n"));
    cfg.push_str(&format!("url = \"{}\"\n", curl_escape_quoted(url)?));
    cfg.push_str(&format!("output = \"{}\"\n", curl_escape_quoted(dest_str)?));

    let mut child = no_window_command(&transport.binary_path)
        .args(["--config", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| TransportError::Network(format!("failed to spawn curl: {e}")))?;

    if let Some(mut stdin_pipe) = child.stdin.take() {
        let _ = stdin_pipe.write_all(cfg.as_bytes());
    }
    let mut stderr_pipe = child.stderr.take();
    let err_handle = thread::spawn(move || -> Vec<u8> {
        let mut buf = Vec::new();
        if let Some(mut pipe) = stderr_pipe.take() {
            let _ = (&mut pipe).take(4096).read_to_end(&mut buf);
        }
        buf
    });

    let deadline = Instant::now() + Duration::from_secs(max_secs.saturating_add(5));
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = std::fs::remove_file(dest_part_path);
                    return Err(TransportError::RequestTimeout);
                }
                thread::sleep(Duration::from_millis(50));
            }
            Err(e) => {
                let _ = std::fs::remove_file(dest_part_path);
                return Err(TransportError::Network(e.to_string()));
            }
        }
    };

    if !status.success() {
        let _ = std::fs::remove_file(dest_part_path);
        let code = status.code().unwrap_or(-1);
        let err_bytes = err_handle.join().unwrap_or_default();
        let msg: String = String::from_utf8_lossy(&err_bytes)
            .chars()
            .filter(|c| !c.is_control())
            .take(200)
            .collect();
        return match code {
            63 => Err(TransportError::ResponseTooLarge {
                limit: usize::try_from(max_bytes).unwrap_or(usize::MAX),
            }),
            28 => Err(TransportError::RequestTimeout),
            35 | 51 | 58 | 60 | 77 | 83 | 90 | 91 => {
                Err(TransportError::TlsCertificateInvalid(msg))
            }
            _ => Err(TransportError::Network(format!(
                "curl download exit {code}: {msg}"
            ))),
        };
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_plaintext_http_by_default() {
        let t = ProcessHttpsTransport::new();
        assert!(t.validate_url("https://api.tailscale.com/api/v2").is_ok());
        assert!(t.validate_url("http://127.0.0.1:8080/healthz").is_err());
        assert!(t.validate_url("http://example.com").is_err());
        assert!(t.validate_url("file:///etc/passwd").is_err());
    }

    #[test]
    fn dev_mode_allows_only_loopback_http() {
        let t = ProcessHttpsTransport::new_allow_loopback_http_for_dev();
        assert!(t.validate_url("http://127.0.0.1:8080/healthz").is_ok());
        assert!(t.validate_url("http://localhost:8080/healthz").is_ok());
        assert!(t.validate_url("http://example.com").is_err());
    }

    #[test]
    fn parses_included_headers_and_body() {
        let raw =
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Test: ok\r\n\r\n{\"a\":1}";
        let split = find_header_body_split(raw);
        assert!(split.is_some());
        if let Some(idx) = split {
            let parsed = parse_status_and_headers(raw.get(..idx).unwrap_or(&[]));
            assert!(parsed.is_ok());
            if let Ok((code, headers)) = parsed {
                assert_eq!(code, 200);
                assert_eq!(headers.len(), 2);
            }
            assert_eq!(raw.get(idx..), Some(&b"{\"a\":1}"[..]));
        }
    }
}
