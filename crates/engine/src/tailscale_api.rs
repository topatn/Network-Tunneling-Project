//! Host-local Tailscale REST API v2 client for Device Share Invites (`ADR-024`, `PNL-002`,
//! `E-20`).
//!
//! Runs strictly on the host PC using the host's vault-stored API token (`tskey-api-...`).
//! `allowExitNode` is hardcoded to `false` so invited friends can never route arbitrary internet
//! traffic through the host's PC.

use std::fmt;
use std::time::Duration;

use gtt_protocol::is_valid_tailscale_invite_url;
use serde::{Deserialize, Serialize};

use crate::api_client::{HttpMethod, HttpRequest, HttpTransport, TransportError};

/// Pinned Tailscale REST API v2 base URL (HTTPS-only).
pub const TAILSCALE_API_BASE_URL: &str = "https://api.tailscale.com/api/v2";

/// Default connect timeout for Tailscale API calls (`5s`).
pub const TAILSCALE_API_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Default total request timeout for Tailscale API calls (`15s`).
pub const TAILSCALE_API_REQUEST_TIMEOUT: Duration = Duration::from_secs(15);

/// Maximum response payload read from Tailscale API (`256 KiB`).
pub const TAILSCALE_API_MAX_RESPONSE_BYTES: usize = 256 * 1024;

/// A Tailscale device-share invite returned by the API.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TailscaleDeviceInvite {
    /// Tailscale invite identifier.
    #[serde(default)]
    pub id: String,
    /// Node/device identifier shared by this invite.
    #[serde(rename = "deviceId", default)]
    pub device_id: String,
    /// Whether multiple recipients may accept the link (up to 1,000).
    #[serde(rename = "multiUse", default)]
    pub multi_use: bool,
    /// Whether exit-node usage is allowed (always requested `false` by GTT).
    #[serde(rename = "allowExitNode", default)]
    pub allow_exit_node: bool,
    /// Whether an invite has already been accepted.
    #[serde(default)]
    pub accepted: bool,
    /// Shareable invite URL (`https://login.tailscale.com/admin/invite/...`).
    #[serde(rename = "inviteUrl", default)]
    pub invite_url: String,
    /// Optional recipient email.
    #[serde(default)]
    pub email: String,
}

#[derive(Serialize)]
struct CreateDeviceInviteItem<'a> {
    #[serde(rename = "multiUse")]
    multi_use: bool,
    #[serde(rename = "allowExitNode")]
    allow_exit_node: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    email: Option<&'a str>,
}

/// Errors returned by [`TailscaleApiClient`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TailscaleApiError {
    /// Missing or invalid device ID, invite ID, token, or email.
    InvalidInput(&'static str),
    /// Underlying HTTPS transport failed.
    Transport(String),
    /// Tailscale API returned HTTP 401/403.
    Unauthorized,
    /// Tailscale API returned a non-2xx status code.
    ApiStatus {
        /// HTTP status code.
        status: u16,
        /// Short bounded error message (no tokens echoed).
        message: String,
    },
    /// Response body was not valid JSON or omitted a valid `inviteUrl`.
    InvalidResponse(String),
}

impl fmt::Display for TailscaleApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput(msg) => write!(f, "invalid Tailscale API input: {msg}"),
            Self::Transport(msg) => write!(f, "Tailscale API transport error: {msg}"),
            Self::Unauthorized => {
                f.write_str("Tailscale API rejected the token (401/403); check API token/scopes")
            }
            Self::ApiStatus { status, message } => {
                write!(f, "Tailscale API returned HTTP {status}: {message}")
            }
            Self::InvalidResponse(msg) => write!(f, "invalid Tailscale API response: {msg}"),
        }
    }
}

impl std::error::Error for TailscaleApiError {}

impl From<TransportError> for TailscaleApiError {
    fn from(err: TransportError) -> Self {
        Self::Transport(err.to_string())
    }
}

/// Host-local client for Tailscale's `/api/v2/device/{deviceId}/device-invites` endpoints.
pub struct TailscaleApiClient<T: HttpTransport> {
    transport: T,
    api_token: Vec<u8>,
}

impl<T: HttpTransport> fmt::Debug for TailscaleApiClient<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TailscaleApiClient")
            .field("base_url", &TAILSCALE_API_BASE_URL)
            .field("api_token", &"[REDACTED]")
            .finish()
    }
}

impl<T: HttpTransport> Drop for TailscaleApiClient<T> {
    fn drop(&mut self) {
        self.api_token.fill(0);
    }
}

fn is_safe_path_segment(seg: &str) -> bool {
    !seg.is_empty()
        && seg.len() <= 128
        && seg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
}

impl<T: HttpTransport> TailscaleApiClient<T> {
    /// Construct a new client using the host's API token (refuses empty/whitespace tokens).
    pub fn new(transport: T, api_token: &str) -> Result<Self, TailscaleApiError> {
        let trimmed = api_token.trim();
        if trimmed.is_empty()
            || trimmed.len() > 256
            || !trimmed.bytes().all(|b| b.is_ascii_graphic())
        {
            return Err(TailscaleApiError::InvalidInput(
                "api_token must be 1-256 visible ASCII characters",
            ));
        }
        Ok(Self {
            transport,
            api_token: trimmed.as_bytes().to_vec(),
        })
    }

    fn auth_header(&self) -> Result<(String, String), TailscaleApiError> {
        let token = std::str::from_utf8(&self.api_token)
            .map_err(|_| TailscaleApiError::InvalidInput("api_token must be UTF-8"))?;
        Ok(("Authorization".to_owned(), format!("Bearer {token}")))
    }

    /// Create a device-share invite for `device_id` (`allowExitNode` is always `false`).
    ///
    /// Sends the canonical JSON array body `[{"multiUse": ..., "allowExitNode": false}]`
    /// (`E-20`) and accepts either a JSON array or a single JSON object in the response.
    pub fn create_device_invite(
        &mut self,
        device_id: &str,
        multi_use: bool,
        email: Option<&str>,
    ) -> Result<TailscaleDeviceInvite, TailscaleApiError> {
        if !is_safe_path_segment(device_id) {
            return Err(TailscaleApiError::InvalidInput("invalid device_id"));
        }
        let clean_email = match email.map(str::trim).filter(|s| !s.is_empty()) {
            Some(e)
                if e.len() <= 254 && e.contains('@') && e.bytes().all(|b| b.is_ascii_graphic()) =>
            {
                Some(e)
            }
            Some(_) => return Err(TailscaleApiError::InvalidInput("invalid email")),
            None => None,
        };

        let payload = [CreateDeviceInviteItem {
            multi_use,
            allow_exit_node: false,
            email: clean_email,
        }];
        let body = serde_json::to_vec(&payload)
            .map_err(|e| TailscaleApiError::InvalidResponse(e.to_string()))?;

        let req = HttpRequest {
            method: HttpMethod::Post,
            url: format!("{TAILSCALE_API_BASE_URL}/device/{device_id}/device-invites"),
            headers: vec![
                self.auth_header()?,
                ("Content-Type".to_owned(), "application/json".to_owned()),
                ("Accept".to_owned(), "application/json".to_owned()),
            ],
            body: Some(body),
            connect_timeout: TAILSCALE_API_CONNECT_TIMEOUT,
            request_timeout: TAILSCALE_API_REQUEST_TIMEOUT,
            max_response_body_bytes: TAILSCALE_API_MAX_RESPONSE_BYTES,
        };

        let resp = self.transport.send(&req)?;
        if resp.status == 401 || resp.status == 403 {
            return Err(TailscaleApiError::Unauthorized);
        }
        if !(200..300).contains(&resp.status) {
            return Err(TailscaleApiError::ApiStatus {
                status: resp.status,
                message: short_error_snippet(&resp.body),
            });
        }

        let invite = if let Ok(mut list) =
            serde_json::from_slice::<Vec<TailscaleDeviceInvite>>(&resp.body)
        {
            list.drain(..).next().ok_or_else(|| {
                TailscaleApiError::InvalidResponse("empty invite array".to_owned())
            })?
        } else {
            serde_json::from_slice::<TailscaleDeviceInvite>(&resp.body)
                .map_err(|e| TailscaleApiError::InvalidResponse(e.to_string()))?
        };

        if !invite.invite_url.is_empty() && !is_valid_tailscale_invite_url(&invite.invite_url) {
            return Err(TailscaleApiError::InvalidResponse(
                "unexpected inviteUrl prefix returned by API".to_owned(),
            ));
        }

        Ok(invite)
    }

    /// List device-share invites for `device_id`.
    pub fn list_device_invites(
        &mut self,
        device_id: &str,
    ) -> Result<Vec<TailscaleDeviceInvite>, TailscaleApiError> {
        if !is_safe_path_segment(device_id) {
            return Err(TailscaleApiError::InvalidInput("invalid device_id"));
        }
        let req = HttpRequest {
            method: HttpMethod::Get,
            url: format!("{TAILSCALE_API_BASE_URL}/device/{device_id}/device-invites"),
            headers: vec![
                self.auth_header()?,
                ("Accept".to_owned(), "application/json".to_owned()),
            ],
            body: None,
            connect_timeout: TAILSCALE_API_CONNECT_TIMEOUT,
            request_timeout: TAILSCALE_API_REQUEST_TIMEOUT,
            max_response_body_bytes: TAILSCALE_API_MAX_RESPONSE_BYTES,
        };
        let resp = self.transport.send(&req)?;
        if resp.status == 401 || resp.status == 403 {
            return Err(TailscaleApiError::Unauthorized);
        }
        if !(200..300).contains(&resp.status) {
            return Err(TailscaleApiError::ApiStatus {
                status: resp.status,
                message: short_error_snippet(&resp.body),
            });
        }
        serde_json::from_slice(&resp.body)
            .map_err(|e| TailscaleApiError::InvalidResponse(e.to_string()))
    }

    /// Delete an **open (not yet accepted)** device-share invite by ID.
    ///
    /// Already-accepted shares must be unshared separately in the Tailscale Admin Console.
    pub fn delete_open_device_invite(&mut self, invite_id: &str) -> Result<(), TailscaleApiError> {
        if !is_safe_path_segment(invite_id) {
            return Err(TailscaleApiError::InvalidInput("invalid invite_id"));
        }
        let req = HttpRequest {
            method: HttpMethod::Delete,
            url: format!("{TAILSCALE_API_BASE_URL}/device-invites/{invite_id}"),
            headers: vec![
                self.auth_header()?,
                ("Accept".to_owned(), "application/json".to_owned()),
            ],
            body: None,
            connect_timeout: TAILSCALE_API_CONNECT_TIMEOUT,
            request_timeout: TAILSCALE_API_REQUEST_TIMEOUT,
            max_response_body_bytes: TAILSCALE_API_MAX_RESPONSE_BYTES,
        };
        let resp = self.transport.send(&req)?;
        if resp.status == 401 || resp.status == 403 {
            return Err(TailscaleApiError::Unauthorized);
        }
        if !(200..300).contains(&resp.status) {
            return Err(TailscaleApiError::ApiStatus {
                status: resp.status,
                message: short_error_snippet(&resp.body),
            });
        }
        Ok(())
    }
}

fn short_error_snippet(body: &[u8]) -> String {
    let text = String::from_utf8_lossy(body);
    let cleaned: String = text.chars().filter(|c| !c.is_control()).take(180).collect();
    if cleaned.is_empty() {
        "empty error body".to_owned()
    } else {
        cleaned
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api_client::HttpResponse;

    struct MockTransport {
        last_req: Option<HttpRequest>,
        response: HttpResponse,
    }

    impl HttpTransport for MockTransport {
        fn send(&mut self, request: &HttpRequest) -> Result<HttpResponse, TransportError> {
            self.last_req = Some(request.clone());
            Ok(self.response.clone())
        }
    }

    #[test]
    fn creates_invite_with_array_body_and_exit_node_false_and_redacts_debug() {
        let mock = MockTransport {
            last_req: None,
            response: HttpResponse {
                status: 200,
                headers: Vec::new(),
                body: br#"[{"id":"123","deviceId":"n12345","multiUse":false,"allowExitNode":false,"inviteUrl":"https://login.tailscale.com/admin/invite/SecretCode99"}]"#.to_vec(),
            },
        };
        let Ok(mut client) = TailscaleApiClient::new(mock, "tskey-api-supersecret-token") else {
            return;
        };
        let dbg = format!("{client:?}");
        assert!(!dbg.contains("tskey-api-supersecret-token"));
        assert!(dbg.contains("[REDACTED]"));

        let res = client.create_device_invite("n12345", false, None);
        assert!(res.is_ok());
        if let Ok(inv) = res {
            assert_eq!(inv.id, "123");
            assert!(!inv.allow_exit_node);
            assert!(inv
                .invite_url
                .starts_with("https://login.tailscale.com/admin/invite/"));
        }
        if let Some(req) = &client.transport.last_req {
            assert_eq!(
                req.url,
                "https://api.tailscale.com/api/v2/device/n12345/device-invites"
            );
            let body_str = req
                .body
                .as_deref()
                .and_then(|b| std::str::from_utf8(b).ok())
                .unwrap_or("");
            assert!(body_str.starts_with('['));
            assert!(body_str.contains("\"allowExitNode\":false"));
        }
    }

    #[test]
    fn rejects_invalid_ids_and_unexpected_invite_url_host() {
        let mock = MockTransport {
            last_req: None,
            response: HttpResponse {
                status: 200,
                headers: Vec::new(),
                body: br#"[{"id":"1","inviteUrl":"https://evil.example/invite/x"}]"#.to_vec(),
            },
        };
        let Ok(mut client) = TailscaleApiClient::new(mock, "tskey-api-abc") else {
            return;
        };
        assert!(client.create_device_invite("../etc", false, None).is_err());
        assert!(client.create_device_invite("n1", false, None).is_err());
    }
}
