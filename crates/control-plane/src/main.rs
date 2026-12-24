//! Runnable `gtt-control-plane` HTTP server binary (`T-133`, `ADR-024`, `PNL-008`).
//!
//! Serves the shared web panel (`apps/panel/`), existing auth/profile routes, user-facing
//! `/v1/servers*` & `/v1/host-agents` routes, and outbound `/internal/v1/host-agents/*` routes.
//! Fails closed at startup if `DATABASE_URL` or a strong 32-byte `GTT_ACCESS_TOKEN_SIGNING_KEY`
//! is missing.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::{Arc, Mutex};

use axum::body::Bytes;
use axum::extract::{ConnectInfo, Path as AxumPath, Request, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, patch, post};
use axum::{Json, Router};
use chrono::{Duration, Utc};
use gtt_control_plane::config::ControlPlaneServerConfig;
use gtt_control_plane::db::accounts::get_user;
use gtt_control_plane::db::entities::UserStatus;
use gtt_control_plane::ephemeral_invites::EphemeralInviteStore;
use gtt_control_plane::limiter::{RateLimitClass, RateLimitConfig, RateLimiter};
use gtt_control_plane::policy::{Actor, PanelActor};
use gtt_control_plane::routes::auth::{
    handle_auth_exchange, handle_auth_logout, handle_auth_refresh, handle_get_me,
    verify_access_token, AuthRouteConfig,
};
use gtt_control_plane::routes::host_agents::{
    authenticate_host_agent, handle_agent_complete_command, handle_agent_heartbeat,
    handle_agent_poll_commands, handle_register_host_agent,
};
use gtt_control_plane::routes::invitations::{
    claim_invitation as handle_claim_invitation, create_invitation as handle_create_invitation,
    get_tunnel_usage as handle_get_tunnel_usage, list_admissions as handle_list_admissions,
    list_invitations as handle_list_invitations, revoke_admission as handle_revoke_admission,
    revoke_invitation as handle_revoke_invitation, InvitationRouteConfig,
};
use gtt_control_plane::routes::servers::{
    handle_claim_server_invite, handle_create_server, handle_create_server_command,
    handle_create_server_invite, handle_decide_server_command, handle_delete_server,
    handle_get_server, handle_get_server_command, handle_list_server_members, handle_list_servers,
    handle_revoke_server_invite, handle_revoke_server_member, handle_update_server,
    handle_update_server_member,
};
use gtt_control_plane::routes::tunnels::{
    create_tunnel as handle_create_tunnel, get_tunnel as handle_get_tunnel,
    issue_tunnel_token as handle_issue_tunnel_token, list_tunnels as handle_list_tunnels,
    start_tunnel as handle_start_tunnel, stop_tunnel as handle_stop_tunnel, ApiFailure,
    ApiResponse, StartTunnelConfig, TunnelRouteConfig,
};
use gtt_control_plane::Database;
use gtt_profiles::Registry;
use gtt_protocol::token::{KeyId, SigningKeyMaterial, SigningKeyRing, DEFAULT_TOKEN_ISSUER};
use gtt_protocol::ApiErrorCode;
use uuid::Uuid;

struct AppState {
    db: Database,
    registry: Registry,
    auth_config: AuthRouteConfig,
    tunnel_config: TunnelRouteConfig,
    start_config: StartTunnelConfig,
    invitation_config: InvitationRouteConfig,
    signing_key_ring: SigningKeyRing,
    limiter: Mutex<RateLimiter>,
    ephemeral_invites: EphemeralInviteStore,
    panel_dir: PathBuf,
    tokens_css_path: PathBuf,
    panel_origin: Option<String>,
    dev_auth_enabled: bool,
}

fn main() -> ExitCode {
    // Validate configuration before starting the async runtime so invalid setups fail closed
    // immediately without spawning worker threads.
    let config = match ControlPlaneServerConfig::from_lookup(|k| std::env::var(k).ok()) {
        Ok(cfg) => cfg,
        Err(err) => {
            eprintln!("[ERROR] configuration rejected (fail-closed): {err}");
            return ExitCode::FAILURE;
        }
    };

    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("[ERROR] failed to initialize Tokio runtime: {err}");
            return ExitCode::FAILURE;
        }
    };

    runtime.block_on(run_server(config))
}

async fn run_server(config: ControlPlaneServerConfig) -> ExitCode {
    let registry = match Registry::load_dir(&config.profiles_dir) {
        Ok(r) => r,
        Err(err) => {
            eprintln!(
                "[ERROR] failed to load game profiles from {}: {err}",
                config.profiles_dir.display()
            );
            return ExitCode::FAILURE;
        }
    };

    let db = match Database::connect(&config.database_url).await {
        Ok(d) => d,
        Err(err) => {
            eprintln!("[ERROR] failed to connect to PostgreSQL: {err}");
            return ExitCode::FAILURE;
        }
    };

    let mut auth_config = AuthRouteConfig {
        access_token_signing_key: config.access_token_signing_key,
        ..AuthRouteConfig::default()
    };
    if let Some(ref origin) = config.panel_origin {
        auth_config
            .allowed_redirect_uri_prefixes
            .push(origin.clone());
    }

    let initial_kid = match KeyId::new("cp-primary-v1") {
        Ok(k) => k,
        Err(err) => {
            eprintln!("[ERROR] failed to build primary signing key id: {err}");
            return ExitCode::FAILURE;
        }
    };
    let initial_material = match SigningKeyMaterial::from_bytes(config.access_token_signing_key) {
        Ok(m) => m,
        Err(err) => {
            eprintln!("[ERROR] failed to initialize allocation signing key ring: {err}");
            return ExitCode::FAILURE;
        }
    };
    let signing_key_ring = SigningKeyRing::new(
        DEFAULT_TOKEN_ISSUER,
        initial_kid,
        initial_material,
        Utc::now().timestamp(),
    );

    let bind_addr: SocketAddr = config.bind_addr;
    let state = Arc::new(AppState {
        db,
        registry,
        auth_config,
        tunnel_config: TunnelRouteConfig::default(),
        start_config: StartTunnelConfig::default(),
        invitation_config: InvitationRouteConfig::default(),
        signing_key_ring,
        limiter: Mutex::new(RateLimiter::new(RateLimitConfig::default())),
        ephemeral_invites: EphemeralInviteStore::new(),
        panel_dir: config.panel_dir,
        tokens_css_path: config.tokens_css_path,
        panel_origin: config.panel_origin,
        dev_auth_enabled: config.dev_auth_enabled,
    });

    let mut app = Router::new()
        .route("/healthz", get(healthz))
        .route("/v1/config", get(public_config))
        .route("/v1/profiles", get(list_profiles))
        .route("/v1/auth/exchange", post(auth_exchange))
        .route("/v1/auth/refresh", post(auth_refresh))
        .route("/v1/auth/logout", post(auth_logout))
        .route("/v1/me", get(get_me))
        .route("/v1/tunnels", post(create_tunnel).get(list_tunnels))
        .route("/v1/tunnels/{id}", get(get_tunnel))
        .route("/v1/tunnels/{id}/start", post(start_tunnel))
        .route("/v1/tunnels/{id}/token", post(issue_tunnel_token))
        .route("/v1/tunnels/{id}/stop", post(stop_tunnel))
        .route(
            "/v1/tunnels/{id}/invitations",
            post(create_invitation).get(list_invitations),
        )
        .route("/v1/invitations/{id}", delete(revoke_invitation))
        .route("/v1/invitations/claim", post(claim_invitation))
        .route("/v1/tunnels/{id}/admissions", get(list_admissions))
        .route("/v1/admissions/{id}", delete(revoke_admission))
        .route("/v1/tunnels/{id}/usage", get(get_tunnel_usage))
        .route("/v1/host-agents", post(register_host_agent))
        .route("/v1/servers", post(create_server).get(list_servers))
        .route(
            "/v1/servers/{id}",
            get(get_server).patch(update_server).delete(delete_server),
        )
        .route("/v1/servers/{id}/invites", post(create_server_invite))
        .route(
            "/v1/servers/{id}/invites/{invite_id}",
            delete(revoke_server_invite),
        )
        .route("/v1/server-invites/claim", post(claim_server_invite))
        .route("/v1/servers/{id}/members", get(list_server_members))
        .route(
            "/v1/servers/{id}/members/{user_id}",
            patch(update_server_member).delete(revoke_server_member),
        )
        .route("/v1/servers/{id}/commands", post(create_server_command))
        .route(
            "/v1/servers/{id}/commands/{cmd_id}/decision",
            post(decide_server_command),
        )
        .route(
            "/v1/servers/{id}/commands/{cmd_id}",
            get(get_server_command),
        )
        .route("/internal/v1/host-agents/heartbeat", post(agent_heartbeat))
        .route(
            "/internal/v1/host-agents/commands/next",
            get(agent_poll_commands),
        )
        .route(
            "/internal/v1/host-agents/commands/{id}/complete",
            post(agent_complete_command),
        )
        .route("/", get(serve_panel_index))
        .route("/index.html", get(serve_panel_index))
        .route("/src/tokens.css", get(serve_tokens_css))
        .route("/src/{file}", get(serve_panel_asset));

    #[cfg(debug_assertions)]
    {
        if state.dev_auth_enabled {
            eprintln!(
                "[WARN] GTT_DEV_AUTH=1 active (debug build only; never compiled into release)"
            );
            app = app.route("/v1/auth/dev-login", post(dev_login));
        }
    }

    let app = app
        .layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            security_and_cors_headers,
        ))
        .with_state(state);

    let listener = match tokio::net::TcpListener::bind(bind_addr).await {
        Ok(l) => l,
        Err(err) => {
            eprintln!("[ERROR] failed to bind {bind_addr}: {err}");
            return ExitCode::FAILURE;
        }
    };
    println!("[INFO] gtt-control-plane listening on http://{bind_addr}");

    if let Err(err) = axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await
    {
        eprintln!("[ERROR] server exited with error: {err}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

async fn security_and_cors_headers(
    State(state): State<Arc<AppState>>,
    req: Request,
    next: Next,
) -> Response {
    let origin = req
        .headers()
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let is_options = req.method() == Method::OPTIONS;
    let allowed_origin = match (&origin, &state.panel_origin) {
        (Some(req_origin), Some(cfg_origin)) if req_origin == cfg_origin => {
            Some(req_origin.clone())
        }
        _ => None,
    };

    let mut resp = if is_options {
        StatusCode::NO_CONTENT.into_response()
    } else {
        next.run(req).await
    };

    let headers = resp.headers_mut();
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'",
        ),
    );
    if let Some(val) = allowed_origin.and_then(|o| HeaderValue::from_str(&o).ok()) {
        headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, val);
        headers.insert(
            header::ACCESS_CONTROL_ALLOW_METHODS,
            HeaderValue::from_static("GET, POST, PATCH, DELETE, OPTIONS"),
        );
        headers.insert(
            header::ACCESS_CONTROL_ALLOW_HEADERS,
            HeaderValue::from_static("Authorization, Content-Type, Idempotency-Key"),
        );
        headers.insert(header::VARY, HeaderValue::from_static("Origin"));
    }
    resp
}

fn request_id(headers: &HeaderMap) -> String {
    headers
        .get("x-request-id")
        .and_then(|v| v.to_str().ok())
        .filter(|s| !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_graphic()))
        .map(str::to_owned)
        .unwrap_or_else(|| format!("req_{}", Uuid::new_v4().simple()))
}

fn extract_bearer(headers: &HeaderMap) -> Option<&str> {
    let raw = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    raw.strip_prefix("Bearer ")
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

async fn authenticate_user(state: &AppState, headers: &HeaderMap, req_id: &str) -> PanelActor {
    let Some(token) = extract_bearer(headers) else {
        return PanelActor::Anonymous;
    };
    let Ok(user_id) = verify_access_token(
        token,
        &state.auth_config.access_token_signing_key,
        Utc::now(),
    ) else {
        return PanelActor::Anonymous;
    };
    let _ = req_id;
    match get_user(state.db.pool(), user_id).await {
        Ok(Some(user)) if user.deleted_at.is_none() => PanelActor::User {
            id: user.id,
            status: UserStatus::parse(&user.status).unwrap_or(UserStatus::Suspended),
        },
        _ => PanelActor::Anonymous,
    }
}

fn panel_actor_to_g2_actor(actor: PanelActor) -> Actor {
    match actor {
        PanelActor::User { id, status } => Actor::User { id, status },
        PanelActor::Anonymous | PanelActor::HostAgent { .. } => Actor::Anonymous,
    }
}

fn rate_limit_key_for_actor(actor: PanelActor, peer: SocketAddr) -> String {
    match actor {
        PanelActor::User { id, .. } => format!("u:{id}"),
        PanelActor::HostAgent { id } => format!("ha:{id}"),
        PanelActor::Anonymous => format!("ip:{}", peer.ip()),
    }
}

fn enforce_rate_limit(
    state: &AppState,
    class: RateLimitClass,
    key: &str,
    req_id: &str,
) -> Result<(), Response> {
    let decision = match state.limiter.lock() {
        Ok(mut guard) => guard.check_and_record(class, key, Utc::now().timestamp()),
        Err(_) => {
            return Err(into_axum::<()>(Err(ApiFailure::new(
                ApiErrorCode::Internal,
                "rate limiter unavailable",
                req_id,
                None,
            ))));
        }
    };
    match decision.into_result(req_id) {
        Ok(_) => Ok(()),
        Err(rl) => {
            let mut resp = into_axum::<()>(Err(rl.failure));
            if let Ok(hv) = HeaderValue::from_str(&rl.retry_after_seconds.to_string()) {
                resp.headers_mut().insert(header::RETRY_AFTER, hv);
            }
            Err(resp)
        }
    }
}

fn body_as_utf8<'a>(body: &'a Bytes, req_id: &str) -> Result<&'a str, Response> {
    std::str::from_utf8(body).map_err(|_| {
        into_axum::<()>(Err(ApiFailure::new(
            ApiErrorCode::ValidationFailed,
            "request body must be valid UTF-8 JSON",
            req_id,
            None,
        )))
    })
}

fn into_axum<T: serde::Serialize>(res: Result<ApiResponse<T>, ApiFailure>) -> Response {
    match res {
        Ok(ok) => {
            let status = StatusCode::from_u16(ok.status).unwrap_or(StatusCode::OK);
            if status == StatusCode::NO_CONTENT {
                status.into_response()
            } else {
                (status, Json(ok.body)).into_response()
            }
        }
        Err(err) => {
            let status =
                StatusCode::from_u16(err.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
            (status, Json(err.response)).into_response()
        }
    }
}

fn parse_uuid(raw: &str, req_id: &str) -> Result<Uuid, Response> {
    Uuid::parse_str(raw).map_err(|_| {
        into_axum::<()>(Err(ApiFailure::new(
            ApiErrorCode::ValidationFailed,
            "invalid UUID path parameter",
            req_id,
            None,
        )))
    })
}

async fn healthz() -> impl IntoResponse {
    (StatusCode::OK, Json(serde_json::json!({"status": "ok"})))
}

async fn public_config(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    Json(serde_json::json!({
        "dev_auth": state.dev_auth_enabled,
        "heartbeat_stale_seconds": gtt_protocol::HOST_HEARTBEAT_STALE_SECS
    }))
}

async fn list_profiles(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let items: Vec<serde_json::Value> = state
        .registry
        .profiles()
        .iter()
        .map(|p| {
            serde_json::json!({
                "id": p.id,
                "version": p.version,
                "display_name": p.display_name,
            })
        })
        .collect();
    Json(serde_json::json!({ "profiles": items }))
}

async fn auth_exchange(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let req_id = request_id(&headers);
    into_axum(handle_auth_exchange(state.db.pool(), &state.auth_config, &req_id, &body).await)
}

async fn auth_refresh(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let req_id = request_id(&headers);
    if let Err(resp) = enforce_rate_limit(
        &state,
        RateLimitClass::Strict,
        &format!("ip:{}", peer.ip()),
        &req_id,
    ) {
        return resp;
    }
    into_axum(handle_auth_refresh(state.db.pool(), &state.auth_config, &req_id, &body).await)
}

async fn auth_logout(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let req_id = request_id(&headers);
    let PanelActor::User { id, .. } = authenticate_user(&state, &headers, &req_id).await else {
        return into_axum::<()>(Err(ApiFailure::new(
            ApiErrorCode::Unauthenticated,
            "authentication required",
            &req_id,
            None,
        )));
    };
    into_axum(handle_auth_logout(state.db.pool(), &req_id, id).await)
}

async fn get_me(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let req_id = request_id(&headers);
    let PanelActor::User { id, .. } = authenticate_user(&state, &headers, &req_id).await else {
        return into_axum::<()>(Err(ApiFailure::new(
            ApiErrorCode::Unauthenticated,
            "authentication required",
            &req_id,
            None,
        )));
    };
    into_axum(handle_get_me(state.db.pool(), &req_id, id).await)
}

#[cfg(debug_assertions)]
async fn dev_login(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    use gtt_control_plane::db::accounts::upsert_user;
    use gtt_control_plane::routes::auth::create_access_token;

    #[derive(serde::Deserialize)]
    struct DevLoginReq {
        username: String,
    }

    let req_id = request_id(&headers);
    if !state.dev_auth_enabled {
        return StatusCode::NOT_FOUND.into_response();
    }
    let Ok(req) = serde_json::from_slice::<DevLoginReq>(&body) else {
        return into_axum::<()>(Err(ApiFailure::new(
            ApiErrorCode::ValidationFailed,
            "username required",
            &req_id,
            None,
        )));
    };
    let name = req.username.trim();
    if !gtt_protocol::is_valid_panel_label(name) {
        return into_axum::<()>(Err(ApiFailure::new(
            ApiErrorCode::ValidationFailed,
            "invalid username",
            &req_id,
            None,
        )));
    }
    let Ok(user) = upsert_user(
        state.db.pool(),
        "dev://local",
        &name.to_ascii_lowercase(),
        Some(name),
    )
    .await
    else {
        return into_axum::<()>(Err(ApiFailure::new(
            ApiErrorCode::Internal,
            "failed to upsert dev user",
            &req_id,
            None,
        )));
    };
    match create_access_token(
        user.id,
        &state.auth_config.access_token_signing_key,
        state.auth_config.access_token_ttl_seconds,
        Utc::now(),
    ) {
        Ok(access_token) => Json(serde_json::json!({
            "access_token": access_token,
            "token_type": "Bearer",
            "expires_in": state.auth_config.access_token_ttl_seconds,
            "user": { "id": user.id.to_string(), "display_name": user.display_name }
        }))
        .into_response(),
        Err(e) => into_axum::<()>(Err(e)),
    }
}

async fn create_tunnel(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let req_id = request_id(&headers);
    let actor = authenticate_user(&state, &headers, &req_id).await;
    if let Err(resp) = enforce_rate_limit(
        &state,
        RateLimitClass::Normal,
        &rate_limit_key_for_actor(actor, peer),
        &req_id,
    ) {
        return resp;
    }
    let raw = match body_as_utf8(&body, &req_id) {
        Ok(s) => s,
        Err(r) => return r,
    };
    let idem_key = headers.get("idempotency-key").and_then(|v| v.to_str().ok());
    into_axum(
        handle_create_tunnel(
            state.db.pool(),
            &state.registry,
            &state.tunnel_config,
            panel_actor_to_g2_actor(actor),
            idem_key,
            raw,
            &req_id,
        )
        .await,
    )
}

async fn list_tunnels(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let req_id = request_id(&headers);
    let actor = authenticate_user(&state, &headers, &req_id).await;
    into_axum(
        handle_list_tunnels(state.db.pool(), panel_actor_to_g2_actor(actor), 50, &req_id).await,
    )
}

async fn get_tunnel(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Response {
    let req_id = request_id(&headers);
    let actor = authenticate_user(&state, &headers, &req_id).await;
    into_axum(
        handle_get_tunnel(
            state.db.pool(),
            panel_actor_to_g2_actor(actor),
            &id,
            &req_id,
        )
        .await,
    )
}

async fn start_tunnel(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Response {
    let req_id = request_id(&headers);
    let actor = authenticate_user(&state, &headers, &req_id).await;
    if let Err(resp) = enforce_rate_limit(
        &state,
        RateLimitClass::Normal,
        &rate_limit_key_for_actor(actor, peer),
        &req_id,
    ) {
        return resp;
    }
    let idem_key = headers.get("idempotency-key").and_then(|v| v.to_str().ok());
    into_axum(
        handle_start_tunnel(
            state.db.pool(),
            &state.signing_key_ring,
            &state.start_config,
            panel_actor_to_g2_actor(actor),
            &id,
            idem_key,
            &req_id,
        )
        .await,
    )
}

async fn issue_tunnel_token(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Response {
    let req_id = request_id(&headers);
    let actor = authenticate_user(&state, &headers, &req_id).await;
    into_axum(
        handle_issue_tunnel_token(
            state.db.pool(),
            &state.signing_key_ring,
            &state.start_config,
            panel_actor_to_g2_actor(actor),
            &id,
            &req_id,
        )
        .await,
    )
}

async fn stop_tunnel(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Response {
    let req_id = request_id(&headers);
    let actor = authenticate_user(&state, &headers, &req_id).await;
    if let Err(resp) = enforce_rate_limit(
        &state,
        RateLimitClass::Normal,
        &rate_limit_key_for_actor(actor, peer),
        &req_id,
    ) {
        return resp;
    }
    into_axum(
        handle_stop_tunnel(
            state.db.pool(),
            panel_actor_to_g2_actor(actor),
            &id,
            &req_id,
        )
        .await,
    )
}

async fn create_invitation(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    body: Bytes,
) -> Response {
    let req_id = request_id(&headers);
    let actor = authenticate_user(&state, &headers, &req_id).await;
    if let Err(resp) = enforce_rate_limit(
        &state,
        RateLimitClass::Normal,
        &rate_limit_key_for_actor(actor, peer),
        &req_id,
    ) {
        return resp;
    }
    let raw = match body_as_utf8(&body, &req_id) {
        Ok(s) => s,
        Err(r) => return r,
    };
    into_axum(
        handle_create_invitation(
            state.db.pool(),
            &state.invitation_config,
            panel_actor_to_g2_actor(actor),
            &id,
            raw,
            &req_id,
        )
        .await,
    )
}

async fn list_invitations(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Response {
    let req_id = request_id(&headers);
    let actor = authenticate_user(&state, &headers, &req_id).await;
    into_axum(
        handle_list_invitations(
            state.db.pool(),
            panel_actor_to_g2_actor(actor),
            &id,
            &req_id,
        )
        .await,
    )
}

async fn revoke_invitation(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Response {
    let req_id = request_id(&headers);
    let actor = authenticate_user(&state, &headers, &req_id).await;
    into_axum(
        handle_revoke_invitation(
            state.db.pool(),
            panel_actor_to_g2_actor(actor),
            &id,
            &req_id,
        )
        .await,
    )
}

async fn claim_invitation(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let req_id = request_id(&headers);
    let peer_ip = peer.ip().to_string();
    if let Err(resp) = enforce_rate_limit(
        &state,
        RateLimitClass::Strict,
        &format!("ip:{peer_ip}"),
        &req_id,
    ) {
        return resp;
    }
    let raw = match body_as_utf8(&body, &req_id) {
        Ok(s) => s,
        Err(r) => return r,
    };
    into_axum(
        handle_claim_invitation(
            state.db.pool(),
            &state.invitation_config,
            raw,
            &peer_ip,
            &req_id,
        )
        .await,
    )
}

async fn list_admissions(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Response {
    let req_id = request_id(&headers);
    let actor = authenticate_user(&state, &headers, &req_id).await;
    into_axum(
        handle_list_admissions(
            state.db.pool(),
            panel_actor_to_g2_actor(actor),
            &id,
            &req_id,
        )
        .await,
    )
}

async fn revoke_admission(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Response {
    let req_id = request_id(&headers);
    let actor = authenticate_user(&state, &headers, &req_id).await;
    into_axum(
        handle_revoke_admission(
            state.db.pool(),
            panel_actor_to_g2_actor(actor),
            &id,
            &req_id,
        )
        .await,
    )
}

async fn get_tunnel_usage(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Response {
    let req_id = request_id(&headers);
    let actor = authenticate_user(&state, &headers, &req_id).await;
    let since = Utc::now() - Duration::hours(24);
    into_axum(
        handle_get_tunnel_usage(
            state.db.pool(),
            panel_actor_to_g2_actor(actor),
            &id,
            since,
            &req_id,
        )
        .await,
    )
}

async fn register_host_agent(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let req_id = request_id(&headers);
    let actor = authenticate_user(&state, &headers, &req_id).await;
    if let Err(resp) = enforce_rate_limit(
        &state,
        RateLimitClass::Normal,
        &rate_limit_key_for_actor(actor, peer),
        &req_id,
    ) {
        return resp;
    }
    into_axum(handle_register_host_agent(state.db.pool(), actor, &req_id, &body).await)
}

async fn create_server(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let req_id = request_id(&headers);
    let actor = authenticate_user(&state, &headers, &req_id).await;
    if let Err(resp) = enforce_rate_limit(
        &state,
        RateLimitClass::Normal,
        &rate_limit_key_for_actor(actor, peer),
        &req_id,
    ) {
        return resp;
    }
    into_axum(handle_create_server(state.db.pool(), &state.registry, actor, &req_id, &body).await)
}

async fn list_servers(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let req_id = request_id(&headers);
    let actor = authenticate_user(&state, &headers, &req_id).await;
    into_axum(handle_list_servers(state.db.pool(), actor, &req_id).await)
}

async fn get_server(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Response {
    let req_id = request_id(&headers);
    let sid = match parse_uuid(&id, &req_id) {
        Ok(u) => u,
        Err(r) => return r,
    };
    let actor = authenticate_user(&state, &headers, &req_id).await;
    into_axum(handle_get_server(state.db.pool(), actor, sid, &req_id).await)
}

async fn update_server(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    body: Bytes,
) -> Response {
    let req_id = request_id(&headers);
    let sid = match parse_uuid(&id, &req_id) {
        Ok(u) => u,
        Err(r) => return r,
    };
    let actor = authenticate_user(&state, &headers, &req_id).await;
    into_axum(handle_update_server(state.db.pool(), actor, sid, &req_id, &body).await)
}

async fn delete_server(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Response {
    let req_id = request_id(&headers);
    let sid = match parse_uuid(&id, &req_id) {
        Ok(u) => u,
        Err(r) => return r,
    };
    let actor = authenticate_user(&state, &headers, &req_id).await;
    into_axum(handle_delete_server(state.db.pool(), actor, sid, &req_id).await)
}

async fn create_server_invite(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    body: Bytes,
) -> Response {
    let req_id = request_id(&headers);
    let sid = match parse_uuid(&id, &req_id) {
        Ok(u) => u,
        Err(r) => return r,
    };
    let actor = authenticate_user(&state, &headers, &req_id).await;
    if let Err(resp) = enforce_rate_limit(
        &state,
        RateLimitClass::Normal,
        &rate_limit_key_for_actor(actor, peer),
        &req_id,
    ) {
        return resp;
    }
    into_axum(handle_create_server_invite(state.db.pool(), actor, sid, &req_id, &body).await)
}

async fn revoke_server_invite(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath((id, invite_id)): AxumPath<(String, String)>,
) -> Response {
    let req_id = request_id(&headers);
    let sid = match parse_uuid(&id, &req_id) {
        Ok(u) => u,
        Err(r) => return r,
    };
    let iid = match parse_uuid(&invite_id, &req_id) {
        Ok(u) => u,
        Err(r) => return r,
    };
    let actor = authenticate_user(&state, &headers, &req_id).await;
    into_axum(handle_revoke_server_invite(state.db.pool(), actor, sid, iid, &req_id).await)
}

async fn claim_server_invite(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let req_id = request_id(&headers);
    if let Err(resp) = enforce_rate_limit(
        &state,
        RateLimitClass::Strict,
        &format!("ip:{}", peer.ip()),
        &req_id,
    ) {
        return resp;
    }
    let actor = authenticate_user(&state, &headers, &req_id).await;
    into_axum(handle_claim_server_invite(state.db.pool(), actor, &req_id, &body).await)
}

async fn list_server_members(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Response {
    let req_id = request_id(&headers);
    let sid = match parse_uuid(&id, &req_id) {
        Ok(u) => u,
        Err(r) => return r,
    };
    let actor = authenticate_user(&state, &headers, &req_id).await;
    into_axum(handle_list_server_members(state.db.pool(), actor, sid, &req_id).await)
}

async fn update_server_member(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath((id, uid)): AxumPath<(String, String)>,
    body: Bytes,
) -> Response {
    let req_id = request_id(&headers);
    let sid = match parse_uuid(&id, &req_id) {
        Ok(u) => u,
        Err(r) => return r,
    };
    let member_id = match parse_uuid(&uid, &req_id) {
        Ok(u) => u,
        Err(r) => return r,
    };
    let actor = authenticate_user(&state, &headers, &req_id).await;
    into_axum(
        handle_update_server_member(state.db.pool(), actor, sid, member_id, &req_id, &body).await,
    )
}

async fn revoke_server_member(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath((id, uid)): AxumPath<(String, String)>,
) -> Response {
    let req_id = request_id(&headers);
    let sid = match parse_uuid(&id, &req_id) {
        Ok(u) => u,
        Err(r) => return r,
    };
    let member_id = match parse_uuid(&uid, &req_id) {
        Ok(u) => u,
        Err(r) => return r,
    };
    let actor = authenticate_user(&state, &headers, &req_id).await;
    into_axum(handle_revoke_server_member(state.db.pool(), actor, sid, member_id, &req_id).await)
}

async fn create_server_command(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    body: Bytes,
) -> Response {
    let req_id = request_id(&headers);
    let sid = match parse_uuid(&id, &req_id) {
        Ok(u) => u,
        Err(r) => return r,
    };
    let idem_key = headers.get("idempotency-key").and_then(|v| v.to_str().ok());
    let actor = authenticate_user(&state, &headers, &req_id).await;
    if let Err(resp) = enforce_rate_limit(
        &state,
        RateLimitClass::Normal,
        &rate_limit_key_for_actor(actor, peer),
        &req_id,
    ) {
        return resp;
    }
    into_axum(
        handle_create_server_command(state.db.pool(), actor, sid, idem_key, &req_id, &body).await,
    )
}

async fn decide_server_command(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath((id, cmd_id)): AxumPath<(String, String)>,
    body: Bytes,
) -> Response {
    let req_id = request_id(&headers);
    let sid = match parse_uuid(&id, &req_id) {
        Ok(u) => u,
        Err(r) => return r,
    };
    let cid = match parse_uuid(&cmd_id, &req_id) {
        Ok(u) => u,
        Err(r) => return r,
    };
    let actor = authenticate_user(&state, &headers, &req_id).await;
    into_axum(handle_decide_server_command(state.db.pool(), actor, sid, cid, &req_id, &body).await)
}

async fn get_server_command(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath((id, cmd_id)): AxumPath<(String, String)>,
) -> Response {
    let req_id = request_id(&headers);
    let sid = match parse_uuid(&id, &req_id) {
        Ok(u) => u,
        Err(r) => return r,
    };
    let cid = match parse_uuid(&cmd_id, &req_id) {
        Ok(u) => u,
        Err(r) => return r,
    };
    let actor = authenticate_user(&state, &headers, &req_id).await;
    into_axum(
        handle_get_server_command(
            state.db.pool(),
            &state.ephemeral_invites,
            actor,
            sid,
            cid,
            &req_id,
        )
        .await,
    )
}

async fn agent_heartbeat(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let req_id = request_id(&headers);
    let Some(token) = extract_bearer(&headers) else {
        return into_axum::<()>(Err(ApiFailure::new(
            ApiErrorCode::Unauthenticated,
            "host agent token required",
            &req_id,
            None,
        )));
    };
    let agent = match authenticate_host_agent(state.db.pool(), token, &req_id).await {
        Ok(a) => a,
        Err(e) => return into_axum::<()>(Err(e)),
    };
    into_axum(handle_agent_heartbeat(state.db.pool(), &agent, &req_id, &body).await)
}

async fn agent_poll_commands(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let req_id = request_id(&headers);
    let Some(token) = extract_bearer(&headers) else {
        return into_axum::<()>(Err(ApiFailure::new(
            ApiErrorCode::Unauthenticated,
            "host agent token required",
            &req_id,
            None,
        )));
    };
    let agent = match authenticate_host_agent(state.db.pool(), token, &req_id).await {
        Ok(a) => a,
        Err(e) => return into_axum::<()>(Err(e)),
    };
    into_axum(handle_agent_poll_commands(state.db.pool(), &agent, &req_id).await)
}

async fn agent_complete_command(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    body: Bytes,
) -> Response {
    let req_id = request_id(&headers);
    let cid = match parse_uuid(&id, &req_id) {
        Ok(u) => u,
        Err(r) => return r,
    };
    let Some(token) = extract_bearer(&headers) else {
        return into_axum::<()>(Err(ApiFailure::new(
            ApiErrorCode::Unauthenticated,
            "host agent token required",
            &req_id,
            None,
        )));
    };
    let agent = match authenticate_host_agent(state.db.pool(), token, &req_id).await {
        Ok(a) => a,
        Err(e) => return into_axum::<()>(Err(e)),
    };
    into_axum(
        handle_agent_complete_command(
            state.db.pool(),
            &state.ephemeral_invites,
            &agent,
            cid,
            &req_id,
            &body,
        )
        .await,
    )
}

fn serve_file(path: &Path, content_type: &'static str) -> Response {
    match std::fs::read(path) {
        Ok(bytes) => ([(header::CONTENT_TYPE, content_type)], bytes).into_response(),
        Err(_) => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn serve_panel_index(State(state): State<Arc<AppState>>) -> Response {
    serve_file(
        &state.panel_dir.join("index.html"),
        "text/html; charset=utf-8",
    )
}

async fn serve_tokens_css(State(state): State<Arc<AppState>>) -> Response {
    serve_file(&state.tokens_css_path, "text/css; charset=utf-8")
}

async fn serve_panel_asset(
    State(state): State<Arc<AppState>>,
    AxumPath(file): AxumPath<String>,
) -> Response {
    let (name, content_type) = match file.as_str() {
        "panel.css" => ("panel.css", "text/css; charset=utf-8"),
        "panel.js" => ("panel.js", "application/javascript; charset=utf-8"),
        "api.js" => ("api.js", "application/javascript; charset=utf-8"),
        _ => return StatusCode::NOT_FOUND.into_response(),
    };
    serve_file(&state.panel_dir.join("src").join(name), content_type)
}
