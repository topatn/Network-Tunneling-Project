//! Non-blocking background worker coordinating in-process [`EngineBridge`] operations for the
//! native `eframe`/`egui` desktop GUI.
//!
//! All potentially blocking I/O (Mojang manifest fetches, artifact downloads, local probes,
//! Tailscale/Radmin CLI detection, server start/stop, world backups) executes on this worker
//! thread so the GUI frame loop stays responsive.

use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread;

use eframe::egui;

use crate::engine_bridge::{EngineBridge, EngineStatusSnapshotDto, ManagedServerActionResponseDto};

/// Command dispatched from the GUI thread to the background worker.
#[derive(Debug, Clone)]
pub enum WorkerCommand {
    /// Refresh core dashboard, servers, overlay adapters, and host-agent snapshots.
    RefreshOverview,
    /// Lightweight in-memory refresh (status, managed server, local servers, host agent) with
    /// zero external CLI subprocess spawns (`tailscale` / `netsh`) for periodic background ticks.
    RefreshLight,
    /// Refresh console logs and whitelist for the active legacy or per-server context.
    RefreshServerLive {
        /// Optional multi-server slug; `None` queries the default legacy managed server endpoints.
        slug: Option<String>,
    },
    /// Execute any in-process `/api/engine/*` handler directly via [`EngineBridge::invoke_json`].
    InvokeJson {
        /// Caller-defined tag identifying how the GUI should apply the response.
        tag: String,
        /// HTTP verb (`"GET"`, `"POST"`, `"DELETE"`).
        method: &'static str,
        /// Engine route path (e.g. `"/api/engine/tailscale/start"`).
        path: String,
        /// Optional JSON body.
        body: Option<serde_json::Value>,
    },
    /// Export redacted diagnostics bundle (`FR-013`, `PRIV-002`).
    ExportDiagnostics,
}

/// Snapshot bundle returned by [`WorkerCommand::RefreshOverview`].
#[derive(Debug, Clone)]
pub struct OverviewBundle {
    /// 5-layer engine status snapshot.
    pub status: Option<EngineStatusSnapshotDto>,
    /// Managed server status response.
    pub managed: Option<ManagedServerActionResponseDto>,
    /// Local multi-server registry list.
    pub servers: Vec<serde_json::Value>,
    /// Tailscale status payload.
    pub tailscale: Option<serde_json::Value>,
    /// Radmin VPN status payload.
    pub radmin: Option<serde_json::Value>,
    /// Host-agent Web Panel status payload.
    pub agent: Option<serde_json::Value>,
}

/// Live server console + whitelist bundle.
#[derive(Debug, Clone)]
pub struct ServerLiveBundle {
    /// Optional server slug.
    pub slug: Option<String>,
    /// Redacted log lines.
    pub logs: Vec<String>,
    /// Whitelist JSON entries.
    pub whitelist: Vec<serde_json::Value>,
}

/// Event delivered from the background worker back to the GUI thread.
#[derive(Debug, Clone)]
pub enum WorkerEvent {
    /// Periodic or manual full overview refresh completed.
    Overview(Box<OverviewBundle>),
    /// Live console & whitelist refresh completed.
    ServerLive(ServerLiveBundle),
    /// Generic in-process JSON invocation completed.
    JsonResult {
        /// Matching request tag.
        tag: String,
        /// Whether the call succeeded.
        ok: bool,
        /// Parsed JSON response payload when `ok == true`.
        payload: serde_json::Value,
        /// Plain-language error message when `ok == false`.
        error: Option<String>,
    },
    /// Redacted diagnostics export finished.
    Diagnostics(Result<String, String>),
}

/// Handle owned by the `eframe::App` for sending non-blocking commands and polling results.
pub struct BridgeWorker {
    tx: Sender<WorkerCommand>,
    rx: Receiver<WorkerEvent>,
    repaint_ctx: Arc<Mutex<Option<egui::Context>>>,
}

impl BridgeWorker {
    /// Spawn the background worker thread bound to an in-process [`EngineBridge`].
    pub fn spawn(bridge: Arc<EngineBridge>) -> Self {
        let (cmd_tx, cmd_rx) = mpsc::channel::<WorkerCommand>();
        let (evt_tx, evt_rx) = mpsc::channel::<WorkerEvent>();
        let repaint_ctx: Arc<Mutex<Option<egui::Context>>> = Arc::new(Mutex::new(None));
        let repaint_clone = Arc::clone(&repaint_ctx);

        let _ = thread::Builder::new()
            .name("gtt-ui-worker".to_owned())
            .spawn(move || {
                while let Ok(cmd) = cmd_rx.recv() {
                    let event = execute_command(&bridge, cmd);
                    if evt_tx.send(event).is_err() {
                        break;
                    }
                    if let Ok(guard) = repaint_clone.lock() {
                        if let Some(ctx) = guard.as_ref() {
                            ctx.request_repaint();
                        }
                    }
                }
            });

        Self {
            tx: cmd_tx,
            rx: evt_rx,
            repaint_ctx,
        }
    }

    /// Register the active `egui::Context` so worker replies immediately trigger a repaint.
    pub fn attach_context(&self, ctx: &egui::Context) {
        if let Ok(mut guard) = self.repaint_ctx.lock() {
            if guard.is_none() {
                *guard = Some(ctx.clone());
            }
        }
    }

    /// Queue a background command without blocking the UI thread.
    pub fn send(&self, cmd: WorkerCommand) {
        let _ = self.tx.send(cmd);
    }

    /// Drain all currently available worker events without blocking.
    pub fn drain_events(&self) -> Vec<WorkerEvent> {
        let mut out = Vec::new();
        while let Ok(evt) = self.rx.try_recv() {
            out.push(evt);
        }
        out
    }
}

fn execute_command(bridge: &EngineBridge, cmd: WorkerCommand) -> WorkerEvent {
    match cmd {
        WorkerCommand::RefreshLight => {
            let status = bridge.get_status().ok();
            let managed = bridge.get_managed_server_status().ok();
            let servers = bridge
                .invoke_json("GET", "/api/engine/servers", None)
                .ok()
                .and_then(|v| v.get("servers").and_then(|s| s.as_array()).cloned())
                .unwrap_or_default();
            let agent = bridge
                .invoke_json("GET", "/api/engine/agent/status", None)
                .ok();
            WorkerEvent::Overview(Box::new(OverviewBundle {
                status,
                managed,
                servers,
                tailscale: None,
                radmin: None,
                agent,
            }))
        }
        WorkerCommand::RefreshOverview => {
            let status = bridge.get_status().ok();
            let managed = bridge.get_managed_server_status().ok();
            let servers = bridge
                .invoke_json("GET", "/api/engine/servers", None)
                .ok()
                .and_then(|v| v.get("servers").and_then(|s| s.as_array()).cloned())
                .unwrap_or_default();
            let tailscale = bridge
                .invoke_json("GET", "/api/engine/tailscale/status", None)
                .ok();
            let radmin = bridge
                .invoke_json("GET", "/api/engine/radmin/status", None)
                .ok();
            let agent = bridge
                .invoke_json("GET", "/api/engine/agent/status", None)
                .ok();
            WorkerEvent::Overview(Box::new(OverviewBundle {
                status,
                managed,
                servers,
                tailscale,
                radmin,
                agent,
            }))
        }
        WorkerCommand::RefreshServerLive { slug } => {
            let (logs_path, wl_path) = match &slug {
                Some(s) => (
                    format!("/api/engine/servers/{s}/logs"),
                    format!("/api/engine/servers/{s}/whitelist"),
                ),
                None => (
                    "/api/engine/server/logs".to_owned(),
                    "/api/engine/server/whitelist".to_owned(),
                ),
            };
            let logs = bridge
                .invoke_json("GET", &logs_path, None)
                .ok()
                .and_then(|v| v.get("lines").and_then(|a| a.as_array()).cloned())
                .map(|arr| {
                    arr.into_iter()
                        .filter_map(|x| x.as_str().map(str::to_owned))
                        .collect()
                })
                .unwrap_or_default();
            let whitelist = bridge
                .invoke_json("GET", &wl_path, None)
                .ok()
                .and_then(|v| {
                    v.get("entries")
                        .or_else(|| v.get("whitelist"))
                        .and_then(|a| a.as_array())
                        .cloned()
                })
                .unwrap_or_default();
            WorkerEvent::ServerLive(ServerLiveBundle {
                slug,
                logs,
                whitelist,
            })
        }
        WorkerCommand::InvokeJson {
            tag,
            method,
            path,
            body,
        } => match bridge.invoke_json(method, &path, body.as_ref()) {
            Ok(payload) => WorkerEvent::JsonResult {
                tag,
                ok: true,
                payload,
                error: None,
            },
            Err(err) => WorkerEvent::JsonResult {
                tag,
                ok: false,
                payload: serde_json::Value::Null,
                error: Some(err),
            },
        },
        WorkerCommand::ExportDiagnostics => WorkerEvent::Diagnostics(bridge.export_diagnostics()),
    }
}
