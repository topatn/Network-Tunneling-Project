//! Networking views: `Overlay Network` (Tailscale & Radmin VPN), `Web Panel` (Host-Agent Pairing),
//! and `Relay Tunnel` (3-Part Independent Status Dashboard, `T-083`, `UX-002`, `UX-006`).

use eframe::egui::{self, RichText, Ui};

use crate::ui::commands::{
    delete_tailscale_invite_cmd, save_tailscale_port_cmd, save_tailscale_token_cmd,
};
use crate::ui::components::{
    action_bar, card_divider_heading, card_header, code_block, copy_field, form_grid,
    grid_input_width, icon_danger_button, icon_primary_button, icon_secondary_button, info_callout,
    inline_empty_state, inline_form_row, list_row_split, section_card, section_heading,
    segmented_tabs, status_badge, sub_heading, sub_panel, three_layer_status_panel, StatusTone,
    CARD_GAP, INPUT_PORT_W, INPUT_STD_W, INPUT_WIDE_W,
};
use crate::ui::icons::Icon;
use crate::ui::state::{DesktopUiState, OverlayTab};
use crate::ui::theme::GttPalette;
use crate::ui::worker::{BridgeWorker, WorkerCommand};

fn json_str<'a>(v: Option<&'a serde_json::Value>, key: &str) -> &'a str {
    v.and_then(|o| o.get(key))
        .and_then(|x| x.as_str())
        .unwrap_or("")
}

fn json_bool(v: Option<&serde_json::Value>, key: &str) -> bool {
    v.and_then(|o| o.get(key))
        .and_then(|x| x.as_bool())
        .unwrap_or(false)
}

/// Render the `Overlay Network` view (`ADR-022`, `ADR-024`, `ADR-025`).
pub fn render_overlay_network(
    ui: &mut Ui,
    p: GttPalette,
    state: &mut DesktopUiState,
    worker: &BridgeWorker,
) {
    inline_form_row(ui, |ui| {
        segmented_tabs(
            ui,
            p,
            &mut state.overlay_draft.tab,
            &[
                (
                    OverlayTab::Tailscale,
                    Icon::Overlay,
                    "Tailscale Node Sharing (Primary)",
                ),
                (
                    OverlayTab::Radmin,
                    Icon::ShieldUser,
                    "Radmin VPN (Assisted Windows)",
                ),
            ],
        );
        if icon_secondary_button(ui, p, Icon::Refresh, "Refresh Status", true).clicked() {
            state.busy_label = Some("Detecting overlay adapters...".to_owned());
            worker.send(WorkerCommand::RefreshOverview);
        }
    });

    ui.add_space(CARD_GAP);
    match state.overlay_draft.tab {
        OverlayTab::Tailscale => render_tailscale_pane(ui, p, state, worker),
        OverlayTab::Radmin => render_radmin_pane(ui, p, state, worker),
    }
}

fn render_tailscale_pane(
    ui: &mut Ui,
    p: GttPalette,
    state: &mut DesktopUiState,
    worker: &BridgeWorker,
) {
    let (
        detected,
        active,
        ts_ip,
        magic_dns,
        token_configured,
        share_admin_url,
        security_note,
        acl_snippet,
        active_endpoints,
    ) = {
        let ts = state.tailscale_status.as_ref();
        let eps: Vec<String> = ts
            .and_then(|o| o.get("active_endpoints"))
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|e| {
                        e.as_str().map(str::to_owned).or_else(|| {
                            e.get("address")
                                .or_else(|| e.get("display_address"))
                                .and_then(|s| s.as_str())
                                .map(str::to_owned)
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();
        (
            json_bool(ts, "online"),
            json_bool(ts, "forwarder_active"),
            json_str(ts, "tailscale_ipv4").to_owned(),
            json_str(ts, "dns_name").to_owned(),
            json_bool(ts, "api_token_configured"),
            json_str(ts, "share_admin_url").to_owned(),
            json_str(ts, "security_note").to_owned(),
            json_str(ts, "acl_snippet").to_owned(),
            eps,
        )
    };

    section_card(ui, p, |ui| {
        card_header(
            ui,
            p,
            Icon::Overlay,
            "Tailscale Tailnet Node Share (Zero Relay Egress)",
            None,
            |ui| {
                status_badge(
                    ui,
                    p,
                    if active {
                        StatusTone::Ok
                    } else {
                        StatusTone::Neutral
                    },
                    if active {
                        "Forwarder Active"
                    } else {
                        "Forwarder Stopped"
                    },
                );
                status_badge(
                    ui,
                    p,
                    if detected {
                        StatusTone::Ok
                    } else {
                        StatusTone::Warn
                    },
                    if detected {
                        "Tailscale Detected"
                    } else {
                        "Tailscale Not Detected"
                    },
                );
            },
        );
        if !ts_ip.is_empty() {
            let addr = format!("{ts_ip}:{}", state.overlay_draft.tailscale_port.trim());
            if copy_field(ui, p, "Tailscale Join Address:", &addr) {
                state.push_toast("Copied Tailscale join address", false);
            }
        }
        if !magic_dns.is_empty() {
            ui.add_space(4.0);
            let dns_addr = format!("{magic_dns}:{}", state.overlay_draft.tailscale_port.trim());
            if copy_field(ui, p, "MagicDNS Address:", &dns_addr) {
                state.push_toast("Copied MagicDNS address", false);
            }
        }
        ui.add_space(10.0);
        form_grid("tailscale_config_grid").show(ui, |ui| {
            ui.label(RichText::new("Overlay Listen Port:").color(p.text));
            ui.add(
                egui::TextEdit::singleline(&mut state.overlay_draft.tailscale_port)
                    .desired_width(INPUT_PORT_W),
            );
            ui.end_row();
        });
        action_bar(ui, |ui| {
            if icon_primary_button(ui, p, Icon::Play, "Start Tailscale Forwarder", true).clicked() {
                let port: u16 = state
                    .overlay_draft
                    .tailscale_port
                    .trim()
                    .parse()
                    .unwrap_or(25565);
                state.busy_label = Some("Starting Tailscale forwarder...".to_owned());
                worker.send(WorkerCommand::InvokeJson {
                    tag: "tailscale_start".to_owned(),
                    method: "POST",
                    path: "/api/engine/tailscale/start".to_owned(),
                    body: Some(serde_json::json!({ "port": port })),
                });
            }
            if icon_secondary_button(ui, p, Icon::Save, "Save Port", true).clicked() {
                let port: u16 = state
                    .overlay_draft
                    .tailscale_port
                    .trim()
                    .parse()
                    .unwrap_or(25565);
                worker.send(save_tailscale_port_cmd(port));
            }
            if icon_danger_button(ui, p, Icon::Stop, "Stop Forwarder", active).clicked() {
                worker.send(WorkerCommand::InvokeJson {
                    tag: "tailscale_stop".to_owned(),
                    method: "POST",
                    path: "/api/engine/tailscale/stop".to_owned(),
                    body: Some(serde_json::json!({})),
                });
            }
        });
        if !share_admin_url.is_empty() {
            ui.add_space(8.0);
            ui.hyperlink_to("Open Tailscale Admin Console ↗", &share_admin_url);
        }
        if !active_endpoints.is_empty() {
            ui.add_space(10.0);
            sub_heading(ui, p, "Active Tailscale Endpoints");
            for ep in &active_endpoints {
                if copy_field(ui, p, "", ep) {
                    state.push_toast(format!("Copied {ep}"), false);
                }
            }
        }
        if !security_note.is_empty() {
            ui.add_space(10.0);
            info_callout(ui, p, StatusTone::Info, Icon::Lock, &security_note);
        }
        if !acl_snippet.is_empty() {
            ui.add_space(12.0);
            sub_panel(
                ui,
                p,
                "tailscale_acl_snippet",
                "Recommended Least-Privilege Tailnet ACL JSON",
                false,
                |ui| {
                    if code_block(
                        ui,
                        p,
                        "tailscale_acl_scroll",
                        "Tailnet ACL Policy JSON",
                        &acl_snippet,
                        160.0,
                    ) {
                        state.push_toast("Copied Tailscale ACL snippet", false);
                    }
                },
            );
        }
    });

    ui.add_space(CARD_GAP);
    section_card(ui, p, |ui| {
        card_header(
            ui,
            p,
            Icon::Lock,
            "Optional Tailscale API v2 Token (Encrypted Vault Only)",
            None,
            |ui| {
                status_badge(
                    ui,
                    p,
                    if token_configured {
                        StatusTone::Ok
                    } else {
                        StatusTone::Neutral
                    },
                    if token_configured {
                        "Token Saved in Vault"
                    } else {
                        "No Token Saved"
                    },
                );
            },
        );
        let std_w = grid_input_width(ui, INPUT_STD_W);
        form_grid("tailscale_token_grid").show(ui, |ui| {
            ui.label(RichText::new("API Token:").color(p.text));
            ui.add(
                egui::TextEdit::singleline(&mut state.overlay_draft.tailscale_token_input)
                    .password(true)
                    .hint_text("tskey-api-...")
                    .desired_width(std_w),
            );
            ui.end_row();
        });
        action_bar(ui, |ui| {
            if icon_primary_button(
                ui,
                p,
                Icon::Save,
                "Save to Vault",
                !state.overlay_draft.tailscale_token_input.trim().is_empty(),
            )
            .clicked()
            {
                let tok = state.overlay_draft.tailscale_token_input.trim().to_owned();
                state.overlay_draft.tailscale_token_input.clear();
                worker.send(save_tailscale_token_cmd(&tok));
            }
            if icon_danger_button(ui, p, Icon::Trash, "Remove Token", token_configured).clicked() {
                worker.send(WorkerCommand::InvokeJson {
                    tag: "tailscale_token_del".to_owned(),
                    method: "DELETE",
                    path: "/api/engine/tailscale/token".to_owned(),
                    body: None,
                });
            }
        });

        card_divider_heading(ui, p, "Device Share Invites");
        form_grid("tailscale_invite_grid").show(ui, |ui| {
            ui.label(RichText::new("Friend Email (opt):").color(p.text));
            ui.add(
                egui::TextEdit::singleline(&mut state.overlay_draft.tailscale_invite_email)
                    .hint_text("Optional recipient email")
                    .desired_width(std_w),
            );
            ui.end_row();
            ui.label(RichText::new("Link Usage:").color(p.text));
            ui.checkbox(
                &mut state.overlay_draft.tailscale_invite_multi_use,
                "Allow multiple friends to claim this link",
            );
            ui.end_row();
        });
        action_bar(ui, |ui| {
            if icon_secondary_button(
                ui,
                p,
                Icon::Invite,
                "Create Device Share Invite",
                token_configured,
            )
            .clicked()
            {
                let mut body = serde_json::json!({
                    "multi_use": state.overlay_draft.tailscale_invite_multi_use
                });
                if let Some(obj) = body.as_object_mut() {
                    if !state.overlay_draft.tailscale_invite_email.trim().is_empty() {
                        obj.insert(
                            "email".to_owned(),
                            serde_json::json!(state.overlay_draft.tailscale_invite_email.trim()),
                        );
                    }
                }
                state.busy_label = Some("Creating Tailscale device share invite...".to_owned());
                worker.send(WorkerCommand::InvokeJson {
                    tag: "tailscale_invite_create".to_owned(),
                    method: "POST",
                    path: "/api/engine/tailscale/invite".to_owned(),
                    body: Some(body),
                });
            }
        });
        if let Some(url) = state.overlay_draft.last_tailscale_invite_url.clone() {
            ui.add_space(8.0);
            if copy_field(ui, p, "Latest Device Share Invite URL:", &url) {
                state.push_toast("Copied Tailscale share link", false);
            }
        }
        if !state.overlay_draft.tailscale_invites.is_empty() {
            ui.add_space(10.0);
            sub_heading(ui, p, "Created Device Share Invites (Revocable)");
            for inv in state.overlay_draft.tailscale_invites.clone() {
                let inv_id = inv
                    .get("id")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_owned();
                let inv_url = inv
                    .get("invite_url")
                    .or_else(|| inv.get("url"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_owned();
                let email = inv
                    .get("email")
                    .and_then(|v| v.as_str())
                    .unwrap_or("open link");
                list_row_split(
                    ui,
                    p,
                    |ui| {
                        ui.label(
                            RichText::new(format!("{email} ({inv_id})"))
                                .small()
                                .strong()
                                .color(p.text),
                        );
                    },
                    |ui| {
                        if !inv_id.is_empty()
                            && icon_danger_button(ui, p, Icon::Trash, "Revoke", token_configured)
                                .clicked()
                        {
                            worker.send(delete_tailscale_invite_cmd(&inv_id));
                        }
                        if !inv_url.is_empty()
                            && icon_secondary_button(ui, p, Icon::Copy, "Copy Link", true).clicked()
                        {
                            ui.ctx().copy_text(inv_url.clone());
                            state.push_toast("Copied Tailscale invite link", false);
                        }
                    },
                );
            }
        }
    });
}

fn render_radmin_pane(
    ui: &mut Ui,
    p: GttPalette,
    state: &mut DesktopUiState,
    worker: &BridgeWorker,
) {
    let (detected, active, rad_ip, has_pw, security_note, active_endpoints) = {
        let rad = state.radmin_status.as_ref();
        let eps: Vec<String> = rad
            .and_then(|o| o.get("active_endpoints"))
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|e| {
                        e.as_str().map(str::to_owned).or_else(|| {
                            e.get("address")
                                .or_else(|| e.get("display_address"))
                                .and_then(|s| s.as_str())
                                .map(str::to_owned)
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();
        (
            json_bool(rad, "adapter_present"),
            json_bool(rad, "forwarder_active"),
            json_str(rad, "radmin_ipv4").to_owned(),
            json_bool(rad, "password_configured"),
            json_str(rad, "security_note").to_owned(),
            eps,
        )
    };

    section_card(ui, p, |ui| {
        card_header(
            ui,
            p,
            Icon::ShieldUser,
            "Radmin VPN Assisted Mode (26.0.0.0/8 · Zero GUI Automation)",
            None,
            |ui| {
                status_badge(
                    ui,
                    p,
                    if active {
                        StatusTone::Ok
                    } else {
                        StatusTone::Neutral
                    },
                    if active {
                        "Forwarder Active"
                    } else {
                        "Forwarder Stopped"
                    },
                );
                status_badge(
                    ui,
                    p,
                    if detected {
                        StatusTone::Ok
                    } else {
                        StatusTone::Warn
                    },
                    if detected {
                        "Radmin Adapter Detected"
                    } else {
                        "Radmin Adapter Not Detected"
                    },
                );
            },
        );
        if !rad_ip.is_empty() {
            let addr = format!("{rad_ip}:{}", state.overlay_draft.radmin_port.trim());
            if copy_field(ui, p, "Radmin Join Address:", &addr) {
                state.push_toast("Copied Radmin join address", false);
            }
        }
        ui.add_space(10.0);
        let std_w = grid_input_width(ui, INPUT_STD_W);
        form_grid("radmin_config_grid").show(ui, |ui| {
            ui.label(RichText::new("Radmin Network Name:").color(p.text));
            ui.add(
                egui::TextEdit::singleline(&mut state.overlay_draft.radmin_network_name)
                    .hint_text("Your Radmin VPN room name")
                    .desired_width(std_w),
            );
            ui.end_row();
            ui.label(RichText::new("Room Password (Vault only):").color(p.text));
            ui.add(
                egui::TextEdit::singleline(&mut state.overlay_draft.radmin_password_input)
                    .password(true)
                    .hint_text("Never uploaded to control plane")
                    .desired_width(std_w),
            );
            ui.end_row();
            ui.label(RichText::new("Overlay Listen Port:").color(p.text));
            ui.add(
                egui::TextEdit::singleline(&mut state.overlay_draft.radmin_port)
                    .desired_width(INPUT_PORT_W),
            );
            ui.end_row();
        });
        action_bar(ui, |ui| {
            if icon_primary_button(ui, p, Icon::Play, "Start Radmin Forwarder", true).clicked() {
                let port: u16 = state
                    .overlay_draft
                    .radmin_port
                    .trim()
                    .parse()
                    .unwrap_or(25566);
                state.busy_label = Some("Starting Radmin forwarder...".to_owned());
                worker.send(WorkerCommand::InvokeJson {
                    tag: "radmin_start".to_owned(),
                    method: "POST",
                    path: "/api/engine/radmin/start".to_owned(),
                    body: Some(serde_json::json!({ "port": port })),
                });
            }
            if icon_secondary_button(ui, p, Icon::Save, "Save Radmin Details", true).clicked() {
                let port: u16 = state
                    .overlay_draft
                    .radmin_port
                    .trim()
                    .parse()
                    .unwrap_or(25566);
                let mut body = serde_json::json!({
                    "network_name": state.overlay_draft.radmin_network_name.trim(),
                    "port": port,
                });
                if !state.overlay_draft.radmin_password_input.is_empty() {
                    if let Some(obj) = body.as_object_mut() {
                        obj.insert(
                            "password".to_owned(),
                            serde_json::json!(state.overlay_draft.radmin_password_input),
                        );
                    }
                    state.overlay_draft.radmin_password_input.clear();
                }
                worker.send(WorkerCommand::InvokeJson {
                    tag: "radmin_config_save".to_owned(),
                    method: "POST",
                    path: "/api/engine/radmin/config".to_owned(),
                    body: Some(body),
                });
            }
            if icon_secondary_button(ui, p, Icon::Eye, "Reveal / Copy Room Password", has_pw)
                .clicked()
            {
                worker.send(WorkerCommand::InvokeJson {
                    tag: "radmin_reveal_pw".to_owned(),
                    method: "POST",
                    path: "/api/engine/radmin/copy-password".to_owned(),
                    body: Some(serde_json::json!({})),
                });
            }
            if icon_danger_button(ui, p, Icon::Stop, "Stop Forwarder", active).clicked() {
                worker.send(WorkerCommand::InvokeJson {
                    tag: "radmin_stop".to_owned(),
                    method: "POST",
                    path: "/api/engine/radmin/stop".to_owned(),
                    body: Some(serde_json::json!({})),
                });
            }
        });

        if let Some(pw) = state.overlay_draft.revealed_radmin_password.clone() {
            ui.add_space(10.0);
            inline_form_row(ui, |ui| {
                if copy_field(ui, p, "Vault Room Password:", &pw) {
                    state.push_toast("Copied Radmin room password", false);
                }
                if icon_secondary_button(ui, p, Icon::EyeOff, "Hide", true).clicked() {
                    state.overlay_draft.revealed_radmin_password = None;
                }
            });
        }
        if !active_endpoints.is_empty() {
            ui.add_space(10.0);
            sub_heading(ui, p, "Active Radmin Endpoints");
            for ep in &active_endpoints {
                if copy_field(ui, p, "", ep) {
                    state.push_toast(format!("Copied {ep}"), false);
                }
            }
        }
        if !security_note.is_empty() {
            ui.add_space(10.0);
            info_callout(ui, p, StatusTone::Info, Icon::Lock, &security_note);
        }
        ui.add_space(12.0);
        sub_panel(
            ui,
            p,
            "radmin_setup_guide",
            "Assisted Manual Setup Guide (Zero GUI Automation)",
            false,
            |ui| {
                ui.label(
                    RichText::new(
                        "1. Open the Radmin VPN desktop app and create a private gaming network.\n\
                         2. Record your room name and room password above (stored strictly in the encrypted local vault).\n\
                         3. Click 'Start Radmin Forwarder' to bind your loopback game server to your 26.x.x.x Radmin adapter.\n\
                         4. Share the Radmin Join Address (26.x.x.x:<port>) and room credentials with trusted friends.",
                    )
                    .small()
                    .color(p.text_muted),
                );
            },
        );
    });
}

/// Render the `Web Panel` Host-Agent Pairing view (`ADR-024`).
pub fn render_web_panel(
    ui: &mut Ui,
    p: GttPalette,
    state: &mut DesktopUiState,
    worker: &BridgeWorker,
) {
    let agent = state.agent_status.as_ref();
    let paired = json_bool(agent, "paired");
    let connected = json_bool(agent, "connected");
    let last_hb = json_str(agent, "last_heartbeat_at").to_owned();
    let last_err = json_str(agent, "last_error").to_owned();
    let idle_rem = agent
        .and_then(|o| o.get("idle_seconds_remaining"))
        .and_then(|v| v.as_u64());

    section_card(ui, p, |ui| {
        card_header(
            ui,
            p,
            Icon::WebPanel,
            "Remote Shared Web Panel Pairing",
            Some(
                "Pair this desktop host agent with your control-plane web panel so invited \
                 friends can see server status and request a start while game servers remain 100% \
                 on your PC.",
            ),
            |ui| {
                if paired {
                    status_badge(
                        ui,
                        p,
                        if connected {
                            StatusTone::Ok
                        } else {
                            StatusTone::Warn
                        },
                        if connected {
                            "Heartbeat Connected"
                        } else {
                            "Disconnected"
                        },
                    );
                }
                status_badge(
                    ui,
                    p,
                    if paired {
                        StatusTone::Ok
                    } else {
                        StatusTone::Neutral
                    },
                    if paired { "Paired" } else { "Not Paired" },
                );
            },
        );
        if paired {
            let mut telemetry = format!(
                "Last heartbeat: {}",
                if last_hb.is_empty() {
                    "pending"
                } else {
                    &last_hb
                }
            );
            if let Some(secs) = idle_rem {
                telemetry.push_str(&format!(
                    " · Idle auto-stop in {}m {}s",
                    secs / 60,
                    secs % 60
                ));
            }
            ui.label(RichText::new(telemetry).small().color(p.text_muted));
            if !last_err.is_empty() {
                ui.add_space(6.0);
                info_callout(
                    ui,
                    p,
                    StatusTone::Warn,
                    Icon::Warning,
                    &format!("Last agent error: {last_err}"),
                );
            }
            ui.add_space(8.0);
        }

        let wide_w = grid_input_width(ui, INPUT_WIDE_W);
        let std_w = grid_input_width(ui, INPUT_STD_W);
        form_grid("web_panel_grid").show(ui, |ui| {
            ui.label(RichText::new("Control Plane URL:").color(p.text));
            ui.add(
                egui::TextEdit::singleline(&mut state.web_panel_draft.control_plane_url)
                    .hint_text("https://your-panel-host")
                    .desired_width(wide_w),
            );
            ui.end_row();
            ui.label(RichText::new("Host Agent Token (Vault):").color(p.text));
            ui.add(
                egui::TextEdit::singleline(&mut state.web_panel_draft.agent_token_input)
                    .password(true)
                    .hint_text("gtt_ha_...")
                    .desired_width(wide_w),
            );
            ui.end_row();
            ui.label(RichText::new("Host Agent ID (optional):").color(p.text));
            ui.add(
                egui::TextEdit::singleline(&mut state.web_panel_draft.host_agent_id)
                    .hint_text("UUID from panel pairing screen (optional)")
                    .desired_width(wide_w),
            );
            ui.end_row();
            ui.label(RichText::new("Server ID (optional):").color(p.text));
            ui.add(
                egui::TextEdit::singleline(&mut state.web_panel_draft.server_id)
                    .hint_text("UUID of linked panel server (optional)")
                    .desired_width(wide_w),
            );
            ui.end_row();
            ui.label(RichText::new("Server Slug:").color(p.text));
            ui.add(
                egui::TextEdit::singleline(&mut state.web_panel_draft.server_slug)
                    .hint_text("Server slug from My Servers")
                    .desired_width(std_w),
            );
            ui.end_row();
            ui.label(RichText::new("Preferred Transport:").color(p.text));
            egui::ComboBox::from_id_salt("agent_pref_transport")
                .width(std_w)
                .selected_text(&state.web_panel_draft.preferred_transport)
                .show_ui(ui, |ui| {
                    ui.selectable_value(
                        &mut state.web_panel_draft.preferred_transport,
                        "tailscale".to_owned(),
                        "tailscale",
                    );
                    ui.selectable_value(
                        &mut state.web_panel_draft.preferred_transport,
                        "radmin".to_owned(),
                        "radmin",
                    );
                });
            ui.end_row();
            ui.label(RichText::new("Idle Auto-Stop:").color(p.text));
            inline_form_row(ui, |ui| {
                ui.checkbox(
                    &mut state.web_panel_draft.idle_shutdown_enabled,
                    "Enabled (minutes):",
                );
                ui.add(
                    egui::TextEdit::singleline(&mut state.web_panel_draft.idle_shutdown_minutes)
                        .desired_width(INPUT_PORT_W),
                );
            });
            ui.end_row();
        });

        action_bar(ui, |ui| {
            if icon_primary_button(
                ui,
                p,
                Icon::Link,
                "Pair Host Agent",
                !state.web_panel_draft.control_plane_url.trim().is_empty()
                    && !state.web_panel_draft.agent_token_input.trim().is_empty(),
            )
            .clicked()
            {
                let token = state.web_panel_draft.agent_token_input.trim().to_owned();
                state.web_panel_draft.agent_token_input.clear();
                let mut body = serde_json::json!({
                    "control_plane_url": state.web_panel_draft.control_plane_url.trim(),
                    "agent_token": token,
                    "server_slug": state.web_panel_draft.server_slug.trim(),
                    "preferred_transport": state.web_panel_draft.preferred_transport,
                });
                if let Some(obj) = body.as_object_mut() {
                    if !state.web_panel_draft.host_agent_id.trim().is_empty() {
                        obj.insert(
                            "host_agent_id".to_owned(),
                            serde_json::json!(state.web_panel_draft.host_agent_id.trim()),
                        );
                    }
                    if !state.web_panel_draft.server_id.trim().is_empty() {
                        obj.insert(
                            "server_id".to_owned(),
                            serde_json::json!(state.web_panel_draft.server_id.trim()),
                        );
                    }
                }
                state.busy_label = Some("Pairing host agent...".to_owned());
                worker.send(WorkerCommand::InvokeJson {
                    tag: "agent_pair".to_owned(),
                    method: "POST",
                    path: "/api/engine/agent/pair".to_owned(),
                    body: Some(body),
                });
            }
            if icon_secondary_button(ui, p, Icon::Save, "Save Agent Config", true).clicked() {
                let mins: u16 = state
                    .web_panel_draft
                    .idle_shutdown_minutes
                    .trim()
                    .parse()
                    .unwrap_or(15);
                let mut body = serde_json::json!({
                    "preferred_transport": state.web_panel_draft.preferred_transport,
                    "idle_shutdown_enabled": state.web_panel_draft.idle_shutdown_enabled,
                    "idle_shutdown_minutes": mins,
                });
                if let Some(obj) = body.as_object_mut() {
                    let slug_trim = state.web_panel_draft.server_slug.trim();
                    if !slug_trim.is_empty() {
                        obj.insert("server_slug".to_owned(), serde_json::json!(slug_trim));
                    }
                }
                worker.send(WorkerCommand::InvokeJson {
                    tag: "agent_config".to_owned(),
                    method: "POST",
                    path: "/api/engine/agent/config".to_owned(),
                    body: Some(body),
                });
            }
            if icon_danger_button(ui, p, Icon::Trash, "Unpair", paired).clicked() {
                worker.send(WorkerCommand::InvokeJson {
                    tag: "agent_unpair".to_owned(),
                    method: "POST",
                    path: "/api/engine/agent/unpair".to_owned(),
                    body: Some(serde_json::json!({})),
                });
            }
        });
    });

    ui.add_space(CARD_GAP);
    section_card(ui, p, |ui| {
        section_heading(
            ui,
            p,
            Icon::ShieldUser,
            "Pending Remote Start Approvals (Host Approval Default)",
            None,
        );
        let pending = agent
            .and_then(|v| v.get("pending_approvals"))
            .and_then(|a| a.as_array())
            .cloned()
            .unwrap_or_default();
        if pending.is_empty() {
            inline_empty_state(ui, p, Icon::ShieldUser, "No pending friend start requests.");
        } else {
            for cmd in pending {
                let cmd_id = cmd.get("id").and_then(|v| v.as_str()).unwrap_or("");
                let kind = cmd.get("kind").and_then(|v| v.as_str()).unwrap_or("start");
                list_row_split(
                    ui,
                    p,
                    |ui| {
                        ui.label(
                            RichText::new(format!("Request {kind} ({cmd_id})"))
                                .strong()
                                .color(p.text),
                        );
                    },
                    |ui| {
                        if icon_danger_button(ui, p, Icon::Error, "Deny", true).clicked() {
                            worker.send(WorkerCommand::InvokeJson {
                                tag: "agent_approve".to_owned(),
                                method: "POST",
                                path: "/api/engine/agent/approve".to_owned(),
                                body: Some(serde_json::json!({
                                    "command_id": cmd_id,
                                    "approve": false,
                                })),
                            });
                        }
                        if icon_primary_button(ui, p, Icon::Check, "Approve", true).clicked() {
                            worker.send(WorkerCommand::InvokeJson {
                                tag: "agent_approve".to_owned(),
                                method: "POST",
                                path: "/api/engine/agent/approve".to_owned(),
                                body: Some(serde_json::json!({
                                    "command_id": cmd_id,
                                    "approve": true,
                                })),
                            });
                        }
                    },
                );
            }
        }
    });
}

/// Render the `Relay Tunnel` dashboard with 3-Part Independent Status (`T-083`, `UX-002`, `UX-006`).
pub fn render_relay_tunnel(
    ui: &mut Ui,
    p: GttPalette,
    state: &mut DesktopUiState,
    worker: &BridgeWorker,
) {
    three_layer_status_panel(ui, p, state.status.as_ref());

    ui.add_space(CARD_GAP);
    let is_active = state
        .status
        .as_ref()
        .map(|s| {
            matches!(
                s.tunnel_state.as_str(),
                "Connected" | "Connecting" | "Degraded" | "Reconnecting"
            )
        })
        .unwrap_or(false);

    section_card(ui, p, |ui| {
        section_heading(
            ui,
            p,
            Icon::Tunnel,
            "Relay Tunnel Controls (QUIC TCP/UDP Forwarding)",
            None,
        );
        let mode_w = grid_input_width(ui, INPUT_STD_W);
        form_grid("relay_mode_grid").show(ui, |ui| {
            ui.label(RichText::new("Connectivity Mode:").color(p.text));
            egui::ComboBox::from_id_salt("relay_start_mode_combo")
                .width(mode_w)
                .selected_text(if state.relay_start_mode == "TailscaleNodeShare" {
                    "TailscaleNodeShare (Overlay)"
                } else {
                    "GttRelay (Managed QUIC Relay)"
                })
                .show_ui(ui, |ui| {
                    ui.selectable_value(
                        &mut state.relay_start_mode,
                        "GttRelay".to_owned(),
                        "GttRelay (Managed QUIC Relay)",
                    );
                    ui.selectable_value(
                        &mut state.relay_start_mode,
                        "TailscaleNodeShare".to_owned(),
                        "TailscaleNodeShare (Overlay)",
                    );
                });
            ui.end_row();
        });
        action_bar(ui, |ui| {
            if is_active {
                if icon_danger_button(ui, p, Icon::Stop, "Stop Tunnel", true).clicked()
                    && state.request_stop_tunnel()
                {
                    state.busy_label = Some("Stopping tunnel...".to_owned());
                    worker.send(WorkerCommand::InvokeJson {
                        tag: "tunnel_stop".to_owned(),
                        method: "POST",
                        path: "/api/engine/stop".to_owned(),
                        body: Some(serde_json::json!({ "reason": "host_requested" })),
                    });
                }
            } else if icon_primary_button(ui, p, Icon::Play, "Start Tunnel", true).clicked() {
                state.busy_label = Some("Starting relay tunnel...".to_owned());
                worker.send(WorkerCommand::InvokeJson {
                    tag: "tunnel_start".to_owned(),
                    method: "POST",
                    path: "/api/engine/start".to_owned(),
                    body: Some(serde_json::json!({
                        "profile_id": state.selected_profile_id,
                        "mode": state.relay_start_mode,
                    })),
                });
            }
            if icon_secondary_button(ui, p, Icon::Diagnostics, "Probe Local Server", true).clicked()
            {
                state.busy_label = Some("Running local server probe...".to_owned());
                worker.send(WorkerCommand::InvokeJson {
                    tag: "engine_probe".to_owned(),
                    method: "POST",
                    path: "/api/engine/probe".to_owned(),
                    body: Some(serde_json::json!({})),
                });
            }
            if icon_secondary_button(ui, p, Icon::Refresh, "Refresh Telemetry", true).clicked() {
                worker.send(WorkerCommand::RefreshOverview);
            }
        });

        ui.add_space(12.0);
        if let Some(st) = state.status.clone() {
            if let Some(rtt) = st.last_rtt_ms {
                ui.label(
                    RichText::new(format!(
                        "Relay RTT: {rtt} ms · Raw engine state: {}",
                        st.raw_state
                    ))
                    .small()
                    .color(p.text_muted),
                );
            }
            if st.public_endpoints.is_empty() {
                ui.add_space(6.0);
                inline_empty_state(
                    ui,
                    p,
                    Icon::Tunnel,
                    "Start the tunnel to allocate a public relay address for guests.",
                );
            } else {
                ui.add_space(6.0);
                ui.label(
                    RichText::new("Allocated Public Endpoints:")
                        .strong()
                        .color(p.text),
                );
                for ep in &st.public_endpoints {
                    ui.add_space(4.0);
                    let lbl = format!("{} ({}):", ep.mapping_key, ep.protocol);
                    if copy_field(ui, p, &lbl, &ep.display_address) {
                        state.push_toast(format!("Copied {}", ep.display_address), false);
                    }
                }
            }
        }
    });
}
