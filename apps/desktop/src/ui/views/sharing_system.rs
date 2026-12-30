//! `Invitations` (`T-084`, `PRIV-005`) and `Troubleshooter` (`T-085`, `FR-013`, `FR-015`) views.

use eframe::egui::{self, RichText, Ui};

use crate::ui::components::{
    accent_section_card, action_bar, card_header, chip_button, chip_row, code_block, copy_field,
    form_grid, game_badge, icon_danger_button, icon_primary_button, icon_secondary_button,
    info_callout, inline_empty_state, list_row, list_row_split, section_card, section_heading,
    status_badge, StatusTone, CARD_GAP, INPUT_PORT_W, INPUT_STD_W,
};
use crate::ui::icons::Icon;
use crate::ui::state::{
    lookup_error_guidance, ConfirmDialogState, DesktopUiState, NavView, ERROR_CATALOG,
    SHARING_PRIVACY_NOTE,
};
use crate::ui::theme::GttPalette;
use crate::ui::worker::{BridgeWorker, WorkerCommand};

/// Render the `Invitations` view (`T-084`).
pub fn render_invitations(ui: &mut Ui, p: GttPalette, state: &mut DesktopUiState) {
    // Verbatim privacy disclosure callout (`docs/privacy-notice.md` §5.2)
    accent_section_card(ui, p, p.info, |ui| {
        section_heading(ui, p, Icon::Lock, "Privacy & Encryption Note", None);
        ui.label(RichText::new(SHARING_PRIVACY_NOTE).color(p.text));
    });

    ui.add_space(CARD_GAP);
    // One-time invitation secret banner (`T-084`)
    if let Some(secret) = state.one_time_invitation_secret.clone() {
        accent_section_card(ui, p, p.ok, |ui| {
            card_header(
                ui,
                p,
                Icon::Lock,
                "One-Time Invitation Secret (Shown Once Only)",
                None,
                |ui| {
                    if icon_secondary_button(ui, p, Icon::EyeOff, "Dismiss Secret", true).clicked()
                    {
                        state.dismiss_one_time_secret();
                    }
                },
            );
            if copy_field(ui, p, "Share Secret:", &secret) {
                state.push_toast("Copied invitation secret", false);
            }
        });
        ui.add_space(CARD_GAP);
    }

    // Create invitation card
    section_card(ui, p, |ui| {
        section_heading(
            ui,
            p,
            Icon::Invite,
            "Create Scoped Expiring Invitation",
            None,
        );
        form_grid("create_invite_grid").show(ui, |ui| {
            ui.label(RichText::new("Label / Note:").color(p.text));
            ui.add(
                egui::TextEdit::singleline(&mut state.new_invite_label)
                    .hint_text("Optional note for this invitation")
                    .desired_width(INPUT_STD_W),
            );
            ui.end_row();
            ui.label(RichText::new("Expires in (minutes, 5-1440):").color(p.text));
            ui.add(
                egui::TextEdit::singleline(&mut state.new_invite_ttl_minutes)
                    .desired_width(INPUT_PORT_W),
            );
            ui.end_row();
            ui.label(RichText::new("Max Guest Claims (1-50):").color(p.text));
            ui.add(
                egui::TextEdit::singleline(&mut state.new_invite_max_claims)
                    .desired_width(INPUT_PORT_W),
            );
            ui.end_row();
        });
        action_bar(ui, |ui| {
            if icon_primary_button(ui, p, Icon::Plus, "Create Invitation", true).clicked() {
                match state.create_local_invitation() {
                    Ok(_) => {
                        state.error_banner = None;
                        state.push_toast("Created scoped invitation", false);
                    }
                    Err(err) => {
                        state.error_banner = Some(err);
                    }
                }
            }
        });
    });

    ui.add_space(CARD_GAP);
    // Active invitations list
    section_card(ui, p, |ui| {
        section_heading(ui, p, Icon::Invite, "Active & Past Invitations", None);
        if state.invitations.is_empty() {
            inline_empty_state(
                ui,
                p,
                Icon::Invite,
                "No invitations created in this session.",
            );
        } else {
            for inv in state.invitations.clone() {
                list_row_split(
                    ui,
                    p,
                    |ui| {
                        status_badge(
                            ui,
                            p,
                            if inv.revoked {
                                StatusTone::Error
                            } else {
                                StatusTone::Ok
                            },
                            if inv.revoked { "Revoked" } else { "Active" },
                        );
                        ui.label(RichText::new(&inv.label).strong().color(p.text));
                        ui.label(
                            RichText::new(format!(
                                "Claims: {}/{} · TTL: {}m · Created {}",
                                inv.claims_used, inv.max_claims, inv.ttl_minutes, inv.created_at
                            ))
                            .small()
                            .color(p.text_muted),
                        );
                    },
                    |ui| {
                        if !inv.revoked
                            && icon_danger_button(ui, p, Icon::Trash, "Revoke", true).clicked()
                        {
                            state.confirm_dialog = Some(ConfirmDialogState::RevokeInvitation {
                                invitation_id: inv.id.clone(),
                                label: inv.label.clone(),
                            });
                        }
                    },
                );
            }
        }
    });

    ui.add_space(CARD_GAP);
    // Guest admissions list (masked subnets only, PRIV-002)
    section_card(ui, p, |ui| {
        section_heading(
            ui,
            p,
            Icon::ShieldUser,
            "Admitted Guests (Masked Subnets Only)",
            None,
        );
        if state.admissions.is_empty() {
            inline_empty_state(ui, p, Icon::ShieldUser, "No guests currently admitted.");
        } else {
            for adm in state.admissions.clone() {
                list_row_split(
                    ui,
                    p,
                    |ui| {
                        status_badge(
                            ui,
                            p,
                            if adm.revoked {
                                StatusTone::Neutral
                            } else {
                                StatusTone::Ok
                            },
                            if adm.revoked { "Revoked" } else { "Admitted" },
                        );
                        ui.label(RichText::new(&adm.masked_subnet).monospace().color(p.text));
                    },
                    |ui| {
                        if !adm.revoked
                            && icon_danger_button(ui, p, Icon::Trash, "Revoke Guest", true)
                                .clicked()
                        {
                            state.confirm_dialog = Some(ConfirmDialogState::RevokeAdmission {
                                admission_id: adm.id.clone(),
                                masked_subnet: adm.masked_subnet.clone(),
                            });
                        }
                    },
                );
            }
        }
    });

    ui.add_space(CARD_GAP);
    // Resolve live shareable join address from active Relay Tunnel, Tailscale, or Radmin
    let live_join_addr: Option<(String, &'static str)> = state
        .status
        .as_ref()
        .and_then(|s| s.public_endpoints.first())
        .map(|e| (e.display_address.clone(), "Relay Tunnel"))
        .or_else(|| {
            let ts = state.tailscale_status.as_ref()?;
            let ip = ts
                .get("tailscale_ipv4")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())?;
            let port = state.overlay_draft.tailscale_port.trim();
            if port.is_empty() {
                None
            } else {
                Some((format!("{ip}:{port}"), "Tailscale Overlay"))
            }
        })
        .or_else(|| {
            let rad = state.radmin_status.as_ref()?;
            let ip = rad
                .get("radmin_ipv4")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())?;
            let port = state.overlay_draft.radmin_port.trim();
            if port.is_empty() {
                None
            } else {
                Some((format!("{ip}:{port}"), "Radmin VPN Overlay"))
            }
        });

    section_card(ui, p, |ui| {
        card_header(
            ui,
            p,
            Icon::Copy,
            "Per-Game Guest Join Instructions",
            None,
            |ui| {
                if let Some((ref addr, source)) = live_join_addr {
                    status_badge(ui, p, StatusTone::Ok, &format!("{source}: {addr}"));
                } else {
                    status_badge(ui, p, StatusTone::Neutral, "No Active Public Endpoint");
                }
            },
        );
        if let Some((active_addr, _)) = live_join_addr {
            let (host_part, port_part) = active_addr
                .rsplit_once(':')
                .map(|(h, pt)| (h.to_owned(), pt.to_owned()))
                .unwrap_or_else(|| (active_addr.clone(), "25565".to_owned()));
            let instructions = [
                (
                    "minecraft-java",
                    "Minecraft: Java Edition",
                    format!(
                        "Open Minecraft Java -> Multiplayer -> Direct Connection -> Enter {active_addr} -> Join Server."
                    ),
                ),
                (
                    "minecraft-bedrock",
                    "Minecraft: Bedrock Edition",
                    format!(
                        "Open Minecraft Bedrock -> Play -> Servers -> Add Server -> Server Address: {host_part}, Port: {port_part}."
                    ),
                ),
                (
                    "terraria",
                    "Terraria / tModLoader",
                    format!(
                        "Open Terraria (or tModLoader with matching mods) -> Multiplayer -> Join via IP -> IP: {host_part}, Port: {port_part}."
                    ),
                ),
                (
                    "l4d2",
                    "Left 4 Dead 2",
                    format!(
                        "Enable Developer Console in Settings -> Press ~ -> Type: connect {active_addr}"
                    ),
                ),
            ];
            for (profile_id, game, text) in instructions {
                list_row_split(
                    ui,
                    p,
                    |ui| {
                        ui.vertical(|ui| {
                            ui.spacing_mut().item_spacing.y = 4.0;
                            game_badge(ui, p, profile_id);
                            ui.label(RichText::new(&text).small().color(p.text));
                        });
                    },
                    |ui| {
                        if icon_secondary_button(ui, p, Icon::Copy, "Copy", true).clicked() {
                            ui.ctx().copy_text(text.clone());
                            state.push_toast(format!("Copied {game} join instructions"), false);
                        }
                    },
                );
            }
        } else {
            info_callout(
                ui,
                p,
                StatusTone::Info,
                Icon::Info,
                "Start a Relay Tunnel or an Overlay Network forwarder (Tailscale / Radmin) to populate live join addresses you can copy and send to friends.",
            );
            action_bar(ui, |ui| {
                if icon_primary_button(ui, p, Icon::Overlay, "Open Overlay Network", true).clicked()
                {
                    state.active_view = NavView::OverlayNetwork;
                }
                if icon_secondary_button(ui, p, Icon::Tunnel, "Open Relay Tunnel", true).clicked() {
                    state.active_view = NavView::RelayTunnel;
                }
            });
        }
    });
}

/// Render the `Troubleshooter` view (`T-085`, `FR-013`, `FR-015`).
pub fn render_troubleshooter(
    ui: &mut Ui,
    p: GttPalette,
    state: &mut DesktopUiState,
    worker: &BridgeWorker,
) {
    let checks = state.evaluate_troubleshooter_checks();

    section_card(ui, p, |ui| {
        card_header(
            ui,
            p,
            Icon::Diagnostics,
            "Guided 6-Step Diagnostics Checklist",
            None,
            |ui| {
                if icon_secondary_button(ui, p, Icon::Refresh, "Re-run Checks", true).clicked() {
                    worker.send(WorkerCommand::RefreshOverview);
                }
                if icon_primary_button(ui, p, Icon::Download, "Export Redacted Diagnostics", true)
                    .clicked()
                {
                    state.busy_label = Some("Generating redacted diagnostics...".to_owned());
                    worker.send(WorkerCommand::ExportDiagnostics);
                }
            },
        );
        for (title, ok, detail) in checks {
            list_row(ui, p, |ui| {
                ui.horizontal_wrapped(|ui| {
                    status_badge(
                        ui,
                        p,
                        if ok { StatusTone::Ok } else { StatusTone::Warn },
                        if ok { "Pass" } else { "Attention" },
                    );
                    ui.label(RichText::new(title).strong().color(p.text));
                });
                ui.add_space(4.0);
                ui.label(RichText::new(detail).small().color(p.text_muted));
            });
        }
    });

    if let Some(bundle) = state.last_diagnostics_bundle.clone() {
        ui.add_space(CARD_GAP);
        section_card(ui, p, |ui| {
            section_heading(
                ui,
                p,
                Icon::Lock,
                "Redacted Diagnostics Bundle (Secrets Stripped)",
                None,
            );
            if code_block(
                ui,
                p,
                "diagnostics_bundle_scroll",
                "Diagnostics JSON",
                &bundle,
                200.0,
            ) {
                state.push_toast("Copied redacted diagnostics bundle", false);
            }
        });
    }

    ui.add_space(CARD_GAP);
    section_card(ui, p, |ui| {
        section_heading(
            ui,
            p,
            Icon::Info,
            "Plain-Language Error Guidance Catalog (25 Contract & Engine Codes)",
            None,
        );

        let filter = state.global_filter.trim().to_ascii_lowercase();
        let selected = lookup_error_guidance(&state.selected_error_code);

        chip_row(ui, |ui| {
            for entry in ERROR_CATALOG {
                if !filter.is_empty()
                    && !entry.code.contains(&filter)
                    && !entry.title.to_ascii_lowercase().contains(&filter)
                {
                    continue;
                }
                let is_sel = entry.code == selected.code;
                if chip_button(ui, p, entry.code, is_sel).clicked() {
                    state.selected_error_code = entry.code.to_owned();
                }
            }
        });

        ui.add_space(12.0);
        ui.separator();
        ui.add_space(10.0);
        ui.label(
            RichText::new(selected.title)
                .strong()
                .size(15.5)
                .color(p.text),
        );
        ui.add_space(4.0);
        ui.label(
            RichText::new(format!(
                "Code: {} · Category: {}{}",
                selected.code,
                selected.category,
                selected
                    .http_status
                    .map(|s| format!(" · HTTP {s}"))
                    .unwrap_or_default()
            ))
            .monospace()
            .small()
            .color(p.text_muted),
        );
        ui.add_space(8.0);
        ui.label(RichText::new(format!("Cause: {}", selected.cause)).color(p.text));
        ui.add_space(8.0);
        info_callout(
            ui,
            p,
            StatusTone::Info,
            Icon::Info,
            &format!("Next step: {}", selected.action),
        );
    });
}
