//! Main `eframe::App` shell (`GttDesktopApp`) implementing the responsive sidebar + top bar +
//! inset workspace layout (`DESIGN.md` §5) and coordinating background [`BridgeWorker`] events.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use eframe::egui::{
    self, Color32, CornerRadius, FontId, Frame, Margin, Pos2, Rect, RichText, ScrollArea, Sense,
    Stroke, Vec2,
};

use crate::engine_bridge::EngineBridge;
use crate::ui::commands::{delete_server_cmd, mojang_download_cmd, resolve_mojang_version_url};
use crate::ui::components::{
    error_banner, icon_secondary_button, render_confirm_dialog, render_toasts, DialogOutcome,
};
use crate::ui::icons::{draw_icon, paint_brand_mark, paint_icon, Icon};
use crate::ui::state::{ConfirmDialogState, DesktopUiState, NavView, ServerDetailTab};
use crate::ui::theme::{
    apply_egui_theme, palette_for, resolve_theme, tint, GttPalette, ResolvedTheme, ThemeMode,
    UiPrefs,
};
use crate::ui::views::{
    managed_server, my_servers, networking, onboarding_account, server_config_console,
    sharing_system,
};
use crate::ui::worker::{BridgeWorker, WorkerCommand, WorkerEvent};

/// Top-level `eframe::App` implementation for the standalone native `gtt-desktop` executable.
pub struct GttDesktopApp {
    state: DesktopUiState,
    worker: BridgeWorker,
    data_root: PathBuf,
    last_resolved_theme: Option<ResolvedTheme>,
    last_poll: Instant,
}

impl GttDesktopApp {
    /// Construct the native desktop app bound directly to an in-process [`EngineBridge`].
    pub fn new(bridge: Arc<EngineBridge>) -> Self {
        let data_root = bridge.data_root();
        let prefs = UiPrefs::load(&data_root);
        let profiles = bridge.list_profiles();
        let state = DesktopUiState::new(profiles, prefs.theme, prefs.onboarding_completed);
        let worker = BridgeWorker::spawn(bridge);
        worker.send(WorkerCommand::RefreshOverview);

        Self {
            state,
            worker,
            data_root,
            last_resolved_theme: None,
            last_poll: Instant::now(),
        }
    }

    fn process_worker_events(&mut self) {
        for evt in self.worker.drain_events() {
            match evt {
                WorkerEvent::Overview(bundle) => {
                    self.state.apply_overview(*bundle);
                }
                WorkerEvent::ServerLive(live) => {
                    self.state.apply_server_live(live);
                }
                WorkerEvent::Diagnostics(res) => {
                    self.state.busy_label = None;
                    match res {
                        Ok(text) => {
                            self.state.last_diagnostics_bundle = Some(text);
                            self.state
                                .push_toast("Generated redacted diagnostics", false);
                        }
                        Err(e) => {
                            self.state.error_banner = Some(e);
                        }
                    }
                }
                WorkerEvent::JsonResult {
                    tag,
                    ok,
                    payload,
                    error,
                } => {
                    self.state.busy_label = None;
                    if !ok {
                        let msg = error.unwrap_or_else(|| format!("Operation '{tag}' failed"));
                        self.state.error_banner = Some(msg);
                        continue;
                    }
                    for cmd in self.state.apply_json_success(&tag, payload) {
                        self.worker.send(cmd);
                    }
                }
            }
        }
    }

    fn execute_confirmed_dialog(&mut self, dialog: ConfirmDialogState) {
        match dialog {
            ConfirmDialogState::StopTunnelWithGuests { .. } => {
                self.state.busy_label = Some("Stopping tunnel...".to_owned());
                self.worker.send(WorkerCommand::InvokeJson {
                    tag: "tunnel_stop".to_owned(),
                    method: "POST",
                    path: "/api/engine/stop".to_owned(),
                    body: Some(serde_json::json!({ "reason": "host_confirmed_disconnect" })),
                });
            }
            ConfirmDialogState::RevokeInvitation { invitation_id, .. } => {
                if self.state.revoke_invitation(&invitation_id) {
                    self.state.push_toast("Invitation revoked", false);
                }
            }
            ConfirmDialogState::RevokeAdmission { admission_id, .. } => {
                if self.state.revoke_admission(&admission_id) {
                    self.state.push_toast("Guest admission revoked", false);
                }
            }
            ConfirmDialogState::EnableOptionalMapping { mapping_key, .. } => {
                for row in &mut self.state.mapping_rows {
                    if row.mapping_key == mapping_key {
                        row.enabled = true;
                    }
                }
                self.state
                    .push_toast(format!("Enabled optional mapping '{mapping_key}'"), false);
            }
            ConfirmDialogState::UpdateManagedServer { target_version, .. } => {
                if let Some(url) = resolve_mojang_version_url(
                    &self.state.managed_draft.mojang_versions,
                    &target_version,
                    &self.state.managed_draft.selected_mojang_version_url,
                ) {
                    self.state.busy_label = Some(format!("Updating server to {target_version}..."));
                    self.worker
                        .send(mojang_download_cmd(None, &target_version, &url));
                } else {
                    self.state.error_banner = Some(
                        "Click 'Fetch Mojang Versions' first to resolve the verified official version URL."
                            .to_owned(),
                    );
                }
            }
            ConfirmDialogState::DeleteLocalServer {
                slug, delete_files, ..
            } => {
                self.state.busy_label = Some(format!("Removing {slug}..."));
                self.worker.send(delete_server_cmd(&slug, delete_files));
            }
        }
    }

    fn render_sidebar(&mut self, ui: &mut egui::Ui, p: GttPalette, compact: bool) {
        let width = if compact { 70.0 } else { 258.0 };
        egui::Panel::left("gtt_sidebar")
            .resizable(false)
            .exact_size(width)
            .frame(
                Frame::NONE
                    .fill(p.surface)
                    .stroke(Stroke::new(1.0, p.border))
                    .inner_margin(Margin::symmetric(12, 16)),
            )
            .show(ui, |ui| {
                // Branded Header with vector GTT logo mark
                if compact {
                    ui.vertical_centered(|ui| {
                        let (r, _) = ui.allocate_exact_size(Vec2::splat(34.0), Sense::hover());
                        if ui.is_rect_visible(r) {
                            paint_brand_mark(ui.painter(), r, p);
                        }
                    });
                } else {
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 10.0;
                        let (r, _) = ui.allocate_exact_size(Vec2::splat(34.0), Sense::hover());
                        if ui.is_rect_visible(r) {
                            paint_brand_mark(ui.painter(), r, p);
                        }
                        ui.vertical(|ui| {
                            ui.spacing_mut().item_spacing.y = 2.0;
                            ui.label(
                                RichText::new("Game Tunnel")
                                    .strong()
                                    .size(16.5)
                                    .color(p.text),
                            );
                            ui.label(
                                RichText::new("Native Host Console")
                                    .small()
                                    .color(p.text_muted),
                            );
                        });
                    });
                }
                ui.add_space(14.0);
                ui.separator();
                ui.add_space(10.0);

                // Navigation Menu with custom vector icons, left active accent bar & pill badges.
                // Reserve space for the bottom footer so nav items scroll cleanly above it and
                // never overlap the hostname or Theme controls on shorter windows.
                let footer_reserve = if compact { 56.0 } else { 92.0 };
                let nav_max_h = (ui.available_height() - footer_reserve).max(120.0);
                let mut last_section = "";
                ScrollArea::vertical()
                    .id_salt("sidebar_nav_scroll")
                    .max_height(nav_max_h)
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        ui.spacing_mut().item_spacing.y = 4.0;
                        for &view in NavView::SIDEBAR_ORDER {
                            let sec = view.section();
                            if !compact && sec != last_section {
                                if !last_section.is_empty() {
                                    ui.add_space(14.0);
                                }
                                ui.label(
                                    RichText::new(sec).size(11.0).strong().color(p.text_muted),
                                );
                                ui.add_space(4.0);
                                last_section = sec;
                            }

                            let selected = self.state.active_view == view;
                            let badge = self.nav_badge_for(view);
                            let icon = Icon::for_nav(view);
                            let row_size = Vec2::new(ui.available_width(), 38.0);
                            let (rect, resp) = ui.allocate_exact_size(row_size, Sense::click());
                            let resp = resp
                                .on_hover_cursor(egui::CursorIcon::PointingHand)
                                .on_hover_text(view.title());

                            if ui.is_rect_visible(rect) {
                                let hovered = resp.hovered();
                                let pressed = resp.is_pointer_button_down_on();
                                let bg = if selected {
                                    tint(p.surface, p.accent, 0.16)
                                } else if pressed {
                                    tint(p.surface, p.accent, 0.14)
                                } else if hovered {
                                    tint(p.surface, p.accent, 0.08)
                                } else {
                                    Color32::TRANSPARENT
                                };
                                let fg = if selected { p.accent } else { p.text };
                                let painter = ui.painter();
                                painter.rect_filled(rect, CornerRadius::same(7), bg);

                                if selected {
                                    let bar = Rect::from_min_max(
                                        Pos2::new(rect.min.x + 1.0, rect.min.y + 7.0),
                                        Pos2::new(rect.min.x + 4.0, rect.max.y - 7.0),
                                    );
                                    painter.rect_filled(bar, CornerRadius::same(2), p.accent);
                                }

                                if compact {
                                    let ir =
                                        Rect::from_center_size(rect.center(), Vec2::splat(17.5));
                                    paint_icon(painter, ir, icon, fg);
                                } else {
                                    let ir = Rect::from_center_size(
                                        Pos2::new(rect.min.x + 22.0, rect.center().y),
                                        Vec2::splat(16.0),
                                    );
                                    paint_icon(painter, ir, icon, fg);

                                    let nav_text = if selected {
                                        RichText::new(view.title()).size(13.5).strong().color(fg)
                                    } else {
                                        RichText::new(view.title()).size(13.5).color(fg)
                                    };
                                    let galley = egui::WidgetText::from(nav_text).into_galley(
                                        ui,
                                        Some(egui::TextWrapMode::Extend),
                                        f32::INFINITY,
                                        egui::TextStyle::Body,
                                    );
                                    painter.galley(
                                        Pos2::new(
                                            rect.min.x + 42.0,
                                            rect.center().y - galley.size().y * 0.5,
                                        ),
                                        galley,
                                        fg,
                                    );

                                    if let Some(ref b) = badge {
                                        let b_font = FontId::proportional(11.0);
                                        let b_fg =
                                            if selected { p.on_accent } else { p.text_muted };
                                        let b_bg = if selected { p.accent } else { p.raised };
                                        let b_galley =
                                            painter.layout_no_wrap(b.clone(), b_font, b_fg);
                                        let pill_w = (b_galley.size().x + 14.0).max(24.0);
                                        let pill_h = 20.0;
                                        let pill_rect = Rect::from_center_size(
                                            Pos2::new(
                                                rect.max.x - 10.0 - pill_w * 0.5,
                                                rect.center().y,
                                            ),
                                            Vec2::new(pill_w, pill_h),
                                        );
                                        painter.rect_filled(
                                            pill_rect,
                                            CornerRadius::same(10),
                                            b_bg,
                                        );
                                        if !selected {
                                            painter.rect_stroke(
                                                pill_rect,
                                                CornerRadius::same(10),
                                                Stroke::new(1.0, p.border),
                                                egui::StrokeKind::Inside,
                                            );
                                        }
                                        painter.galley(
                                            Pos2::new(
                                                pill_rect.center().x - b_galley.size().x * 0.5,
                                                pill_rect.center().y - b_galley.size().y * 0.5,
                                            ),
                                            b_galley,
                                            b_fg,
                                        );
                                    }
                                }
                            }

                            if resp.clicked() {
                                self.navigate_to(view);
                            }
                        }
                    });

                // Sidebar footer (Theme switcher + account)
                ui.with_layout(egui::Layout::bottom_up(egui::Align::LEFT), |ui| {
                    if compact {
                        let theme_icon = match self.state.theme_mode {
                            ThemeMode::Light => Icon::Sun,
                            ThemeMode::Dark => Icon::Moon,
                            ThemeMode::System => Icon::Monitor,
                        };
                        let (btn_rect, btn_resp) = ui.allocate_exact_size(
                            Vec2::new(ui.available_width(), 38.0),
                            Sense::click(),
                        );
                        let btn_resp = btn_resp
                            .on_hover_cursor(egui::CursorIcon::PointingHand)
                            .on_hover_text(format!(
                                "Theme: {} — click to switch",
                                self.state.theme_mode.label()
                            ));
                        if ui.is_rect_visible(btn_rect) {
                            let bg = if btn_resp.is_pointer_button_down_on() {
                                tint(p.surface, p.accent, 0.16)
                            } else if btn_resp.hovered() {
                                tint(p.surface, p.accent, 0.10)
                            } else {
                                p.raised
                            };
                            let painter = ui.painter();
                            painter.rect_filled(btn_rect, CornerRadius::same(7), bg);
                            painter.rect_stroke(
                                btn_rect,
                                CornerRadius::same(7),
                                Stroke::new(1.0, p.border),
                                egui::StrokeKind::Inside,
                            );
                            paint_icon(
                                painter,
                                Rect::from_center_size(btn_rect.center(), Vec2::splat(16.5)),
                                theme_icon,
                                p.text,
                            );
                        }
                        if btn_resp.clicked() {
                            self.state.theme_mode = match self.state.theme_mode {
                                ThemeMode::System => ThemeMode::Light,
                                ThemeMode::Light => ThemeMode::Dark,
                                ThemeMode::Dark => ThemeMode::System,
                            };
                            let prefs = UiPrefs {
                                theme: self.state.theme_mode,
                                onboarding_completed: self.state.onboarding_completed,
                            };
                            let _ = prefs.save(&self.data_root);
                            self.state.push_toast(
                                format!("Theme set to {}", self.state.theme_mode.label()),
                                false,
                            );
                        }
                        ui.add_space(6.0);
                        ui.separator();
                    } else {
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 8.0;
                            let theme_icon = match self.state.theme_mode {
                                ThemeMode::Light => Icon::Sun,
                                ThemeMode::Dark => Icon::Moon,
                                ThemeMode::System => Icon::Monitor,
                            };
                            draw_icon(ui, theme_icon, 14.5, p.text_muted);
                            ui.label(RichText::new("Theme").small().color(p.text_muted));
                            let prev = self.state.theme_mode;
                            egui::ComboBox::from_id_salt("sidebar_theme_select")
                                .width(120.0)
                                .selected_text(self.state.theme_mode.label())
                                .show_ui(ui, |ui| {
                                    ui.selectable_value(
                                        &mut self.state.theme_mode,
                                        ThemeMode::System,
                                        "System",
                                    );
                                    ui.selectable_value(
                                        &mut self.state.theme_mode,
                                        ThemeMode::Light,
                                        "Light",
                                    );
                                    ui.selectable_value(
                                        &mut self.state.theme_mode,
                                        ThemeMode::Dark,
                                        "Dark",
                                    );
                                });
                            if self.state.theme_mode != prev {
                                let prefs = UiPrefs {
                                    theme: self.state.theme_mode,
                                    onboarding_completed: self.state.onboarding_completed,
                                };
                                let _ = prefs.save(&self.data_root);
                            }
                        });
                        ui.add_space(8.0);
                        ui.separator();
                        ui.add_space(6.0);
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 8.0;
                            draw_icon(ui, Icon::ShieldUser, 14.5, p.accent);
                            ui.add(
                                egui::Label::new(
                                    RichText::new(&self.state.account_display_name)
                                        .strong()
                                        .small()
                                        .color(p.text),
                                )
                                .truncate(),
                            );
                        });
                    }
                });
            });
    }

    fn navigate_to(&mut self, view: NavView) {
        self.state.active_view = view;
        match view {
            NavView::ServerProperties => {
                self.worker.send(WorkerCommand::InvokeJson {
                    tag: "legacy_server_settings_get".to_owned(),
                    method: "GET",
                    path: "/api/engine/server/settings".to_owned(),
                    body: None,
                });
            }
            NavView::ServerConsole => {
                self.worker
                    .send(WorkerCommand::RefreshServerLive { slug: None });
            }
            NavView::MyServers
            | NavView::OverlayNetwork
            | NavView::WebPanel
            | NavView::RelayTunnel => {
                self.worker.send(WorkerCommand::RefreshOverview);
            }
            _ => {}
        }
    }

    fn nav_badge_for(&self, view: NavView) -> Option<String> {
        match view {
            NavView::MyServers => Some(self.state.servers.len().to_string()),
            NavView::LocalConfig => {
                let enabled = self.state.mapping_rows.iter().filter(|r| r.enabled).count();
                Some(format!("{enabled}/{}", self.state.mapping_rows.len()))
            }
            NavView::Invitations => {
                let active = self.state.invitations.iter().filter(|i| !i.revoked).count();
                Some(active.to_string())
            }
            _ => None,
        }
    }

    fn render_top_bar(&mut self, ui: &mut egui::Ui, p: GttPalette, _compact: bool) {
        egui::Panel::top("gtt_top_bar")
            .exact_size(58.0)
            .frame(
                Frame::NONE
                    .fill(p.surface)
                    .stroke(Stroke::new(1.0, p.border))
                    .inner_margin(Margin::symmetric(20, 10)),
            )
            .show(ui, |ui| {
                let bar_w = ui.available_width();
                let show_profile_pill = bar_w >= 840.0;
                let show_busy_text = bar_w >= 920.0;
                let show_sync_label = bar_w >= 700.0;
                let search_w = if bar_w < 620.0 {
                    96.0
                } else if bar_w < 780.0 {
                    128.0
                } else {
                    160.0
                };

                ui.horizontal_centered(|ui| {
                    ui.spacing_mut().item_spacing.x = 12.0;
                    draw_icon(ui, Icon::for_nav(self.state.active_view), 18.0, p.accent);
                    ui.label(
                        RichText::new(self.state.active_view.title())
                            .strong()
                            .size(17.5)
                            .color(p.text),
                    );
                    if show_profile_pill {
                        Frame::NONE
                            .fill(p.raised)
                            .stroke(Stroke::new(1.0, p.border))
                            .corner_radius(CornerRadius::same(10))
                            .inner_margin(Margin::symmetric(10, 3))
                            .show(ui, |ui| {
                                ui.label(
                                    RichText::new(&self.state.selected_profile_id)
                                        .monospace()
                                        .small()
                                        .color(p.text_muted),
                                );
                            });
                    }
                    if let Some(busy) = &self.state.busy_label {
                        ui.spinner();
                        if show_busy_text {
                            ui.label(RichText::new(busy).small().color(p.info));
                        }
                    }

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.spacing_mut().item_spacing.x = 12.0;
                        if icon_secondary_button(ui, p, Icon::Refresh, "Refresh", true).clicked() {
                            self.state.busy_label = Some("Refreshing...".to_owned());
                            self.worker.send(WorkerCommand::RefreshOverview);
                        }
                        if show_sync_label {
                            ui.label(
                                RichText::new(&self.state.last_synced_label)
                                    .small()
                                    .color(p.text_muted),
                            );
                        }
                        Frame::NONE
                            .fill(p.bg)
                            .stroke(Stroke::new(
                                1.0,
                                if self.state.global_filter.is_empty() {
                                    p.control_border
                                } else {
                                    p.accent
                                },
                            ))
                            .corner_radius(CornerRadius::same(7))
                            .inner_margin(Margin::symmetric(10, 6))
                            .show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    ui.spacing_mut().item_spacing.x = 7.0;
                                    draw_icon(
                                        ui,
                                        Icon::Search,
                                        14.0,
                                        if self.state.global_filter.is_empty() {
                                            p.text_muted
                                        } else {
                                            p.accent
                                        },
                                    );
                                    ui.add(
                                        egui::TextEdit::singleline(&mut self.state.global_filter)
                                            .frame(Frame::NONE)
                                            .hint_text("Filter...")
                                            .desired_width(search_w),
                                    );
                                    if !self.state.global_filter.is_empty() {
                                        let (clear_rect, clear_resp) = ui
                                            .allocate_exact_size(Vec2::splat(16.0), Sense::click());
                                        let clear_resp = clear_resp
                                            .on_hover_cursor(egui::CursorIcon::PointingHand)
                                            .on_hover_text("Clear filter (Esc)");
                                        if ui.is_rect_visible(clear_rect) {
                                            let fg = if clear_resp.hovered() {
                                                p.text
                                            } else {
                                                p.text_muted
                                            };
                                            paint_icon(ui.painter(), clear_rect, Icon::Error, fg);
                                        }
                                        if clear_resp.clicked() {
                                            self.state.global_filter.clear();
                                        }
                                    }
                                });
                            });
                    });
                });
            });
    }

    /// Render the full desktop shell (sidebar, top bar, central workspace, modal, toasts).
    /// Exposed publicly so headless layout regression tests can verify real full-shell geometry.
    pub fn render_shell(&mut self, ui: &mut egui::Ui) {
        let ctx = ui.ctx().clone();
        self.worker.attach_context(&ctx);
        self.process_worker_events();
        self.state.prune_toasts();

        // Keyboard shortcuts: Ctrl+R / F5 refresh overview; Esc clears filter when no modal is open.
        if ctx.input(|i| {
            (i.modifiers.command && i.key_pressed(egui::Key::R)) || i.key_pressed(egui::Key::F5)
        }) {
            self.worker.send(WorkerCommand::RefreshOverview);
        }
        if self.state.confirm_dialog.is_none()
            && !self.state.global_filter.is_empty()
            && ctx.input(|i| i.key_pressed(egui::Key::Escape))
        {
            self.state.global_filter.clear();
        }

        // Periodic background refresh (bounded interval).
        let poll_interval = if self.state.active_view == NavView::ServerConsole
            || (self.state.active_view == NavView::MyServers
                && self.state.server_detail_tab == ServerDetailTab::Console)
        {
            Duration::from_millis(1800)
        } else {
            Duration::from_secs(4)
        };
        if self.last_poll.elapsed() >= poll_interval {
            self.last_poll = Instant::now();
            if matches!(
                self.state.active_view,
                NavView::OverlayNetwork | NavView::Troubleshooter
            ) {
                self.worker.send(WorkerCommand::RefreshOverview);
            } else {
                self.worker.send(WorkerCommand::RefreshLight);
            }
            if self.state.active_view == NavView::ServerConsole {
                self.worker
                    .send(WorkerCommand::RefreshServerLive { slug: None });
            } else if self.state.active_view == NavView::MyServers
                && self.state.server_detail_tab == ServerDetailTab::Console
            {
                if let Some(slug) = self.state.selected_server_slug.clone() {
                    self.worker
                        .send(WorkerCommand::RefreshServerLive { slug: Some(slug) });
                }
            }
        }
        ctx.request_repaint_after(Duration::from_secs(1));

        // Resolve and apply DESIGN.md theme tokens when theme changes.
        let system_dark = matches!(ctx.system_theme(), Some(egui::Theme::Dark) | None);
        let resolved = resolve_theme(self.state.theme_mode, system_dark);
        if self.last_resolved_theme != Some(resolved) {
            apply_egui_theme(&ctx, resolved);
            self.last_resolved_theme = Some(resolved);
        }
        let palette = palette_for(resolved);

        // Responsive sidebar collapse below 900px (`DESIGN.md` §5).
        let viewport_width = ctx.content_rect().width();
        let compact = viewport_width < 900.0;

        self.render_sidebar(ui, palette, compact);
        self.render_top_bar(ui, palette, compact);

        egui::CentralPanel::default()
            .frame(Frame::NONE.fill(palette.bg).inner_margin(Margin::same(22)))
            .show(ui, |ui| {
                let avail_w = ui.available_width();
                let content_w = avail_w.min(1240.0);
                let side_pad = ((avail_w - content_w) * 0.5).max(0.0);

                ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        ui.horizontal_top(|ui| {
                            ui.spacing_mut().item_spacing.x = 0.0;
                            if side_pad > 0.0 {
                                ui.add_space(side_pad);
                            }
                            ui.vertical(|ui| {
                                ui.set_width(content_w);
                                if let Some(err) = self.state.error_banner.clone() {
                                    if error_banner(ui, palette, &err) {
                                        self.state.error_banner = None;
                                    }
                                    ui.add_space(12.0);
                                }

                                match self.state.active_view {
                                    NavView::Onboarding => onboarding_account::render_onboarding(
                                        ui,
                                        palette,
                                        &mut self.state,
                                        &self.data_root,
                                    ),
                                    NavView::MyServers => my_servers::render_my_servers(
                                        ui,
                                        palette,
                                        &mut self.state,
                                        &self.worker,
                                    ),
                                    NavView::ManagedServer => {
                                        managed_server::render_managed_server(
                                            ui,
                                            palette,
                                            &mut self.state,
                                            &self.worker,
                                        )
                                    }
                                    NavView::ServerProperties => {
                                        server_config_console::render_server_properties(
                                            ui,
                                            palette,
                                            &mut self.state,
                                            &self.worker,
                                        )
                                    }
                                    NavView::ServerConsole => {
                                        server_config_console::render_server_console(
                                            ui,
                                            palette,
                                            &mut self.state,
                                            &self.worker,
                                        )
                                    }
                                    NavView::LocalConfig => {
                                        server_config_console::render_local_config(
                                            ui,
                                            palette,
                                            &mut self.state,
                                            &self.worker,
                                        )
                                    }
                                    NavView::OverlayNetwork => networking::render_overlay_network(
                                        ui,
                                        palette,
                                        &mut self.state,
                                        &self.worker,
                                    ),
                                    NavView::WebPanel => networking::render_web_panel(
                                        ui,
                                        palette,
                                        &mut self.state,
                                        &self.worker,
                                    ),
                                    NavView::RelayTunnel => networking::render_relay_tunnel(
                                        ui,
                                        palette,
                                        &mut self.state,
                                        &self.worker,
                                    ),
                                    NavView::Invitations => sharing_system::render_invitations(
                                        ui,
                                        palette,
                                        &mut self.state,
                                    ),
                                    NavView::Troubleshooter => {
                                        sharing_system::render_troubleshooter(
                                            ui,
                                            palette,
                                            &mut self.state,
                                            &self.worker,
                                        )
                                    }
                                    NavView::AccountPrivacy => {
                                        onboarding_account::render_account_privacy(
                                            ui,
                                            palette,
                                            &mut self.state,
                                            &self.data_root,
                                        )
                                    }
                                }
                                ui.add_space(16.0);
                            });
                        });
                    });
            });

        // Level-2 modal confirmation dialog (`DESIGN.md` §7, `UX-006`).
        if let Some(mut dialog) = self.state.confirm_dialog.take() {
            match render_confirm_dialog(&ctx, palette, &mut dialog) {
                DialogOutcome::None => {
                    self.state.confirm_dialog = Some(dialog);
                }
                DialogOutcome::Cancelled => {}
                DialogOutcome::Confirmed => {
                    self.execute_confirmed_dialog(dialog);
                }
            }
        }

        render_toasts(&ctx, palette, &self.state.toasts);
    }

    /// Navigate directly to a view (helper for layout regression tests).
    pub fn set_active_view_for_test(&mut self, view: NavView) {
        self.state.active_view = view;
    }

    /// Borrow mutable UI state (helper for full-shell layout regression tests).
    pub fn state_mut_for_test(&mut self) -> &mut DesktopUiState {
        &mut self.state
    }
}

impl eframe::App for GttDesktopApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.render_shell(ui);
    }
}
