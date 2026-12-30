//! Reusable native `egui` components implementing `DESIGN.md` §6–§8 patterns:
//! crisp vector icons, non-color-only status badges, 3-part independent status cards, separate 4th
//! managed-server indicator, segmented tabs, game badges, monospace copy fields, framed terminal
//! consoles, polished empty states, banners, and confirmation dialogs.

use eframe::egui::{
    self, Color32, CornerRadius, FontId, Frame, Margin, Pos2, Rect, RichText, ScrollArea, Sense,
    Stroke, Ui, Vec2,
};

use crate::engine_bridge::{ConfirmedPresenceDto, EngineStatusSnapshotDto, ManagedServerStatusDto};
use crate::ui::icons::{draw_icon, paint_game_emblem, paint_icon, Icon};
use crate::ui::state::{ConfirmDialogState, ToastNotice};
use crate::ui::theme::{tint, GttPalette};

/// Standard vertical spacing between top-level cards across all views.
pub const CARD_GAP: f32 = 16.0;
/// Standard minimum label column width for aligned 2-column form grids.
pub const FORM_LABEL_WIDTH: f32 = 210.0;
/// Standard width for port/small numeric inputs.
pub const INPUT_PORT_W: f32 = 110.0;
/// Standard width for short inputs (version tags, presets).
pub const INPUT_SHORT_W: f32 = 180.0;
/// Standard width for typical single-line form fields.
pub const INPUT_STD_W: f32 = 300.0;
/// Standard width for file paths, URLs, and SHA-256 inputs.
pub const INPUT_WIDE_W: f32 = 400.0;

/// Compute a responsive width for a right-column input inside [`form_grid`] so wide text fields
/// never overflow past the card's right border at narrower (`720–960 px`) window sizes.
pub fn grid_input_width(ui: &Ui, preferred: f32) -> f32 {
    (ui.available_width() - FORM_LABEL_WIDTH - 24.0).clamp(150.0, preferred)
}

/// Compute a responsive width for an input sitting beside action button(s) in a horizontal row.
pub fn row_input_width(ui: &Ui, reserve_other: f32, preferred: f32) -> f32 {
    (ui.available_width() - reserve_other).clamp(160.0, preferred)
}

/// Standard horizontal spacing between adjacent action buttons in an [`action_bar`].
pub const BUTTON_GAP_X: f32 = 14.0;
/// Standard vertical spacing between wrapped rows in an [`action_bar`].
pub const BUTTON_GAP_Y: f32 = 10.0;

/// Build a standardized 2-column form grid so label columns align consistently across every card.
pub fn form_grid(id_salt: impl std::hash::Hash + std::fmt::Debug) -> egui::Grid {
    egui::Grid::new(id_salt)
        .num_columns(2)
        .min_col_width(FORM_LABEL_WIDTH)
        .spacing([20.0, 12.0])
}

/// Render a consistently spaced wrapped row of action buttons (`14 px` horizontal × `10 px`
/// vertical gap, `12 px` top clearance) so button bars feel uniform across every view.
pub fn action_bar(ui: &mut Ui, add_contents: impl FnOnce(&mut Ui)) {
    ui.add_space(12.0);
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing = Vec2::new(BUTTON_GAP_X, BUTTON_GAP_Y);
        add_contents(ui);
    });
}

/// Render a consistently spaced wrapped inline row mixing labels, inputs, and action buttons
/// (`12 px` horizontal × `10 px` vertical gap).
pub fn inline_form_row(ui: &mut Ui, add_contents: impl FnOnce(&mut Ui)) {
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing = Vec2::new(12.0, 10.0);
        add_contents(ui);
    });
}

/// Render a consistently spaced wrapped row of pill chip buttons (`10 px` × `10 px` gap).
pub fn chip_row(ui: &mut Ui, add_contents: impl FnOnce(&mut Ui)) {
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing = Vec2::new(10.0, 10.0);
        add_contents(ui);
    });
}

/// Semantic status tone mapped to `DESIGN.md` §2 tokens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatusTone {
    /// Connected / reachable / running (`--gtt-color-ok`).
    Ok,
    /// Degraded / reconnecting / attention (`--gtt-color-warn`).
    Warn,
    /// Failed / unreachable / crashed (`--gtt-color-error`).
    Error,
    /// Connecting / downloading / checking (`--gtt-color-info`).
    Info,
    /// Idle / not running / unknown (`--gtt-color-neutral`).
    Neutral,
}

impl StatusTone {
    /// Resolve color token from the active palette.
    pub const fn color(self, p: GttPalette) -> Color32 {
        match self {
            Self::Ok => p.ok,
            Self::Warn => p.warn,
            Self::Error => p.error,
            Self::Info => p.info,
            Self::Neutral => p.neutral,
        }
    }

    /// Shape/symbol icon so status is NEVER conveyed by color alone (`DESIGN.md` §1.5, §6).
    pub const fn symbol(self) -> &'static str {
        match self {
            Self::Ok => "●",
            Self::Warn => "▲",
            Self::Error => "✖",
            Self::Info => "◌",
            Self::Neutral => "○",
        }
    }

    /// Optional vector icon paired with this semantic tone.
    pub const fn icon(self) -> Option<Icon> {
        match self {
            Self::Ok => Some(Icon::Check),
            Self::Warn => Some(Icon::Warning),
            Self::Error => Some(Icon::Error),
            Self::Info => Some(Icon::Info),
            Self::Neutral => None,
        }
    }
}

/// Map a tunnel UI state label to its [`StatusTone`].
pub fn tunnel_tone(label: &str) -> StatusTone {
    match label {
        "Connected" => StatusTone::Ok,
        "Connecting" => StatusTone::Info,
        "Degraded" | "Reconnecting" => StatusTone::Warn,
        "Failed" => StatusTone::Error,
        _ => StatusTone::Neutral,
    }
}

/// Map a local server reachability label to its [`StatusTone`].
pub fn local_server_tone(label: &str) -> StatusTone {
    match label {
        "Reachable" => StatusTone::Ok,
        "Not reachable" => StatusTone::Error,
        "Checking" => StatusTone::Info,
        _ => StatusTone::Neutral,
    }
}

/// Map a managed server lifecycle state label to its [`StatusTone`].
pub fn managed_server_tone(state: &str) -> StatusTone {
    let lower = state.to_ascii_lowercase();
    if lower.contains("running") {
        StatusTone::Ok
    } else if lower.contains("crash") || lower.contains("fail") {
        StatusTone::Error
    } else if lower.contains("start")
        || lower.contains("download")
        || lower.contains("verif")
        || lower.contains("config")
        || lower.contains("updat")
    {
        StatusTone::Info
    } else {
        StatusTone::Neutral
    }
}

/// Soft elevation shadow for level-1 raised cards (adapts subtly to Light vs Dark palettes
/// without modifying any `DESIGN.md` WCAG AA foreground/background color token).
fn card_shadow(p: GttPalette) -> egui::Shadow {
    let is_light = p.bg.r() > 128;
    egui::Shadow {
        offset: [0, 2],
        blur: if is_light { 10 } else { 12 },
        spread: 0,
        color: Color32::from_black_alpha(if is_light { 16 } else { 42 }),
    }
}

/// Render a raised level-1 card (`DESIGN.md` §5, §7) that cleanly spans the full column width.
pub fn section_card<R>(
    ui: &mut Ui,
    p: GttPalette,
    add_contents: impl FnOnce(&mut Ui) -> R,
) -> egui::InnerResponse<R> {
    Frame::NONE
        .fill(p.raised)
        .stroke(Stroke::new(1.0, p.border))
        .corner_radius(CornerRadius::same(10))
        .shadow(card_shadow(p))
        .inner_margin(Margin::same(20))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            add_contents(ui)
        })
}

/// Render a raised card with a crisp left semantic status accent stripe spanning full width.
pub fn accent_section_card<R>(
    ui: &mut Ui,
    p: GttPalette,
    stripe_color: Color32,
    add_contents: impl FnOnce(&mut Ui) -> R,
) -> egui::InnerResponse<R> {
    let resp = Frame::NONE
        .fill(p.raised)
        .stroke(Stroke::new(1.0, p.border))
        .corner_radius(CornerRadius::same(10))
        .shadow(card_shadow(p))
        .inner_margin(Margin {
            left: 22,
            right: 20,
            top: 18,
            bottom: 18,
        })
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            add_contents(ui)
        });

    let r = resp.response.rect;
    let bar = Rect::from_min_max(
        Pos2::new(r.min.x + 1.0, r.min.y + 8.0),
        Pos2::new(r.min.x + 4.5, r.max.y - 8.0),
    );
    ui.painter()
        .rect_filled(bar, CornerRadius::same(2), stripe_color);
    resp
}

/// Render a consistent card header with crisp vector icon, bold title, optional subtitle, and
/// a hairline divider underneath.
pub fn section_heading(
    ui: &mut Ui,
    p: GttPalette,
    icon: Icon,
    title: &str,
    subtitle: Option<&str>,
) {
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing.x = 10.0;
        draw_icon(ui, icon, 18.0, p.accent);
        ui.label(RichText::new(title).strong().size(16.5).color(p.text));
    });
    if let Some(sub) = subtitle {
        ui.add_space(5.0);
        ui.label(RichText::new(sub).small().color(p.text_muted));
    }
    ui.add_space(8.0);
    ui.separator();
    ui.add_space(12.0);
}

/// Render a consistent card header row with icon, title, optional trailing badges/actions,
/// optional subtitle, and a hairline divider.
///
/// Automatically stacks trailing controls onto a clean wrapped row below the title whenever the
/// available width is too narrow for side-by-side placement, guaranteeing zero text overlap.
pub fn card_header(
    ui: &mut Ui,
    p: GttPalette,
    icon: Icon,
    title: &str,
    subtitle: Option<&str>,
    trailing: impl FnOnce(&mut Ui),
) {
    let avail_w = ui.available_width();
    let title_galley =
        ui.painter()
            .layout_no_wrap(title.to_owned(), FontId::proportional(16.5), p.text);
    let title_needed = 18.0 + 12.0 + title_galley.size().x;
    // Reserve generous room so side-by-side trailing controls (up to 2 buttons + 1 badge)
    // never collide with the card title.
    let fits_side_by_side = avail_w >= title_needed + 540.0;

    if fits_side_by_side {
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 10.0;
            draw_icon(ui, icon, 18.0, p.accent);
            ui.label(RichText::new(title).strong().size(16.5).color(p.text));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.spacing_mut().item_spacing.x = BUTTON_GAP_X;
                trailing(ui);
            });
        });
    } else {
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing.x = 10.0;
            draw_icon(ui, icon, 18.0, p.accent);
            ui.label(RichText::new(title).strong().size(16.5).color(p.text));
        });
        ui.add_space(8.0);
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing = Vec2::new(BUTTON_GAP_X, BUTTON_GAP_Y);
            trailing(ui);
        });
    }
    if let Some(sub) = subtitle {
        ui.add_space(5.0);
        ui.label(RichText::new(sub).small().color(p.text_muted));
    }
    ui.add_space(8.0);
    ui.separator();
    ui.add_space(12.0);
}

/// Render a framed list item row with leading metadata/content and trailing action buttons that
/// never overlap at narrow window widths.
pub fn list_row_split(
    ui: &mut Ui,
    p: GttPalette,
    leading: impl FnOnce(&mut Ui),
    actions: impl FnOnce(&mut Ui),
) {
    list_row(ui, p, |ui| {
        let avail_w = ui.available_width();
        if avail_w >= 720.0 {
            let action_reserve = 250.0;
            let left_w = (avail_w - action_reserve - 16.0).max(220.0);
            ui.horizontal(|ui| {
                ui.allocate_ui_with_layout(
                    Vec2::new(left_w, 0.0),
                    egui::Layout::left_to_right(egui::Align::Center).with_main_wrap(true),
                    |ui| {
                        ui.spacing_mut().item_spacing = Vec2::new(10.0, 6.0);
                        leading(ui);
                    },
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.spacing_mut().item_spacing.x = BUTTON_GAP_X;
                    actions(ui);
                });
            });
        } else {
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = Vec2::new(10.0, 6.0);
                leading(ui);
            });
            ui.add_space(8.0);
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = Vec2::new(BUTTON_GAP_X, BUTTON_GAP_Y);
                actions(ui);
            });
        }
    });
}

/// Render a consistent sub-section label inside a card.
pub fn sub_heading(ui: &mut Ui, p: GttPalette, title: &str) {
    ui.label(RichText::new(title).strong().size(14.0).color(p.text));
    ui.add_space(6.0);
}

/// Render a uniform hairline divider + sub-section heading inside a card so multi-section cards
/// share identical vertical rhythm (`16 px` -> separator -> `12 px` -> heading).
pub fn card_divider_heading(ui: &mut Ui, p: GttPalette, title: &str) {
    ui.add_space(16.0);
    ui.separator();
    ui.add_space(12.0);
    sub_heading(ui, p, title);
}

/// Render a unified collapsible framed sub-panel (`p.surface`, `8 px` radius, crisp border) so
/// every expandable section (property groups, server metadata, logs, ACLs, guides) matches.
pub fn sub_panel(
    ui: &mut Ui,
    p: GttPalette,
    id_salt: impl std::hash::Hash + std::fmt::Debug,
    title: &str,
    default_open: bool,
    add_contents: impl FnOnce(&mut Ui),
) {
    Frame::NONE
        .fill(p.surface)
        .stroke(Stroke::new(1.0, p.border))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::same(14))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            egui::CollapsingHeader::new(RichText::new(title).strong().size(14.5).color(p.text))
                .id_salt(id_salt)
                .default_open(default_open)
                .show(ui, |ui| {
                    ui.add_space(10.0);
                    add_contents(ui);
                });
        });
}

/// Render a compact, intentional inline empty-state strip for empty lists/tables inside cards.
pub fn inline_empty_state(ui: &mut Ui, p: GttPalette, icon: Icon, message: &str) {
    Frame::NONE
        .fill(p.surface)
        .stroke(Stroke::new(1.0, p.border))
        .corner_radius(CornerRadius::same(7))
        .inner_margin(Margin::symmetric(14, 12))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 10.0;
                draw_icon(ui, icon, 15.0, p.text_muted);
                ui.label(RichText::new(message).color(p.text_muted));
            });
        });
}

/// Render a consistently framed list item row inside a card.
pub fn list_row<R>(
    ui: &mut Ui,
    p: GttPalette,
    add_contents: impl FnOnce(&mut Ui) -> R,
) -> egui::InnerResponse<R> {
    let resp = Frame::NONE
        .fill(p.surface)
        .stroke(Stroke::new(1.0, p.border))
        .corner_radius(CornerRadius::same(7))
        .inner_margin(Margin::symmetric(14, 10))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            add_contents(ui)
        });
    ui.add_space(8.0);
    resp
}

/// Render a consistent tinted inline callout box for security notes, reminders, and warnings.
pub fn info_callout(ui: &mut Ui, p: GttPalette, tone: StatusTone, icon: Icon, message: &str) {
    let accent = tone.color(p);
    Frame::NONE
        .fill(tint(p.surface, accent, 0.10))
        .stroke(Stroke::new(1.0, tint(p.border, accent, 0.45)))
        .corner_radius(CornerRadius::same(7))
        .inner_margin(Margin::symmetric(14, 10))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 10.0;
                draw_icon(ui, icon, 15.0, accent);
                ui.label(RichText::new(message).small().color(p.text));
            });
        });
}

/// Compact pill chip button (`30 px` tall) for selectable tags, presets, versions, and error codes.
pub fn chip_button(ui: &mut Ui, p: GttPalette, label: &str, selected: bool) -> egui::Response {
    let fill = if selected { p.accent } else { p.surface };
    let fg = if selected { p.on_accent } else { p.text };
    let stroke = if selected {
        Stroke::new(1.0, p.accent)
    } else {
        Stroke::new(1.0, p.control_border)
    };
    let text = if selected {
        RichText::new(label).size(12.5).strong().color(fg)
    } else {
        RichText::new(label).size(12.5).color(fg)
    };
    let btn = egui::Button::new(text)
        .fill(fill)
        .stroke(stroke)
        .corner_radius(CornerRadius::same(15))
        .min_size(Vec2::new(60.0, 30.0));
    ui.add(btn).on_hover_cursor(egui::CursorIcon::PointingHand)
}

/// Framed monospace code/diagnostics viewer with a top header strip and Copy button.
/// Returns `true` when copied.
pub fn code_block(
    ui: &mut Ui,
    p: GttPalette,
    id_salt: &str,
    title: &str,
    content: &str,
    max_height: f32,
) -> bool {
    let mut copied = false;
    Frame::NONE
        .fill(p.bg)
        .stroke(Stroke::new(1.0, p.control_border))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::same(12))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 8.0;
                draw_icon(ui, Icon::Terminal, 14.0, p.text_muted);
                ui.label(RichText::new(title).small().strong().color(p.text_muted));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if icon_secondary_button(ui, p, Icon::Copy, "Copy", !content.is_empty())
                        .clicked()
                    {
                        ui.ctx().copy_text(content.to_owned());
                        copied = true;
                    }
                });
            });
            ui.add_space(6.0);
            ui.separator();
            ui.add_space(6.0);
            ScrollArea::vertical()
                .id_salt(id_salt)
                .max_height(max_height)
                .auto_shrink([false, true])
                .show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.label(RichText::new(content).monospace().small().color(p.text));
                });
        });
    copied
}

/// Render an accessible status badge with vector shape icon + text label + semantic color
/// (`DESIGN.md` §6). Uses exact-size allocation so `ui.horizontal_wrapped` always wraps badges
/// cleanly without overflowing narrow cards.
pub fn status_badge(ui: &mut Ui, p: GttPalette, tone: StatusTone, label: &str) {
    let fg = tone.color(p);
    let bg = tint(p.raised, fg, 0.11);
    let border = tint(p.border, fg, 0.55);
    let font = FontId::proportional(12.5);
    let galley = ui.painter().layout_no_wrap(label.to_owned(), font, fg);
    let icon_sz = if tone.icon().is_some() { 13.0 } else { 10.0 };
    let gap = 7.0;
    let pad_x = 11.0;
    let h = (galley.size().y + 10.0).max(26.0);
    let w = pad_x * 2.0 + icon_sz + gap + galley.size().x;
    let (rect, _) = ui.allocate_exact_size(Vec2::new(w, h), Sense::hover());
    if ui.is_rect_visible(rect) {
        let painter = ui.painter();
        painter.rect_filled(rect, CornerRadius::same(13), bg);
        painter.rect_stroke(
            rect,
            CornerRadius::same(13),
            Stroke::new(1.0, border),
            egui::StrokeKind::Inside,
        );
        let icon_center = Pos2::new(rect.min.x + pad_x + icon_sz * 0.5, rect.center().y);
        if let Some(ic) = tone.icon() {
            paint_icon(
                painter,
                Rect::from_center_size(icon_center, Vec2::splat(icon_sz)),
                ic,
                fg,
            );
        } else {
            painter.circle_stroke(icon_center, 3.6, Stroke::new(1.5, fg));
        }
        let text_pos = Pos2::new(
            rect.min.x + pad_x + icon_sz + gap,
            rect.center().y - galley.size().y * 0.5,
        );
        painter.galley(text_pos, galley, fg);
    }
}

/// Render a multi-tone game emblem + readable game profile pill using exact-size allocation so
/// wrapped rows never overflow narrow cards.
pub fn game_badge(ui: &mut Ui, p: GttPalette, profile_id: &str) {
    let label = match profile_id {
        "minecraft-java" => "Minecraft Java",
        "minecraft-bedrock" => "Minecraft Bedrock",
        "terraria" => "Vanilla Terraria",
        "tmodloader" => "tModLoader",
        "l4d2" => "Left 4 Dead 2",
        "l4d1" => "Left 4 Dead",
        other => other,
    };
    let font = FontId::proportional(12.5);
    let galley = ui.painter().layout_no_wrap(label.to_owned(), font, p.text);
    let emblem_sz = 17.0;
    let gap = 8.0;
    let pad_x = 10.0;
    let h = (galley.size().y.max(emblem_sz) + 10.0).max(27.0);
    let w = pad_x * 2.0 + emblem_sz + gap + galley.size().x;
    let (rect, _) = ui.allocate_exact_size(Vec2::new(w, h), Sense::hover());
    if ui.is_rect_visible(rect) {
        let painter = ui.painter();
        painter.rect_filled(rect, CornerRadius::same(7), p.surface);
        painter.rect_stroke(
            rect,
            CornerRadius::same(7),
            Stroke::new(1.0, p.border),
            egui::StrokeKind::Inside,
        );
        let emblem_rect = Rect::from_center_size(
            Pos2::new(rect.min.x + pad_x + emblem_sz * 0.5, rect.center().y),
            Vec2::splat(emblem_sz),
        );
        paint_game_emblem(painter, emblem_rect, profile_id, p);
        let text_pos = Pos2::new(
            rect.min.x + pad_x + emblem_sz + gap,
            rect.center().y - galley.size().y * 0.5,
        );
        painter.galley(text_pos, galley, p.text);
    }
}

/// Render a pill-style segmented tab strip with crisp vector icons. Returns `Some(new_val)` on change.
pub fn segmented_tabs<T: Copy + PartialEq>(
    ui: &mut Ui,
    p: GttPalette,
    current: &mut T,
    tabs: &[(T, Icon, &str)],
) -> Option<T> {
    let mut changed = None;
    Frame::NONE
        .fill(p.surface)
        .stroke(Stroke::new(1.0, p.border))
        .corner_radius(CornerRadius::same(9))
        .inner_margin(Margin::same(6))
        .show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = Vec2::new(8.0, 6.0);
                for &(val, icon, label) in tabs {
                    let selected = *current == val;
                    let resp = paint_icon_button(
                        ui,
                        icon,
                        label,
                        true,
                        selected,
                        if selected {
                            p.accent
                        } else {
                            Color32::TRANSPARENT
                        },
                        if selected {
                            tint(p.accent, p.on_accent, 0.10)
                        } else {
                            tint(p.surface, p.accent, 0.10)
                        },
                        if selected {
                            tint(p.accent, p.bg, 0.14)
                        } else {
                            tint(p.surface, p.accent, 0.18)
                        },
                        if selected { p.on_accent } else { p.text },
                        if selected {
                            Stroke::new(1.0, p.accent)
                        } else {
                            Stroke::NONE
                        },
                        32.0,
                    );
                    if resp.clicked() && !selected {
                        *current = val;
                        changed = Some(val);
                    }
                }
            });
        });
    changed
}

/// Shared custom-painted crisp button supporting a leading vector icon, strong CTA emphasis,
/// focus ring, and tactile hover/pressed visual states.
#[allow(clippy::too_many_arguments)]
fn paint_icon_button(
    ui: &mut Ui,
    icon: Icon,
    label: &str,
    enabled: bool,
    strong_label: bool,
    fill: Color32,
    hover_fill: Color32,
    pressed_fill: Color32,
    fg: Color32,
    stroke: Stroke,
    min_height: f32,
) -> egui::Response {
    let text = if strong_label {
        RichText::new(label).size(13.5).strong().color(fg)
    } else {
        RichText::new(label).size(13.5).color(fg)
    };
    let galley = egui::WidgetText::from(text).into_galley(
        ui,
        Some(egui::TextWrapMode::Extend),
        f32::INFINITY,
        egui::TextStyle::Button,
    );
    let icon_sz = 14.5;
    let gap = if label.is_empty() { 0.0 } else { 9.0 };
    let pad_x = 15.0;
    let width = (pad_x * 2.0 + icon_sz + gap + galley.size().x).max(min_height);
    let desired = Vec2::new(width, min_height);

    let sense = if enabled {
        Sense::click()
    } else {
        Sense::hover()
    };
    let (rect, mut resp) = ui.allocate_exact_size(desired, sense);
    if enabled {
        resp = resp.on_hover_cursor(egui::CursorIcon::PointingHand);
    }
    if ui.is_rect_visible(rect) {
        let hovered = enabled && resp.hovered();
        let pressed = enabled && resp.is_pointer_button_down_on();
        let active_fg = if enabled { fg } else { fg.gamma_multiply(0.45) };
        let active_fill = if !enabled {
            fill.gamma_multiply(0.55)
        } else if pressed {
            pressed_fill
        } else if hovered {
            hover_fill
        } else {
            fill
        };
        let active_stroke = if !enabled {
            Stroke::new(stroke.width, stroke.color.gamma_multiply(0.45))
        } else if resp.has_focus() {
            Stroke::new(2.0, fg)
        } else if pressed && stroke.width > 0.0 {
            Stroke::new(1.5, stroke.color)
        } else {
            stroke
        };

        let painter = ui.painter();
        painter.rect_filled(rect, CornerRadius::same(7), active_fill);
        if active_stroke.width > 0.0 {
            painter.rect_stroke(
                rect,
                CornerRadius::same(7),
                active_stroke,
                egui::StrokeKind::Inside,
            );
        }

        let content_w = icon_sz + gap + galley.size().x;
        let start_x = rect.center().x - content_w * 0.5;
        let icon_rect = Rect::from_center_size(
            Pos2::new(start_x + icon_sz * 0.5, rect.center().y),
            Vec2::splat(icon_sz),
        );
        paint_icon(painter, icon_rect, icon, active_fg);

        if !label.is_empty() {
            let text_pos = Pos2::new(
                start_x + icon_sz + gap,
                rect.center().y - galley.size().y * 0.5,
            );
            painter.galley(text_pos, galley, active_fg);
        }
    }
    resp
}

/// Primary accent button with a crisp leading vector icon (`DESIGN.md` §7).
pub fn icon_primary_button(
    ui: &mut Ui,
    p: GttPalette,
    icon: Icon,
    label: &str,
    enabled: bool,
) -> egui::Response {
    paint_icon_button(
        ui,
        icon,
        label,
        enabled,
        true,
        p.accent,
        tint(p.accent, p.on_accent, 0.12),
        tint(p.accent, p.bg, 0.16),
        p.on_accent,
        Stroke::new(1.0, p.accent),
        36.0,
    )
}

/// Secondary outlined button with a crisp leading vector icon (`DESIGN.md` §7).
pub fn icon_secondary_button(
    ui: &mut Ui,
    p: GttPalette,
    icon: Icon,
    label: &str,
    enabled: bool,
) -> egui::Response {
    paint_icon_button(
        ui,
        icon,
        label,
        enabled,
        false,
        p.raised,
        tint(p.raised, p.accent, 0.10),
        tint(p.raised, p.accent, 0.18),
        p.text,
        Stroke::new(1.0, p.control_border),
        36.0,
    )
}

/// Destructive outlined button with a crisp leading vector icon (`DESIGN.md` §7).
pub fn icon_danger_button(
    ui: &mut Ui,
    p: GttPalette,
    icon: Icon,
    label: &str,
    enabled: bool,
) -> egui::Response {
    paint_icon_button(
        ui,
        icon,
        label,
        enabled,
        false,
        p.raised,
        tint(p.raised, p.error, 0.12),
        tint(p.raised, p.error, 0.22),
        p.error,
        Stroke::new(1.0, p.error),
        36.0,
    )
}

/// Primary accent button (`DESIGN.md` §7, min height 36px).
pub fn primary_button(ui: &mut Ui, p: GttPalette, label: &str, enabled: bool) -> egui::Response {
    let btn = egui::Button::new(RichText::new(label).color(p.on_accent).strong())
        .fill(p.accent)
        .stroke(Stroke::new(1.0, p.accent))
        .corner_radius(CornerRadius::same(6))
        .min_size(Vec2::new(92.0, 36.0));
    let resp = ui.add_enabled(enabled, btn);
    if enabled {
        resp.on_hover_cursor(egui::CursorIcon::PointingHand)
    } else {
        resp
    }
}

/// Secondary outlined button (`DESIGN.md` §7).
pub fn secondary_button(ui: &mut Ui, p: GttPalette, label: &str, enabled: bool) -> egui::Response {
    let btn = egui::Button::new(RichText::new(label).color(p.text))
        .fill(p.raised)
        .stroke(Stroke::new(1.0, p.control_border))
        .corner_radius(CornerRadius::same(6))
        .min_size(Vec2::new(78.0, 36.0));
    let resp = ui.add_enabled(enabled, btn);
    if enabled {
        resp.on_hover_cursor(egui::CursorIcon::PointingHand)
    } else {
        resp
    }
}

/// Destructive button (`DESIGN.md` §7).
pub fn danger_button(ui: &mut Ui, p: GttPalette, label: &str, enabled: bool) -> egui::Response {
    let btn = egui::Button::new(RichText::new(label).color(p.error).strong())
        .fill(p.raised)
        .stroke(Stroke::new(1.0, p.error))
        .corner_radius(CornerRadius::same(6))
        .min_size(Vec2::new(86.0, 36.0));
    let resp = ui.add_enabled(enabled, btn);
    if enabled {
        resp.on_hover_cursor(egui::CursorIcon::PointingHand)
    } else {
        resp
    }
}

/// Monospace copyable address/secret field (`DESIGN.md` §7) with Copy icon button.
pub fn copy_field(ui: &mut Ui, p: GttPalette, label: &str, value: &str) -> bool {
    let mut copied = false;
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing = Vec2::new(12.0, 10.0);
        if !label.is_empty() {
            ui.label(RichText::new(label).color(p.text_muted));
        }
        Frame::NONE
            .fill(p.bg)
            .stroke(Stroke::new(1.0, p.control_border))
            .corner_radius(CornerRadius::same(7))
            .inner_margin(Margin::symmetric(12, 9))
            .show(ui, |ui| {
                ui.label(RichText::new(value).monospace().color(p.text));
            });
        if icon_secondary_button(ui, p, Icon::Copy, "Copy", !value.is_empty()).clicked() {
            ui.ctx().copy_text(value.to_owned());
            copied = true;
        }
    });
    copied
}

/// Render a polished empty-state card with a centered 36px icon, explanation, and optional CTA.
pub fn empty_state_card(
    ui: &mut Ui,
    p: GttPalette,
    icon: Icon,
    title: &str,
    description: &str,
    cta_label: Option<&str>,
) -> bool {
    let mut clicked = false;
    section_card(ui, p, |ui| {
        ui.vertical_centered(|ui| {
            ui.add_space(12.0);
            Frame::NONE
                .fill(tint(p.surface, p.accent, 0.12))
                .stroke(Stroke::new(1.0, tint(p.border, p.accent, 0.35)))
                .corner_radius(CornerRadius::same(14))
                .inner_margin(Margin::same(12))
                .show(ui, |ui| {
                    draw_icon(ui, icon, 32.0, p.accent);
                });
            ui.add_space(10.0);
            ui.label(RichText::new(title).strong().size(16.5).color(p.text));
            ui.add_space(4.0);
            ui.label(RichText::new(description).color(p.text_muted));
            if let Some(lbl) = cta_label {
                ui.add_space(12.0);
                if icon_primary_button(ui, p, Icon::Plus, lbl, true).clicked() {
                    clicked = true;
                }
            }
            ui.add_space(10.0);
        });
    });
    clicked
}

/// Render a framed monospace terminal console container with subtle chrome header.
pub fn terminal_panel(
    ui: &mut Ui,
    p: GttPalette,
    id_salt: &str,
    lines: &[String],
    empty_hint: &str,
    height: f32,
) {
    Frame::NONE
        .fill(p.bg)
        .stroke(Stroke::new(1.0, p.control_border))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::same(12))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 8.0;
                draw_icon(ui, Icon::Terminal, 14.0, p.text_muted);
                ui.label(
                    RichText::new(format!("Console Output ({} lines · Redacted)", lines.len()))
                        .small()
                        .color(p.text_muted),
                );
            });
            ui.add_space(6.0);
            ui.separator();
            ui.add_space(6.0);
            ScrollArea::vertical()
                .id_salt(id_salt)
                .max_height(height)
                .auto_shrink([false, true])
                .stick_to_bottom(true)
                .show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    if lines.is_empty() {
                        ui.label(
                            RichText::new(empty_hint)
                                .monospace()
                                .small()
                                .color(p.text_muted),
                        );
                    } else {
                        for line in lines {
                            ui.label(RichText::new(line).monospace().small().color(p.text));
                        }
                    }
                });
        });
}

#[allow(clippy::too_many_arguments)]
fn render_status_metric_card(
    ui: &mut Ui,
    p: GttPalette,
    tone: StatusTone,
    icon: Icon,
    title: &str,
    badge_text: &str,
    footer: Option<&str>,
    min_height: f32,
) {
    accent_section_card(ui, p, tone.color(p), |ui| {
        if min_height > 0.0 {
            ui.set_min_height(min_height);
        }
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing = Vec2::new(8.0, 4.0);
            draw_icon(ui, icon, 15.0, p.text_muted);
            ui.label(RichText::new(title).color(p.text_muted).small().strong());
        });
        ui.add_space(8.0);
        status_badge(ui, p, tone, badge_text);
        if let Some(foot) = footer {
            ui.add_space(8.0);
            ui.label(RichText::new(foot).color(p.text_muted).small());
        }
    });
}

/// Render the mandatory 3-Part Independent Status Panel (`UX-002`, `FR-010`, `DESIGN.md` §6).
///
/// The three indicators (Tunnel, Local Game Server, Guest Traffic Observed) are always separate
/// cards and are never merged into one combined status. Stacks cleanly on narrower viewports so
/// text never gets squeezed or clipped.
pub fn three_layer_status_panel(
    ui: &mut Ui,
    p: GttPalette,
    status: Option<&EngineStatusSnapshotDto>,
) {
    let tunnel_label = status
        .map(|s| s.tunnel_state.as_str())
        .unwrap_or("Not running");
    let local_label = status
        .map(|s| s.local_server_summary.as_str())
        .unwrap_or("Unknown");
    let players_count = status.map(|s| s.players_seen.distinct_sources).unwrap_or(0);
    let players_text = if players_count == 0 {
        "No traffic seen".to_owned()
    } else if players_count == 1 {
        "1 guest seen (observed traffic)".to_owned()
    } else {
        format!("{players_count} guests seen (observed traffic)")
    };
    let players_tone = if players_count > 0 {
        StatusTone::Ok
    } else {
        StatusTone::Neutral
    };
    let mode = status
        .map(|s| s.connectivity_mode.as_str())
        .unwrap_or("GttRelay");
    let mode_footer = format!("Mode: {mode}");
    let flows_footer = status
        .map(|s| {
            format!(
                "TCP: {} · UDP: {}",
                s.players_seen.tcp_flows, s.players_seen.udp_flows
            )
        })
        .unwrap_or_else(|| "TCP: 0 · UDP: 0".to_owned());

    let tunnel_t = tunnel_tone(tunnel_label);
    let local_t = local_server_tone(local_label);

    if ui.available_width() >= 860.0 {
        ui.columns(3, |cols| {
            if let Some(c0) = cols.first_mut() {
                render_status_metric_card(
                    c0,
                    p,
                    tunnel_t,
                    Icon::Tunnel,
                    "1. Tunnel Connection",
                    tunnel_label,
                    Some(&mode_footer),
                    92.0,
                );
            }
            if let Some(c1) = cols.get_mut(1) {
                render_status_metric_card(
                    c1,
                    p,
                    local_t,
                    Icon::Servers,
                    "2. Local Game Server",
                    local_label,
                    Some("Independent local reachability probe"),
                    92.0,
                );
            }
            if let Some(c2) = cols.get_mut(2) {
                render_status_metric_card(
                    c2,
                    p,
                    players_tone,
                    Icon::Overlay,
                    "3. Guest Traffic Observed",
                    &players_text,
                    Some(&flows_footer),
                    92.0,
                );
            }
        });
    } else {
        render_status_metric_card(
            ui,
            p,
            tunnel_t,
            Icon::Tunnel,
            "1. Tunnel Connection",
            tunnel_label,
            Some(&mode_footer),
            0.0,
        );
        ui.add_space(12.0);
        render_status_metric_card(
            ui,
            p,
            local_t,
            Icon::Servers,
            "2. Local Game Server",
            local_label,
            Some("Independent local reachability probe"),
            0.0,
        );
        ui.add_space(12.0);
        render_status_metric_card(
            ui,
            p,
            players_tone,
            Icon::Overlay,
            "3. Guest Traffic Observed",
            &players_text,
            Some(&flows_footer),
            0.0,
        );
    }
}

/// Render the separate 4th (Managed Server) and opt-in 5th (Confirmed Presence) indicators
/// (`SRV-006`, `SRV-011`, `DESIGN.md` §6). Stacks cleanly on narrower viewports.
pub fn managed_server_indicator_card(
    ui: &mut Ui,
    p: GttPalette,
    managed: Option<&ManagedServerStatusDto>,
    confirmed: Option<&ConfirmedPresenceDto>,
) {
    let state_str = managed.map(|m| m.state.as_str()).unwrap_or("Not set up");
    let managed_tone = managed_server_tone(state_str);
    let managed_footer = managed.and_then(|m| {
        m.version
            .as_ref()
            .map(|ver| format!("Version: {ver} · Crashes: {}", m.crash_count))
    });

    let (conf_tone, conf_txt) = match confirmed {
        Some(c) if c.enabled => (
            if c.confirmed_players > 0 {
                StatusTone::Ok
            } else {
                StatusTone::Neutral
            },
            format!("{} confirmed by game server", c.confirmed_players),
        ),
        _ => (StatusTone::Neutral, "Disabled (traffic-only)".to_owned()),
    };

    if ui.available_width() >= 760.0 {
        ui.columns(2, |cols| {
            if let Some(c0) = cols.first_mut() {
                render_status_metric_card(
                    c0,
                    p,
                    managed_tone,
                    Icon::ManagedBox,
                    "4. Managed Server Process (Separate from Local Probe)",
                    state_str,
                    managed_footer.as_deref(),
                    88.0,
                );
            }
            if let Some(c1) = cols.get_mut(1) {
                render_status_metric_card(
                    c1,
                    p,
                    conf_tone,
                    Icon::ShieldUser,
                    "5. Confirmed In-Game Presence (Opt-in · Never Merged)",
                    &conf_txt,
                    None,
                    88.0,
                );
            }
        });
    } else {
        render_status_metric_card(
            ui,
            p,
            managed_tone,
            Icon::ManagedBox,
            "4. Managed Server Process (Separate from Local Probe)",
            state_str,
            managed_footer.as_deref(),
            0.0,
        );
        ui.add_space(12.0);
        render_status_metric_card(
            ui,
            p,
            conf_tone,
            Icon::ShieldUser,
            "5. Confirmed In-Game Presence (Opt-in · Never Merged)",
            &conf_txt,
            None,
            0.0,
        );
    }
}

/// Persistent error banner (`DESIGN.md` §7). Returns `true` when dismissed.
pub fn error_banner(ui: &mut Ui, p: GttPalette, message: &str) -> bool {
    let mut dismissed = false;
    Frame::NONE
        .fill(tint(p.raised, p.error, 0.10))
        .stroke(Stroke::new(1.5, p.error))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::same(14))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            let avail_w = ui.available_width();
            let text_w = (avail_w - 134.0).max(160.0);
            ui.horizontal(|ui| {
                ui.allocate_ui_with_layout(
                    Vec2::new(text_w, 0.0),
                    egui::Layout::top_down(egui::Align::LEFT),
                    |ui| {
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 8.0;
                            draw_icon(ui, Icon::Error, 16.0, p.error);
                            ui.label(RichText::new("Error").color(p.error).strong());
                        });
                        ui.add_space(3.0);
                        ui.label(RichText::new(message).color(p.text));
                    },
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if icon_secondary_button(ui, p, Icon::Error, "Dismiss", true).clicked() {
                        dismissed = true;
                    }
                });
            });
        });
    dismissed
}

/// Outcome of rendering the modal confirmation dialog.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DialogOutcome {
    /// Dialog remains open.
    None,
    /// User cancelled (or pressed Escape).
    Cancelled,
    /// User confirmed the destructive or sensitive action.
    Confirmed,
}

/// Render a level-2 modal confirmation dialog (`DESIGN.md` §7, `UX-006`).
pub fn render_confirm_dialog(
    ctx: &egui::Context,
    p: GttPalette,
    dialog: &mut ConfirmDialogState,
) -> DialogOutcome {
    let mut outcome = DialogOutcome::None;

    if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
        return DialogOutcome::Cancelled;
    }

    let (title, body, confirm_label, is_destructive) = match dialog {
        ConfirmDialogState::StopTunnelWithGuests { players_seen } => (
            "Disconnect Active Players?",
            format!(
                "{players_seen} guest(s) currently have active traffic through this tunnel. Stopping now will immediately disconnect them from the game."
            ),
            "Stop Tunnel Anyway",
            true,
        ),
        ConfirmDialogState::RevokeInvitation { label, .. } => (
            "Revoke Invitation?",
            format!(
                "Revoking '{label}' prevents any new guests from claiming this link. Already-admitted players remain connected until revoked separately."
            ),
            "Revoke Invitation",
            true,
        ),
        ConfirmDialogState::RevokeAdmission { masked_subnet, .. } => (
            "Revoke Guest Admission?",
            format!(
                "Immediately revoke relay firewall admission for {masked_subnet}? This guest will be disconnected."
            ),
            "Revoke Guest",
            true,
        ),
        ConfirmDialogState::EnableOptionalMapping {
            mapping_key,
            risk_warning,
        } => (
            "Enable Optional Port?",
            format!(
                "Optional mapping '{mapping_key}' is off by default for security. {risk_warning}"
            ),
            "Enable Optional Mapping",
            false,
        ),
        ConfirmDialogState::UpdateManagedServer {
            target_version,
            players_seen,
        } => (
            "Apply Server Update?",
            format!(
                "Updating to version {target_version} while a tunnel is active will restart the server and disconnect {players_seen} observed guest(s)."
            ),
            "Update & Restart Server",
            true,
        ),
        ConfirmDialogState::DeleteLocalServer {
            slug,
            display_name,
            delete_files,
        } => (
            "Remove Local Server?",
            if *delete_files {
                format!(
                    "Permanently delete '{display_name}' ({slug}) AND all of its world files, configs, and backups from this PC? This cannot be undone."
                )
            } else {
                format!(
                    "Remove '{display_name}' ({slug}) from the GTT server list? Your world files, configs, and backups on disk will be kept."
                )
            },
            if *delete_files {
                "Delete Permanently"
            } else {
                "Remove From List"
            },
            true,
        ),
    };

    egui::Window::new(title)
        .collapsible(false)
        .resizable(false)
        .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
        .min_width(460.0)
        .max_width(500.0)
        .show(ctx, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = Vec2::new(10.0, 6.0);
                draw_icon(
                    ui,
                    if is_destructive {
                        Icon::Warning
                    } else {
                        Icon::Info
                    },
                    20.0,
                    if is_destructive { p.error } else { p.info },
                );
                ui.label(RichText::new(body).color(p.text));
            });
            if let ConfirmDialogState::DeleteLocalServer { delete_files, .. } = dialog {
                ui.add_space(12.0);
                ui.checkbox(
                    delete_files,
                    RichText::new(
                        "Also permanently delete world files, configs, and backups from disk",
                    )
                    .color(p.error),
                );
            }
            ui.add_space(16.0);
            ui.separator();
            ui.add_space(12.0);
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = Vec2::new(BUTTON_GAP_X, BUTTON_GAP_Y);
                // Safest action first (`DESIGN.md` §7).
                if icon_secondary_button(ui, p, Icon::Error, "Cancel", true).clicked() {
                    outcome = DialogOutcome::Cancelled;
                }
                let confirm_resp = if is_destructive {
                    icon_danger_button(ui, p, Icon::Trash, confirm_label, true)
                } else {
                    icon_primary_button(ui, p, Icon::Check, confirm_label, true)
                };
                if confirm_resp.clicked() {
                    outcome = DialogOutcome::Confirmed;
                }
            });
        });

    outcome
}

/// Render non-blocking bottom-right transient toasts (`DESIGN.md` §7).
pub fn render_toasts(ctx: &egui::Context, p: GttPalette, toasts: &[ToastNotice]) {
    if toasts.is_empty() {
        return;
    }
    egui::Area::new(egui::Id::new("gtt_toast_overlay"))
        .anchor(egui::Align2::RIGHT_BOTTOM, Vec2::new(-20.0, -20.0))
        .order(egui::Order::Foreground)
        .show(ctx, |ui| {
            for toast in toasts {
                let tone_color = if toast.is_error { p.error } else { p.ok };
                let icon = if toast.is_error {
                    Icon::Error
                } else {
                    Icon::Check
                };
                Frame::NONE
                    .fill(p.raised)
                    .stroke(Stroke::new(1.5, tone_color))
                    .corner_radius(CornerRadius::same(8))
                    .shadow(card_shadow(p))
                    .inner_margin(Margin::symmetric(14, 10))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 9.0;
                            draw_icon(ui, icon, 15.0, tone_color);
                            ui.label(RichText::new(&toast.message).color(p.text).strong());
                        });
                    });
                ui.add_space(8.0);
            }
        });
}
