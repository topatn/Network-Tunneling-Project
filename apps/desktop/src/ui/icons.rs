//! Pure-Rust crisp vector icon library drawn directly via `egui::Painter` (zero external icon
//! crates, infinite DPI sharpness, theme-aware colors, `unsafe_code = "forbid"`).

use std::f32::consts::PI;

use eframe::egui::{self, Color32, CornerRadius, Pos2, Rect, Stroke, Ui, Vec2};

use crate::ui::state::NavView;
use crate::ui::theme::GttPalette;

/// Semantic vector icon identifiers used throughout the native desktop shell.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Icon {
    /// Multi-arch Game Tunnel brand emblem.
    LogoMark,
    /// Stacked server rack blades (`My Servers`).
    Servers,
    /// Provisioned server package box (`Managed Server`).
    ManagedBox,
    /// Horizontal tuning sliders (`Server Properties`).
    Sliders,
    /// Framed command prompt (`>_`, `Console`).
    Terminal,
    /// Bidirectional port mapping arrows (`Game & Ports`).
    Ports,
    /// Interlinked mesh overlay nodes (`Overlay Network`).
    Overlay,
    /// Browser/panel window (`Web Panel`).
    WebPanel,
    /// Encrypted tunnel arches (`Relay Tunnel`).
    Tunnel,
    /// Invitation envelope (`Invitations`).
    Invite,
    /// Diagnostic pulse / checklist (`Troubleshooter`).
    Diagnostics,
    /// Account & privacy shield (`Account & Privacy`).
    ShieldUser,
    /// Welcome sparkle (`Onboarding`).
    Sparkle,
    /// Start / play triangle.
    Play,
    /// Stop rounded square.
    Stop,
    /// Circular refresh arrow.
    Refresh,
    /// Overlapping clipboard copy sheets.
    Copy,
    /// Plus / create action.
    Plus,
    /// Trash bin / remove action.
    Trash,
    /// Downward arrow into tray (download / pull).
    Download,
    /// Upward arrow out of tray (upload / push).
    Upload,
    /// Folder / local path import.
    Folder,
    /// Floppy / disk save icon.
    Save,
    /// Magnifying glass search/filter icon.
    Search,
    /// Padlock (vault / encryption / password).
    Lock,
    /// Eye (reveal password).
    Eye,
    /// Slashed eye (hide password).
    EyeOff,
    /// Chain link (linked world / install).
    Link,
    /// Two-way circular sync arrows.
    Sync,
    /// Archive / world backup stack.
    Backup,
    /// Mod / puzzle block (tModLoader).
    Puzzle,
    /// Left navigation arrow.
    ArrowLeft,
    /// External link arrow.
    ExternalLink,
    /// Checkmark / OK indicator.
    Check,
    /// Triangle warning indicator.
    Warning,
    /// Circle cross error indicator.
    Error,
    /// Circle info indicator.
    Info,
    /// Sun (Light theme).
    Sun,
    /// Moon (Dark theme).
    Moon,
    /// Monitor (System theme).
    Monitor,
}

impl Icon {
    /// Canonical navigation icon for a [`NavView`].
    pub const fn for_nav(view: NavView) -> Self {
        match view {
            NavView::Onboarding => Self::Sparkle,
            NavView::MyServers => Self::Servers,
            NavView::ManagedServer => Self::ManagedBox,
            NavView::ServerProperties => Self::Sliders,
            NavView::ServerConsole => Self::Terminal,
            NavView::LocalConfig => Self::Ports,
            NavView::OverlayNetwork => Self::Overlay,
            NavView::WebPanel => Self::WebPanel,
            NavView::RelayTunnel => Self::Tunnel,
            NavView::Invitations => Self::Invite,
            NavView::Troubleshooter => Self::Diagnostics,
            NavView::AccountPrivacy => Self::ShieldUser,
        }
    }
}

/// Allocate a square slot in `ui` and paint `icon` with `color`.
pub fn draw_icon(ui: &mut Ui, icon: Icon, size: f32, color: Color32) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(size), egui::Sense::hover());
    if ui.is_rect_visible(rect) {
        paint_icon(ui.painter(), rect, icon, color);
    }
    resp
}

/// Paint the branded two-tone GTT logo badge inside `rect`.
pub fn paint_brand_mark(painter: &egui::Painter, rect: Rect, p: GttPalette) {
    let r = rect.width().min(rect.height());
    let tile_rounding = (r * 0.24).round().clamp(4.0, 12.0) as u8;
    painter.rect_filled(rect, CornerRadius::same(tile_rounding), p.accent);
    let inner = rect.shrink(r * 0.17);
    paint_icon(painter, inner, Icon::LogoMark, p.on_accent);
}

/// Paint a crisp multi-tone game emblem for a profile ID inside `rect`.
pub fn paint_game_emblem(painter: &egui::Painter, rect: Rect, profile_id: &str, p: GttPalette) {
    let s = rect.width().min(rect.height());
    let c = rect.center();
    let rounding = (s * 0.22).round().clamp(3.0, 6.0) as u8;

    match profile_id {
        "minecraft-java" | "minecraft-bedrock" => {
            // Grass-topped dirt/stone block emblem
            let top_h = s * 0.36;
            let grass = Color32::from_rgb(0x3D, 0x99, 0x4E);
            let dirt = Color32::from_rgb(0x7A, 0x52, 0x35);
            painter.rect_filled(rect, CornerRadius::same(rounding), dirt);
            let top_rect = Rect::from_min_max(rect.min, Pos2::new(rect.max.x, rect.min.y + top_h));
            painter.rect_filled(top_rect, CornerRadius::same(rounding), grass);
            // Subtle notched grass drip
            let drip = Rect::from_min_size(
                Pos2::new(rect.min.x + s * 0.24, rect.min.y + top_h - 1.0),
                Vec2::new(s * 0.22, s * 0.16),
            );
            painter.rect_filled(drip, CornerRadius::ZERO, grass);
            let drip2 = Rect::from_min_size(
                Pos2::new(rect.min.x + s * 0.62, rect.min.y + top_h - 1.0),
                Vec2::new(s * 0.18, s * 0.12),
            );
            painter.rect_filled(drip2, CornerRadius::ZERO, grass);
            painter.rect_stroke(
                rect,
                CornerRadius::same(rounding),
                Stroke::new(1.0, p.border),
                egui::StrokeKind::Inside,
            );
        }
        "terraria" => {
            // Terraria-inspired lush emerald canopy & warm trunk emblem
            let bg = Color32::from_rgb(0x18, 0x34, 0x26);
            let leaf = Color32::from_rgb(0x47, 0xC4, 0x6F);
            let trunk = Color32::from_rgb(0xB8, 0x7A, 0x4B);
            painter.rect_filled(rect, CornerRadius::same(rounding), bg);
            // Trunk
            let trunk_rect = Rect::from_center_size(
                Pos2::new(c.x, rect.min.y + s * 0.72),
                Vec2::new(s * 0.20, s * 0.34),
            );
            painter.rect_filled(trunk_rect, CornerRadius::same(1), trunk);
            // Canopy circles
            painter.circle_filled(Pos2::new(c.x, rect.min.y + s * 0.36), s * 0.24, leaf);
            painter.circle_filled(
                Pos2::new(c.x - s * 0.18, rect.min.y + s * 0.45),
                s * 0.16,
                leaf,
            );
            painter.circle_filled(
                Pos2::new(c.x + s * 0.18, rect.min.y + s * 0.45),
                s * 0.16,
                leaf,
            );
            painter.rect_stroke(
                rect,
                CornerRadius::same(rounding),
                Stroke::new(1.0, p.border),
                egui::StrokeKind::Inside,
            );
        }
        "tmodloader" => {
            // Modded Terraria: deep indigo-teal tile + bright gear/mod spark
            let bg = Color32::from_rgb(0x1F, 0x27, 0x4A);
            let ring = Color32::from_rgb(0x7C, 0xB8, 0xFF);
            let accent = Color32::from_rgb(0x66, 0xD1, 0x8C);
            painter.rect_filled(rect, CornerRadius::same(rounding), bg);
            let r_outer = s * 0.28;
            painter.circle_stroke(c, r_outer, Stroke::new((s * 0.10).max(1.4), ring));
            for i in 0..6 {
                let a = (i as f32) * PI / 3.0;
                let p0 = c + Vec2::angled(a) * (r_outer * 0.85);
                let p1 = c + Vec2::angled(a) * (r_outer * 1.38);
                painter.line_segment([p0, p1], Stroke::new((s * 0.11).max(1.5), ring));
            }
            painter.circle_filled(c, s * 0.12, accent);
            painter.rect_stroke(
                rect,
                CornerRadius::same(rounding),
                Stroke::new(1.0, p.border),
                egui::StrokeKind::Inside,
            );
        }
        _ => {
            // Generic game controller / crosshair emblem (L4D2, etc.)
            painter.rect_filled(rect, CornerRadius::same(rounding), p.surface);
            paint_icon(painter, rect.shrink(s * 0.18), Icon::Ports, p.accent);
            painter.rect_stroke(
                rect,
                CornerRadius::same(rounding),
                Stroke::new(1.0, p.border),
                egui::StrokeKind::Inside,
            );
        }
    }
}

/// Paint a single-color crisp vector icon into `rect`.
pub fn paint_icon(painter: &egui::Painter, rect: Rect, icon: Icon, color: Color32) {
    let s = rect.width().min(rect.height());
    let sw = (s * 0.105).clamp(1.3, 2.4);
    let stroke = Stroke::new(sw, color);
    let thin = Stroke::new((sw * 0.85).max(1.1), color);
    let c = rect.center();
    let pt = |u: f32, v: f32| {
        Pos2::new(
            rect.min.x + u * rect.width(),
            rect.min.y + v * rect.height(),
        )
    };

    match icon {
        Icon::LogoMark | Icon::Tunnel => {
            // Concentric tunnel arches + center node
            paint_arch(painter, c, s * 0.42, stroke);
            paint_arch(painter, c, s * 0.24, stroke);
            painter.circle_filled(pt(0.50, 0.72), (s * 0.085).max(1.5), color);
        }
        Icon::Servers => {
            let r1 = Rect::from_min_max(pt(0.12, 0.14), pt(0.88, 0.44));
            let r2 = Rect::from_min_max(pt(0.12, 0.56), pt(0.88, 0.86));
            painter.rect_stroke(r1, CornerRadius::same(2), stroke, egui::StrokeKind::Middle);
            painter.rect_stroke(r2, CornerRadius::same(2), stroke, egui::StrokeKind::Middle);
            painter.circle_filled(pt(0.28, 0.29), (s * 0.055).max(1.1), color);
            painter.circle_filled(pt(0.28, 0.71), (s * 0.055).max(1.1), color);
            painter.line_segment([pt(0.46, 0.29), pt(0.74, 0.29)], thin);
            painter.line_segment([pt(0.46, 0.71), pt(0.74, 0.71)], thin);
        }
        Icon::ManagedBox => {
            // Isometric cube
            let top = pt(0.50, 0.12);
            let right = pt(0.86, 0.32);
            let bot_r = pt(0.86, 0.70);
            let bot = pt(0.50, 0.88);
            let bot_l = pt(0.14, 0.70);
            let left = pt(0.14, 0.32);
            let mid = pt(0.50, 0.50);
            painter.add(egui::Shape::closed_line(
                vec![top, right, bot_r, bot, bot_l, left],
                stroke,
            ));
            painter.line_segment([left, mid], thin);
            painter.line_segment([right, mid], thin);
            painter.line_segment([mid, bot], thin);
        }
        Icon::Sliders => {
            for (y, knob_x) in [(0.24, 0.36), (0.50, 0.68), (0.76, 0.44)] {
                painter.line_segment([pt(0.12, y), pt(0.88, y)], thin);
                painter.circle_filled(pt(knob_x, y), (s * 0.10).max(2.0), color);
            }
        }
        Icon::Terminal => {
            let frame = Rect::from_min_max(pt(0.10, 0.16), pt(0.90, 0.84));
            painter.rect_stroke(
                frame,
                CornerRadius::same(2),
                stroke,
                egui::StrokeKind::Middle,
            );
            // `>` chevron
            painter.line_segment([pt(0.26, 0.36), pt(0.44, 0.50)], stroke);
            painter.line_segment([pt(0.44, 0.50), pt(0.26, 0.64)], stroke);
            // `_` underscore
            painter.line_segment([pt(0.52, 0.64), pt(0.74, 0.64)], stroke);
        }
        Icon::Ports => {
            // Two opposite horizontal arrows
            painter.line_segment([pt(0.14, 0.34), pt(0.84, 0.34)], stroke);
            painter.line_segment([pt(0.66, 0.18), pt(0.84, 0.34)], stroke);
            painter.line_segment([pt(0.66, 0.50), pt(0.84, 0.34)], stroke);
            painter.line_segment([pt(0.86, 0.66), pt(0.16, 0.66)], stroke);
            painter.line_segment([pt(0.34, 0.50), pt(0.16, 0.66)], stroke);
            painter.line_segment([pt(0.34, 0.82), pt(0.16, 0.66)], stroke);
        }
        Icon::Overlay => {
            // 3 connected mesh nodes
            let a = pt(0.50, 0.22);
            let b = pt(0.22, 0.74);
            let d = pt(0.78, 0.74);
            painter.line_segment([a, b], thin);
            painter.line_segment([a, d], thin);
            painter.line_segment([b, d], thin);
            let nr = (s * 0.12).max(2.0);
            painter.circle_filled(a, nr, color);
            painter.circle_filled(b, nr, color);
            painter.circle_filled(d, nr, color);
        }
        Icon::WebPanel => {
            let frame = Rect::from_min_max(pt(0.10, 0.16), pt(0.90, 0.84));
            painter.rect_stroke(
                frame,
                CornerRadius::same(2),
                stroke,
                egui::StrokeKind::Middle,
            );
            painter.line_segment([pt(0.10, 0.36), pt(0.90, 0.36)], thin);
            painter.circle_filled(pt(0.22, 0.26), (s * 0.045).max(1.0), color);
            painter.circle_filled(pt(0.34, 0.26), (s * 0.045).max(1.0), color);
            painter.line_segment([pt(0.24, 0.56), pt(0.54, 0.56)], thin);
            painter.line_segment([pt(0.24, 0.70), pt(0.74, 0.70)], thin);
        }
        Icon::Invite => {
            let env = Rect::from_min_max(pt(0.10, 0.22), pt(0.90, 0.78));
            painter.rect_stroke(env, CornerRadius::same(2), stroke, egui::StrokeKind::Middle);
            painter.line_segment([pt(0.12, 0.26), pt(0.50, 0.54)], thin);
            painter.line_segment([pt(0.88, 0.26), pt(0.50, 0.54)], thin);
        }
        Icon::Diagnostics => {
            // Heartbeat / signal pulse line inside circle
            painter.circle_stroke(c, s * 0.42, thin);
            let pts = vec![
                pt(0.18, 0.52),
                pt(0.34, 0.52),
                pt(0.44, 0.30),
                pt(0.56, 0.70),
                pt(0.66, 0.52),
                pt(0.82, 0.52),
            ];
            painter.add(egui::Shape::line(pts, stroke));
        }
        Icon::ShieldUser => {
            let shield = vec![
                pt(0.50, 0.10),
                pt(0.84, 0.22),
                pt(0.82, 0.54),
                pt(0.50, 0.88),
                pt(0.18, 0.54),
                pt(0.16, 0.22),
            ];
            painter.add(egui::Shape::closed_line(shield, stroke));
            painter.line_segment([pt(0.36, 0.50), pt(0.46, 0.60)], stroke);
            painter.line_segment([pt(0.46, 0.60), pt(0.66, 0.38)], stroke);
        }
        Icon::Sparkle => {
            let star = vec![
                pt(0.50, 0.10),
                pt(0.60, 0.40),
                pt(0.90, 0.50),
                pt(0.60, 0.60),
                pt(0.50, 0.90),
                pt(0.40, 0.60),
                pt(0.10, 0.50),
                pt(0.40, 0.40),
            ];
            painter.add(egui::Shape::closed_line(star, stroke));
        }
        Icon::Play => {
            let tri = vec![pt(0.26, 0.18), pt(0.82, 0.50), pt(0.26, 0.82)];
            painter.add(egui::Shape::convex_polygon(tri, color, Stroke::NONE));
        }
        Icon::Stop => {
            let sq = Rect::from_min_max(pt(0.22, 0.22), pt(0.78, 0.78));
            painter.rect_filled(sq, CornerRadius::same(2), color);
        }
        Icon::Refresh | Icon::Sync => {
            // Circular arc with arrowhead
            let r = s * 0.34;
            let mut pts = Vec::with_capacity(18);
            for i in 0..=14 {
                let a = -0.35 + (i as f32 / 14.0) * (1.65 * PI);
                pts.push(c + Vec2::angled(a) * r);
            }
            painter.add(egui::Shape::line(pts, stroke));
            // Arrow head near top-right
            let tip = c + Vec2::angled(-0.35) * r;
            painter.line_segment([tip, tip + Vec2::new(-s * 0.18, -s * 0.04)], stroke);
            painter.line_segment([tip, tip + Vec2::new(s * 0.02, -s * 0.20)], stroke);
        }
        Icon::Copy => {
            let front = Rect::from_min_max(pt(0.32, 0.32), pt(0.86, 0.86));
            painter.rect_stroke(
                front,
                CornerRadius::same(2),
                stroke,
                egui::StrokeKind::Middle,
            );
            // Back sheet L-shape
            let back = vec![
                pt(0.68, 0.24),
                pt(0.68, 0.14),
                pt(0.14, 0.14),
                pt(0.14, 0.68),
                pt(0.24, 0.68),
            ];
            painter.add(egui::Shape::line(back, thin));
        }
        Icon::Plus => {
            painter.line_segment([pt(0.50, 0.18), pt(0.50, 0.82)], stroke);
            painter.line_segment([pt(0.18, 0.50), pt(0.82, 0.50)], stroke);
        }
        Icon::Trash => {
            painter.line_segment([pt(0.16, 0.26), pt(0.84, 0.26)], stroke);
            painter.line_segment([pt(0.38, 0.14), pt(0.62, 0.14)], stroke);
            let body = vec![
                pt(0.24, 0.26),
                pt(0.28, 0.86),
                pt(0.72, 0.86),
                pt(0.76, 0.26),
            ];
            painter.add(egui::Shape::line(body, stroke));
            painter.line_segment([pt(0.42, 0.40), pt(0.44, 0.72)], thin);
            painter.line_segment([pt(0.58, 0.40), pt(0.56, 0.72)], thin);
        }
        Icon::Download => {
            painter.line_segment([pt(0.50, 0.16), pt(0.50, 0.64)], stroke);
            painter.line_segment([pt(0.30, 0.46), pt(0.50, 0.66)], stroke);
            painter.line_segment([pt(0.70, 0.46), pt(0.50, 0.66)], stroke);
            let tray = vec![
                pt(0.16, 0.66),
                pt(0.16, 0.84),
                pt(0.84, 0.84),
                pt(0.84, 0.66),
            ];
            painter.add(egui::Shape::line(tray, stroke));
        }
        Icon::Upload => {
            painter.line_segment([pt(0.50, 0.66), pt(0.50, 0.18)], stroke);
            painter.line_segment([pt(0.30, 0.36), pt(0.50, 0.16)], stroke);
            painter.line_segment([pt(0.70, 0.36), pt(0.50, 0.16)], stroke);
            let tray = vec![
                pt(0.16, 0.66),
                pt(0.16, 0.84),
                pt(0.84, 0.84),
                pt(0.84, 0.66),
            ];
            painter.add(egui::Shape::line(tray, stroke));
        }
        Icon::Folder => {
            let folder = vec![
                pt(0.12, 0.22),
                pt(0.42, 0.22),
                pt(0.50, 0.32),
                pt(0.88, 0.32),
                pt(0.88, 0.82),
                pt(0.12, 0.82),
            ];
            painter.add(egui::Shape::closed_line(folder, stroke));
        }
        Icon::Save => {
            let disk = vec![
                pt(0.14, 0.14),
                pt(0.72, 0.14),
                pt(0.86, 0.28),
                pt(0.86, 0.86),
                pt(0.14, 0.86),
            ];
            painter.add(egui::Shape::closed_line(disk, stroke));
            let top = Rect::from_min_max(pt(0.30, 0.14), pt(0.64, 0.40));
            painter.rect_stroke(top, CornerRadius::ZERO, thin, egui::StrokeKind::Middle);
            let bot = Rect::from_min_max(pt(0.28, 0.56), pt(0.72, 0.86));
            painter.rect_stroke(bot, CornerRadius::ZERO, thin, egui::StrokeKind::Middle);
        }
        Icon::Search => {
            painter.circle_stroke(pt(0.44, 0.44), s * 0.26, stroke);
            painter.line_segment([pt(0.63, 0.63), pt(0.86, 0.86)], stroke);
        }
        Icon::Lock => {
            let body = Rect::from_min_max(pt(0.18, 0.44), pt(0.82, 0.86));
            painter.rect_stroke(
                body,
                CornerRadius::same(2),
                stroke,
                egui::StrokeKind::Middle,
            );
            let shackle_c = pt(0.50, 0.44);
            let mut pts = Vec::with_capacity(11);
            for i in 0..=10 {
                let a = PI + (i as f32 / 10.0) * PI;
                pts.push(shackle_c + Vec2::angled(a) * (s * 0.18));
            }
            painter.add(egui::Shape::line(pts, stroke));
            painter.circle_filled(pt(0.50, 0.65), (s * 0.065).max(1.3), color);
        }
        Icon::Eye => {
            let top = vec![
                pt(0.10, 0.50),
                pt(0.32, 0.28),
                pt(0.68, 0.28),
                pt(0.90, 0.50),
            ];
            let bot = vec![
                pt(0.10, 0.50),
                pt(0.32, 0.72),
                pt(0.68, 0.72),
                pt(0.90, 0.50),
            ];
            painter.add(egui::Shape::line(top, stroke));
            painter.add(egui::Shape::line(bot, stroke));
            painter.circle_filled(c, (s * 0.12).max(1.8), color);
        }
        Icon::EyeOff => {
            paint_icon(painter, rect, Icon::Eye, color);
            painter.line_segment([pt(0.16, 0.84), pt(0.84, 0.16)], stroke);
        }
        Icon::Link => {
            let a = Rect::from_min_max(pt(0.12, 0.34), pt(0.56, 0.66));
            let b = Rect::from_min_max(pt(0.44, 0.34), pt(0.88, 0.66));
            painter.rect_stroke(a, CornerRadius::same(4), stroke, egui::StrokeKind::Middle);
            painter.rect_stroke(b, CornerRadius::same(4), stroke, egui::StrokeKind::Middle);
        }
        Icon::Backup => {
            // Layered archive box
            let lid = Rect::from_min_max(pt(0.12, 0.16), pt(0.88, 0.34));
            let body = Rect::from_min_max(pt(0.18, 0.34), pt(0.82, 0.84));
            painter.rect_stroke(lid, CornerRadius::same(2), stroke, egui::StrokeKind::Middle);
            painter.rect_stroke(
                body,
                CornerRadius::same(2),
                stroke,
                egui::StrokeKind::Middle,
            );
            painter.line_segment([pt(0.38, 0.52), pt(0.62, 0.52)], stroke);
        }
        Icon::Puzzle => {
            let box_r = Rect::from_min_max(pt(0.20, 0.24), pt(0.76, 0.80));
            painter.rect_stroke(
                box_r,
                CornerRadius::same(2),
                stroke,
                egui::StrokeKind::Middle,
            );
            painter.circle_filled(pt(0.48, 0.20), (s * 0.09).max(1.6), color);
            painter.circle_filled(pt(0.80, 0.52), (s * 0.09).max(1.6), color);
        }
        Icon::ArrowLeft => {
            painter.line_segment([pt(0.82, 0.50), pt(0.20, 0.50)], stroke);
            painter.line_segment([pt(0.42, 0.26), pt(0.20, 0.50)], stroke);
            painter.line_segment([pt(0.42, 0.74), pt(0.20, 0.50)], stroke);
        }
        Icon::ExternalLink => {
            let box_pts = vec![
                pt(0.50, 0.22),
                pt(0.18, 0.22),
                pt(0.18, 0.82),
                pt(0.78, 0.82),
                pt(0.78, 0.50),
            ];
            painter.add(egui::Shape::line(box_pts, stroke));
            painter.line_segment([pt(0.46, 0.54), pt(0.84, 0.16)], stroke);
            painter.line_segment([pt(0.60, 0.16), pt(0.84, 0.16)], stroke);
            painter.line_segment([pt(0.84, 0.16), pt(0.84, 0.40)], stroke);
        }
        Icon::Check => {
            painter.line_segment([pt(0.18, 0.54), pt(0.40, 0.76)], stroke);
            painter.line_segment([pt(0.40, 0.76), pt(0.82, 0.26)], stroke);
        }
        Icon::Warning => {
            let tri = vec![pt(0.50, 0.14), pt(0.88, 0.84), pt(0.12, 0.84)];
            painter.add(egui::Shape::closed_line(tri, stroke));
            painter.line_segment([pt(0.50, 0.38), pt(0.50, 0.60)], stroke);
            painter.circle_filled(pt(0.50, 0.72), (s * 0.055).max(1.2), color);
        }
        Icon::Error => {
            painter.circle_stroke(c, s * 0.40, stroke);
            painter.line_segment([pt(0.34, 0.34), pt(0.66, 0.66)], stroke);
            painter.line_segment([pt(0.66, 0.34), pt(0.34, 0.66)], stroke);
        }
        Icon::Info => {
            painter.circle_stroke(c, s * 0.40, stroke);
            painter.circle_filled(pt(0.50, 0.32), (s * 0.055).max(1.2), color);
            painter.line_segment([pt(0.50, 0.46), pt(0.50, 0.70)], stroke);
        }
        Icon::Sun => {
            painter.circle_stroke(c, s * 0.20, stroke);
            for i in 0..8 {
                let a = (i as f32) * PI / 4.0;
                painter.line_segment(
                    [
                        c + Vec2::angled(a) * (s * 0.30),
                        c + Vec2::angled(a) * (s * 0.43),
                    ],
                    thin,
                );
            }
        }
        Icon::Moon => {
            let mut pts = Vec::with_capacity(14);
            for i in 0..=12 {
                let a = -0.55 + (i as f32 / 12.0) * (1.35 * PI);
                pts.push(c + Vec2::angled(a) * (s * 0.34));
            }
            painter.add(egui::Shape::line(pts, stroke));
            let mut inner = Vec::with_capacity(10);
            for i in 0..=8 {
                let a = 0.75 * PI - (i as f32 / 8.0) * (0.95 * PI);
                inner
                    .push(Pos2::new(c.x + s * 0.14, c.y - s * 0.10) + Vec2::angled(a) * (s * 0.24));
            }
            painter.add(egui::Shape::line(inner, thin));
        }
        Icon::Monitor => {
            let scr = Rect::from_min_max(pt(0.12, 0.16), pt(0.88, 0.68));
            painter.rect_stroke(scr, CornerRadius::same(2), stroke, egui::StrokeKind::Middle);
            painter.line_segment([pt(0.50, 0.68), pt(0.50, 0.84)], stroke);
            painter.line_segment([pt(0.30, 0.84), pt(0.70, 0.84)], stroke);
        }
    }
}

fn paint_arch(painter: &egui::Painter, center: Pos2, radius: f32, stroke: Stroke) {
    let base_y = center.y + radius * 0.62;
    let arch_cy = center.y - radius * 0.05;
    let mut pts = Vec::with_capacity(17);
    pts.push(Pos2::new(center.x - radius, base_y));
    for i in 0..=14 {
        let a = PI + (i as f32 / 14.0) * PI;
        pts.push(Pos2::new(
            center.x + a.cos() * radius,
            arch_cy + a.sin() * radius,
        ));
    }
    pts.push(Pos2::new(center.x + radius, base_y));
    painter.add(egui::Shape::line(pts, stroke));
}
