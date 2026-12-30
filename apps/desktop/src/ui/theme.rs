//! `DESIGN.md` §2–§5 visual design tokens, WCAG 2.x contrast verification, and non-secret UI
//! theme preferences for the native `eframe`/`egui` desktop shell (`UX-005`, `UX-007`, `T-080`).

use std::fs;
use std::path::Path;

use eframe::egui::{self, Color32, CornerRadius, Stroke, Visuals};
use serde::{Deserialize, Serialize};

/// Non-secret user theme preference (`UX-007`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ThemeMode {
    /// Follow the operating system's light/dark theme setting.
    #[default]
    System,
    /// Force high-contrast light theme.
    Light,
    /// Force high-contrast dark theme.
    Dark,
}

impl ThemeMode {
    /// Human-readable label for UI dropdowns and menus.
    pub const fn label(self) -> &'static str {
        match self {
            Self::System => "System",
            Self::Light => "Light",
            Self::Dark => "Dark",
        }
    }
}

/// Concrete light or dark theme after resolving [`ThemeMode::System`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResolvedTheme {
    /// Light color palette (`DESIGN.md` §2 Light column).
    Light,
    /// Dark color palette (`DESIGN.md` §2 Dark column).
    Dark,
}

/// Persisted non-secret desktop UI preferences stored in `%LOCALAPPDATA%\GTT\ui_prefs.json`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct UiPrefs {
    /// Selected color theme mode (`UX-007`).
    #[serde(default)]
    pub theme: ThemeMode,
    /// Whether the user has dismissed the first-run onboarding screen (`UX-001`).
    #[serde(default)]
    pub onboarding_completed: bool,
}

/// Filename for persisted non-secret UI preferences under `%LOCALAPPDATA%\GTT\`.
pub const UI_PREFS_FILE: &str = "ui_prefs.json";

impl UiPrefs {
    /// Load UI preferences from `data_root`, falling back to defaults if absent.
    pub fn load(data_root: &Path) -> Self {
        let path = data_root.join(UI_PREFS_FILE);
        let Ok(bytes) = fs::read(path) else {
            return Self::default();
        };
        serde_json::from_slice(&bytes).unwrap_or_default()
    }

    /// Persist non-secret UI preferences to `data_root`.
    pub fn save(&self, data_root: &Path) -> Result<(), String> {
        fs::create_dir_all(data_root).map_err(|e| e.to_string())?;
        let path = data_root.join(UI_PREFS_FILE);
        let bytes = serde_json::to_vec_pretty(self).map_err(|e| e.to_string())?;
        fs::write(path, bytes).map_err(|e| e.to_string())
    }
}

/// Complete semantic color palette matching `DESIGN.md` §2 token-for-token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GttPalette {
    /// `--gtt-color-bg`
    pub bg: Color32,
    /// `--gtt-color-surface`
    pub surface: Color32,
    /// `--gtt-color-raised`
    pub raised: Color32,
    /// `--gtt-color-border`
    pub border: Color32,
    /// `--gtt-color-control-border`
    pub control_border: Color32,
    /// `--gtt-color-text`
    pub text: Color32,
    /// `--gtt-color-text-muted`
    pub text_muted: Color32,
    /// `--gtt-color-accent`
    pub accent: Color32,
    /// `--gtt-color-on-accent`
    pub on_accent: Color32,
    /// `--gtt-color-focus`
    pub focus: Color32,
    /// `--gtt-color-ok`
    pub ok: Color32,
    /// `--gtt-color-warn`
    pub warn: Color32,
    /// `--gtt-color-error`
    pub error: Color32,
    /// `--gtt-color-info`
    pub info: Color32,
    /// `--gtt-color-neutral`
    pub neutral: Color32,
}

/// Exact light theme tokens from `DESIGN.md` §2.
pub const LIGHT_PALETTE: GttPalette = GttPalette {
    bg: Color32::from_rgb(0xFF, 0xFF, 0xFF),
    surface: Color32::from_rgb(0xF4, 0xF6, 0xF9),
    raised: Color32::from_rgb(0xFF, 0xFF, 0xFF),
    border: Color32::from_rgb(0xD5, 0xDA, 0xE1),
    control_border: Color32::from_rgb(0x6B, 0x74, 0x82),
    text: Color32::from_rgb(0x1B, 0x1F, 0x27),
    text_muted: Color32::from_rgb(0x45, 0x50, 0x60),
    accent: Color32::from_rgb(0x23, 0x58, 0xD4),
    on_accent: Color32::from_rgb(0xFF, 0xFF, 0xFF),
    focus: Color32::from_rgb(0x1D, 0x4E, 0xD8),
    ok: Color32::from_rgb(0x14, 0x6C, 0x36),
    warn: Color32::from_rgb(0x7A, 0x4F, 0x00),
    error: Color32::from_rgb(0xB3, 0x26, 0x1E),
    info: Color32::from_rgb(0x1A, 0x56, 0xA0),
    neutral: Color32::from_rgb(0x4F, 0x5A, 0x6A),
};

/// Exact dark theme tokens from `DESIGN.md` §2.
pub const DARK_PALETTE: GttPalette = GttPalette {
    bg: Color32::from_rgb(0x12, 0x15, 0x1B),
    surface: Color32::from_rgb(0x1A, 0x1E, 0x26),
    raised: Color32::from_rgb(0x22, 0x27, 0x32),
    border: Color32::from_rgb(0x34, 0x3B, 0x49),
    control_border: Color32::from_rgb(0x8A, 0x94, 0xA6),
    text: Color32::from_rgb(0xE8, 0xEB, 0xF0),
    text_muted: Color32::from_rgb(0xB4, 0xBC, 0xC9),
    accent: Color32::from_rgb(0x8A, 0xB0, 0xFF),
    on_accent: Color32::from_rgb(0x0B, 0x12, 0x20),
    focus: Color32::from_rgb(0x9D, 0xBB, 0xFF),
    ok: Color32::from_rgb(0x66, 0xD1, 0x8C),
    warn: Color32::from_rgb(0xF2, 0xBE, 0x55),
    error: Color32::from_rgb(0xFF, 0x90, 0x88),
    info: Color32::from_rgb(0x86, 0xB9, 0xFF),
    neutral: Color32::from_rgb(0xA5, 0xAE, 0xBD),
};

/// Return the [`GttPalette`] for a resolved light/dark theme.
pub const fn palette_for(theme: ResolvedTheme) -> GttPalette {
    match theme {
        ResolvedTheme::Light => LIGHT_PALETTE,
        ResolvedTheme::Dark => DARK_PALETTE,
    }
}

/// Resolve a [`ThemeMode`] using the OS system theme preference reported by `eframe`.
pub const fn resolve_theme(mode: ThemeMode, system_dark: bool) -> ResolvedTheme {
    match mode {
        ThemeMode::Light => ResolvedTheme::Light,
        ThemeMode::Dark => ResolvedTheme::Dark,
        ThemeMode::System => {
            if system_dark {
                ResolvedTheme::Dark
            } else {
                ResolvedTheme::Light
            }
        }
    }
}

/// Compute WCAG 2.x relative luminance for an sRGB color channel.
fn linearize_channel(channel: u8) -> f64 {
    let c = f64::from(channel) / 255.0;
    if c <= 0.04045 {
        c / 12.92
    } else {
        ((c + 0.055) / 1.055).powf(2.4)
    }
}

/// Compute WCAG 2.x relative luminance for a [`Color32`].
pub fn relative_luminance(color: Color32) -> f64 {
    let r = linearize_channel(color.r());
    let g = linearize_channel(color.g());
    let b = linearize_channel(color.b());
    0.2126 * r + 0.7152 * g + 0.0722 * b
}

/// Compute WCAG 2.x contrast ratio between two opaque colors (range `1.0..=21.0`).
pub fn contrast_ratio(a: Color32, b: Color32) -> f64 {
    let l1 = relative_luminance(a);
    let l2 = relative_luminance(b);
    let (hi, lo) = if l1 >= l2 { (l1, l2) } else { (l2, l1) };
    (hi + 0.05) / (lo + 0.05)
}

/// Verify all 22 WCAG AA contrast pairs defined in `DESIGN.md` §3 (`UX-005`).
pub fn verify_design_contrast_pairs() -> Result<(), String> {
    let palettes = [("light", LIGHT_PALETTE), ("dark", DARK_PALETTE)];
    for (name, p) in palettes {
        let checks = [
            ("text on bg", p.text, p.bg, 4.5),
            ("muted text on surface", p.text_muted, p.surface, 4.5),
            ("accent text on bg", p.accent, p.bg, 4.5),
            ("on-accent on accent", p.on_accent, p.accent, 4.5),
            ("ok on raised", p.ok, p.raised, 4.5),
            ("warn on raised", p.warn, p.raised, 4.5),
            ("error on raised", p.error, p.raised, 4.5),
            ("info on raised", p.info, p.raised, 4.5),
            ("neutral on raised", p.neutral, p.raised, 4.5),
            ("control border on bg", p.control_border, p.bg, 3.0),
            ("focus ring on surface", p.focus, p.surface, 3.0),
        ];
        for (pair, fg, bg, needed) in checks {
            let ratio = contrast_ratio(fg, bg);
            if ratio < needed {
                return Err(format!(
                    "WCAG contrast failure ({name} / {pair}): got {ratio:.2}, needed >= {needed:.1}"
                ));
            }
        }
    }
    Ok(())
}

/// Blend `accent` over `base` by `factor` (`0.0..=1.0`) for subtle tinted fills.
pub fn tint(base: Color32, accent: Color32, factor: f32) -> Color32 {
    let f = factor.clamp(0.0, 1.0);
    let mix = |a: u8, b: u8| -> u8 {
        ((f32::from(a) * (1.0 - f)) + (f32::from(b) * f))
            .round()
            .clamp(0.0, 255.0) as u8
    };
    Color32::from_rgb(
        mix(base.r(), accent.r()),
        mix(base.g(), accent.g()),
        mix(base.b(), accent.b()),
    )
}

/// Apply `DESIGN.md` visual tokens, typography spacing, and focus styling to an `egui::Context`.
pub fn apply_egui_theme(ctx: &egui::Context, resolved: ResolvedTheme) {
    let p = palette_for(resolved);
    let mut visuals = match resolved {
        ResolvedTheme::Light => Visuals::light(),
        ResolvedTheme::Dark => Visuals::dark(),
    };

    visuals.panel_fill = p.surface;
    visuals.window_fill = p.raised;
    visuals.extreme_bg_color = p.bg;
    visuals.faint_bg_color = p.surface;
    visuals.code_bg_color = p.bg;
    visuals.override_text_color = Some(p.text);
    visuals.hyperlink_color = p.accent;
    visuals.warn_fg_color = p.warn;
    visuals.error_fg_color = p.error;

    visuals.selection.bg_fill = p.accent;
    visuals.selection.stroke = Stroke::new(1.5, p.on_accent);

    visuals.window_corner_radius = CornerRadius::same(12);
    visuals.window_stroke = Stroke::new(1.0, p.control_border);
    let shadow_alpha = match resolved {
        ResolvedTheme::Light => 26,
        ResolvedTheme::Dark => 84,
    };
    visuals.window_shadow = egui::Shadow {
        offset: [0, 6],
        blur: 18,
        spread: 0,
        color: Color32::from_black_alpha(shadow_alpha),
    };
    visuals.popup_shadow = egui::Shadow {
        offset: [0, 4],
        blur: 12,
        spread: 0,
        color: Color32::from_black_alpha(shadow_alpha),
    };

    let hover_fill = tint(p.raised, p.accent, 0.09);

    visuals.widgets.noninteractive.bg_fill = p.surface;
    visuals.widgets.noninteractive.weak_bg_fill = p.surface;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0, p.border);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0, p.text);
    visuals.widgets.noninteractive.corner_radius = CornerRadius::same(6);

    visuals.widgets.inactive.bg_fill = p.raised;
    visuals.widgets.inactive.weak_bg_fill = p.raised;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0, p.control_border);
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0, p.text);
    visuals.widgets.inactive.corner_radius = CornerRadius::same(6);

    visuals.widgets.hovered.bg_fill = hover_fill;
    visuals.widgets.hovered.weak_bg_fill = hover_fill;
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.5, p.accent);
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.5, p.text);
    visuals.widgets.hovered.corner_radius = CornerRadius::same(6);

    visuals.widgets.active.bg_fill = p.accent;
    visuals.widgets.active.weak_bg_fill = p.accent;
    visuals.widgets.active.bg_stroke = Stroke::new(2.0, p.focus);
    visuals.widgets.active.fg_stroke = Stroke::new(1.5, p.on_accent);
    visuals.widgets.active.corner_radius = CornerRadius::same(6);

    visuals.widgets.open.bg_fill = p.raised;
    visuals.widgets.open.weak_bg_fill = p.raised;
    visuals.widgets.open.bg_stroke = Stroke::new(1.5, p.focus);
    visuals.widgets.open.fg_stroke = Stroke::new(1.0, p.text);
    visuals.widgets.open.corner_radius = CornerRadius::same(6);

    let mut style = (*ctx.global_style()).clone();
    style.visuals = visuals;
    style.spacing.item_spacing = egui::vec2(10.0, 10.0);
    style.spacing.button_padding = egui::vec2(14.0, 8.0);
    style.spacing.interact_size = egui::vec2(34.0, 34.0);
    style.spacing.icon_spacing = 8.0;
    style.spacing.window_margin = egui::Margin::same(20);
    style.spacing.indent = 20.0;
    style
        .text_styles
        .insert(egui::TextStyle::Heading, egui::FontId::proportional(20.0));
    style
        .text_styles
        .insert(egui::TextStyle::Body, egui::FontId::proportional(14.0));
    style
        .text_styles
        .insert(egui::TextStyle::Button, egui::FontId::proportional(13.5));
    style
        .text_styles
        .insert(egui::TextStyle::Small, egui::FontId::proportional(12.5));
    style
        .text_styles
        .insert(egui::TextStyle::Monospace, egui::FontId::monospace(13.0));
    ctx.set_global_style(style);
}
