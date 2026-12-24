//! Holm's colours, spacing and text sizes, light and dark, as set in
//! `docs/design/ui-final-notes.md` section 2. The window follows the system's light or
//! dark setting. [`primary`] and [`danger`] are the two filled buttons: the main step of
//! a screen, and a step that cannot be undone.

use eframe::egui::{
    self, Color32, CornerRadius, FontFamily, FontId, Margin, Stroke, TextStyle, Theme, vec2,
};

/// The colours of one theme.
struct Palette {
    /// The detail pane and dialogs.
    surface: Color32,
    /// The menu, the list and the bars.
    side: Color32,
    /// Inside a text field.
    field: Color32,
    /// A button at rest.
    button: Color32,
    /// A button under the pointer.
    button_hover: Color32,
    /// Text.
    text: Color32,
    /// Second lines and hints.
    muted: Color32,
    /// Separators.
    line: Color32,
    /// Borders of fields and boxes.
    line_strong: Color32,
    /// The main button, the focus ring and the picked entry's text.
    accent: Color32,
    /// Text on the main button.
    on_accent: Color32,
    /// Behind the picked entry.
    accent_weak: Color32,
    /// The button of a step that cannot be undone.
    danger: Color32,
    /// Error text.
    danger_text: Color32,
    /// Warning text.
    warn: Color32,
}

/// The light colours.
const LIGHT: Palette = Palette {
    surface: Color32::from_rgb(0xFF, 0xFF, 0xFF),
    side: Color32::from_rgb(0xE9, 0xED, 0xF1),
    field: Color32::from_rgb(0xFF, 0xFF, 0xFF),
    button: Color32::from_rgb(0xE2, 0xE7, 0xED),
    button_hover: Color32::from_rgb(0xD5, 0xDC, 0xE4),
    text: Color32::from_rgb(0x18, 0x21, 0x2C),
    muted: Color32::from_rgb(0x4B, 0x57, 0x67),
    line: Color32::from_rgb(0xD3, 0xD9, 0xE0),
    line_strong: Color32::from_rgb(0x7F, 0x8A, 0x99),
    accent: Color32::from_rgb(0x1D, 0x5A, 0xA6),
    on_accent: Color32::from_rgb(0xFF, 0xFF, 0xFF),
    accent_weak: Color32::from_rgb(0xDB, 0xE7, 0xF6),
    danger: Color32::from_rgb(0xB3, 0x26, 0x1E),
    danger_text: Color32::from_rgb(0x9C, 0x1F, 0x18),
    warn: Color32::from_rgb(0x8A, 0x51, 0x00),
};

/// The dark colours.
const DARK: Palette = Palette {
    surface: Color32::from_rgb(0x1B, 0x1F, 0x24),
    side: Color32::from_rgb(0x20, 0x24, 0x29),
    field: Color32::from_rgb(0x11, 0x14, 0x18),
    button: Color32::from_rgb(0x2A, 0x30, 0x38),
    button_hover: Color32::from_rgb(0x34, 0x3B, 0x45),
    text: Color32::from_rgb(0xE7, 0xEA, 0xEE),
    muted: Color32::from_rgb(0xA9, 0xB2, 0xBE),
    line: Color32::from_rgb(0x2F, 0x35, 0x3D),
    line_strong: Color32::from_rgb(0x6F, 0x7A, 0x88),
    accent: Color32::from_rgb(0x86, 0xB4, 0xF0),
    on_accent: Color32::from_rgb(0x0C, 0x18, 0x28),
    accent_weak: Color32::from_rgb(0x22, 0x34, 0x4B),
    danger: Color32::from_rgb(0xF0, 0x85, 0x7B),
    danger_text: Color32::from_rgb(0xFF, 0xAA, 0xA2),
    warn: Color32::from_rgb(0xF0, 0xB4, 0x4C),
};

/// The palette for a dark or a light window.
fn palette(dark: bool) -> &'static Palette {
    if dark { &DARK } else { &LIGHT }
}

/// Sets both themes on `ctx`.
pub fn install(ctx: &egui::Context) {
    ctx.all_styles_mut(|style| {
        style.text_styles = [
            (
                TextStyle::Heading,
                FontId::new(20.0, FontFamily::Proportional),
            ),
            (TextStyle::Body, FontId::new(15.0, FontFamily::Proportional)),
            (
                TextStyle::Button,
                FontId::new(15.0, FontFamily::Proportional),
            ),
            (
                TextStyle::Small,
                FontId::new(12.5, FontFamily::Proportional),
            ),
            (
                TextStyle::Monospace,
                FontId::new(15.0, FontFamily::Monospace),
            ),
        ]
        .into();
        let spacing = &mut style.spacing;
        spacing.item_spacing = vec2(8.0, 6.0);
        spacing.button_padding = vec2(10.0, 4.0);
        spacing.interact_size.y = 26.0;
        spacing.window_margin = Margin::same(16);
        spacing.menu_margin = Margin::same(8);
    });
    for theme in [Theme::Light, Theme::Dark] {
        ctx.set_visuals_of(theme, visuals(theme));
    }
}

/// egui's visuals for `theme`, in Holm's colours.
fn visuals(theme: Theme) -> egui::Visuals {
    let p = palette(theme == Theme::Dark);
    let mut v = theme.default_visuals();
    v.window_fill = p.surface;
    v.panel_fill = p.surface;
    v.faint_bg_color = p.side;
    v.extreme_bg_color = p.field;
    v.code_bg_color = p.side;
    v.weak_text_color = Some(p.muted);
    v.hyperlink_color = p.accent;
    v.warn_fg_color = p.warn;
    v.error_fg_color = p.danger_text;
    v.window_stroke = Stroke::new(1.0, p.line);
    v.window_corner_radius = CornerRadius::same(8);
    v.menu_corner_radius = CornerRadius::same(6);
    v.selection.bg_fill = p.accent_weak;
    v.selection.stroke = Stroke::new(1.5, p.accent);

    let w = &mut v.widgets;
    for state in [
        &mut w.noninteractive,
        &mut w.inactive,
        &mut w.hovered,
        &mut w.active,
        &mut w.open,
    ] {
        state.corner_radius = CornerRadius::same(5);
        state.fg_stroke = Stroke::new(1.0, p.text);
        state.expansion = 0.0;
    }
    w.noninteractive.bg_fill = p.surface;
    w.noninteractive.weak_bg_fill = p.surface;
    w.noninteractive.bg_stroke = Stroke::new(1.0, p.line);
    w.inactive.bg_fill = p.button;
    w.inactive.weak_bg_fill = p.button;
    w.inactive.bg_stroke = Stroke::new(1.0, p.line_strong);
    w.hovered.bg_fill = p.button_hover;
    w.hovered.weak_bg_fill = p.button_hover;
    w.hovered.bg_stroke = Stroke::new(1.0, p.line_strong);
    w.active.bg_fill = p.button_hover;
    w.active.weak_bg_fill = p.button_hover;
    w.active.bg_stroke = Stroke::new(2.0, p.accent);
    w.open.bg_fill = p.button_hover;
    w.open.weak_bg_fill = p.button_hover;
    w.open.bg_stroke = Stroke::new(1.0, p.line_strong);
    v
}

/// The background of the menu, the list and the bars.
pub(crate) fn side_fill(ui: &egui::Ui) -> Color32 {
    palette(ui.visuals().dark_mode).side
}

/// The main button of a screen: one per screen.
pub(crate) fn primary(ui: &egui::Ui, label: &'static str) -> egui::Button<'static> {
    let p = palette(ui.visuals().dark_mode);
    filled(label, p.accent, p.on_accent)
}

/// The button of a step that cannot be undone. Only inside a dialog that asks first.
pub(crate) fn danger(ui: &egui::Ui, label: &'static str) -> egui::Button<'static> {
    let p = palette(ui.visuals().dark_mode);
    filled(label, p.danger, p.on_accent)
}

/// A filled button.
fn filled(label: &'static str, fill: Color32, text: Color32) -> egui::Button<'static> {
    egui::Button::new(egui::RichText::new(label).color(text)).fill(fill)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::widgets::avatar::contrast_ratio;

    #[test]
    fn text_is_readable_in_both_themes() {
        for p in [&LIGHT, &DARK] {
            for (text, behind) in [
                (p.text, p.surface),
                (p.text, p.side),
                (p.text, p.field),
                (p.text, p.button),
                (p.text, p.button_hover),
                (p.muted, p.surface),
                (p.muted, p.side),
                (p.accent, p.accent_weak),
                (p.on_accent, p.accent),
                (p.on_accent, p.danger),
                (p.danger_text, p.surface),
                (p.warn, p.surface),
                (p.warn, p.side),
            ] {
                let ratio = contrast_ratio(text, behind);
                assert!(ratio >= 4.5, "{text:?} on {behind:?}: {ratio}");
            }
            for behind in [p.surface, p.side, p.field] {
                assert!(contrast_ratio(p.line_strong, behind) >= 2.9);
            }
        }
    }
}
