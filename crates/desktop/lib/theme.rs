//! Palette, typography tokens, and cached Iced themes.

use std::sync::OnceLock;

use iced::{Color, Font, Theme};

/// macOS system UI family at medium weight for legible labels and controls.
#[cfg(target_os = "macos")]
pub(crate) const FONT: Font = Font {
    weight: iced::font::Weight::Medium,
    ..Font::with_name(".SF NS")
};
/// Windows system UI family at medium weight, resolved from installed fonts.
#[cfg(target_os = "windows")]
pub(crate) const FONT: Font = Font {
    weight: iced::font::Weight::Medium,
    ..Font::with_name("Segoe UI")
};
/// Bundled interface family, requesting medium weight on other platforms.
#[cfg(not(any(target_os = "macos", target_os = "windows")))]
pub(crate) const FONT: Font = Font {
    weight: iced::font::Weight::Medium,
    ..Font::with_name("Geist")
};
/// Bundled Geist Mono family used for commands and file content.
pub(crate) const MONO_FONT: Font = Font::with_name("Geist Mono");

#[derive(Clone, Copy)]
/// Semantic colors shared by application views and controls.
pub(crate) struct Colors {
    /// Main application background.
    pub bg: Color,
    /// Sidebar background.
    pub side: Color,
    /// Subtle surface fill for controls and console buffers.
    pub soft: Color,
    /// Selected navigation or segmented-control background.
    pub sel: Color,
    /// Section outlines and row dividers.
    pub line: Color,
    /// Primary text and icon color.
    pub ink: Color,
    /// Secondary text and quiet icon color.
    pub muted: Color,
    /// Primary actions, focus, and selection accents.
    pub accent: Color,
    /// Soft accent background for selections.
    pub tint: Color,
    /// Running status and positive capacity indicators.
    pub green: Color,
    /// Capacity notices and paused-status accents.
    pub warning: Color,
}
/// Convert the low 24 bits of `n`, written as `0xRRGGBB`, to an opaque sRGB color.
pub(crate) fn rgb(n: u32) -> Color {
    Color::from_rgb8((n >> 16) as u8, (n >> 8) as u8, n as u8)
}
/// Return the application palette for light or pitch-black dark mode.
pub(crate) fn colors(dark: bool) -> Colors {
    if dark {
        Colors {
            side: rgb(0x000000),
            bg: rgb(0x000000),
            soft: rgb(0x111114),
            line: rgb(0x24242a),
            ink: rgb(0xffffff),
            muted: rgb(0xb3b3b3),
            sel: rgb(0x1c1c22),
            accent: rgb(0xc49dff),
            tint: rgb(0x2a1f3a),
            green: rgb(0x7fd0a6),
            warning: rgb(0xe0b776),
        }
    } else {
        Colors {
            side: rgb(0xf2f1f5),
            bg: rgb(0xffffff),
            soft: rgb(0xf7f6fa),
            line: rgb(0xe6e3ec),
            ink: rgb(0x25222c),
            muted: rgb(0x6e6879),
            sel: rgb(0xe5e3ea),
            accent: rgb(0x6f3fb0),
            tint: rgb(0xede4fc),
            green: rgb(0x2a6f4f),
            warning: rgb(0x8a5912),
        }
    }
}
/// Clone the lazily cached Iced theme for the requested appearance.
pub(crate) fn theme(dark: bool) -> Theme {
    /// Lazily initialized light theme, reused across view updates.
    static LIGHT: OnceLock<Theme> = OnceLock::new();
    /// Lazily initialized dark theme, reused across view updates.
    static DARK: OnceLock<Theme> = OnceLock::new();
    (if dark { &DARK } else { &LIGHT })
        .get_or_init(|| {
            let c = colors(dark);
            Theme::custom(
                "Microsandbox",
                iced::theme::Palette {
                    background: c.bg,
                    text: c.ink,
                    primary: c.accent,
                    success: c.green,
                    danger: rgb(0xc84558),
                    warning: c.warning,
                },
            )
        })
        .clone()
}

/// Scale interface typography independently of window geometry and control spacing.
///
/// Existing 11–13 pixel text roles resolve to 13–15 pixels. Inputs, dropdowns,
/// console text, and labels share this scale so their baselines remain consistent.
pub(crate) fn text_size(base: u32) -> f32 {
    (base as f32 * 1.15).round()
}
