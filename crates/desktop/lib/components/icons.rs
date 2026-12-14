//! Embedded icon and brand assets.

use iced::Color;
use iced::widget::svg;

use super::View;
use crate::theme::Colors;

/// Embed assets relative to the package, independent of module depth.
macro_rules! asset {
    ($file:literal) => {
        include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/assets/icons/", $file))
    };
}

/// Render the dot-matrix brand mark, using a monochrome tint for light-mode contrast.
pub(crate) fn brand_mark<'a>(c: Colors) -> View<'a> {
    svg(svg::Handle::from_memory(
        asset!("microsandbox-mark.svg").as_slice(),
    ))
    .width(36)
    .height(36)
    .style(move |_, _| svg::Style {
        color: (c.bg.r > 0.2).then_some(c.ink),
    })
    .into()
}

/// Render an embedded icon in the requested color and logical-pixel size.
///
/// Unknown names fall back to the box icon.
pub(crate) fn icon<'a>(name: &str, color: Color, size: u32) -> View<'a> {
    let bytes: &'static [u8] = match name {
        "download" => asset!("download.svg"),
        "trash-2" => asset!("trash-2.svg"),
        "arrow-left" => asset!("arrow-left.svg"),
        "arrow-up" => asset!("arrow-up.svg"),
        "arrow-right" => asset!("arrow-right.svg"),
        "box" => asset!("box.svg"),
        "camera" => asset!("camera.svg"),
        "check" => asset!("check.svg"),
        "chevron-left" => asset!("chevron-left.svg"),
        "chevron-right" => asset!("chevron-right.svg"),
        "circle-help" => asset!("circle-help.svg"),
        "clock-3" => asset!("clock-3.svg"),
        "code-2" => asset!("code-2.svg"),
        "external-link" => asset!("external-link.svg"),
        "file-plus" => asset!("file-plus.svg"),
        "file-text" => asset!("file-text.svg"),
        "folder-lock" => asset!("folder-lock.svg"),
        "folder-open" => asset!("folder-open.svg"),
        "folder" => asset!("folder.svg"),
        "git-branch" => asset!("git-branch.svg"),
        "globe" => asset!("globe.svg"),
        "hard-drive" => asset!("hard-drive.svg"),
        "key-round" => asset!("key-round.svg"),
        "lock" => asset!("lock.svg"),
        "laptop" => asset!("laptop.svg"),
        "layers" => asset!("layers.svg"),
        "monitor" => asset!("monitor.svg"),
        "menu" => asset!("menu.svg"),
        "moon" => asset!("moon.svg"),
        "package" => asset!("package.svg"),
        "pause" => asset!("pause.svg"),
        "pencil" => asset!("pencil.svg"),
        "play" => asset!("play.svg"),
        "plug" => asset!("plug.svg"),
        "plus" => asset!("plus.svg"),
        "rotate-ccw" => asset!("rotate-ccw.svg"),
        "search" => asset!("search.svg"),
        "settings" => asset!("settings.svg"),
        "settings-2" => asset!("settings-2.svg"),
        "shield-check" => asset!("shield-check.svg"),
        "sliders-horizontal" => asset!("sliders-horizontal.svg"),
        "square-terminal" => asset!("square-terminal.svg"),
        "square" => asset!("square.svg"),
        "sun" => asset!("sun.svg"),
        "terminal" => asset!("terminal.svg"),
        "x" => asset!("x.svg"),
        _ => asset!("box.svg"),
    };
    svg(svg::Handle::from_memory(bytes))
        .width(size)
        .height(size)
        .style(move |_, _| svg::Style { color: Some(color) })
        .into()
}
