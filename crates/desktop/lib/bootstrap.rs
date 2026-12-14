//! Native window, bundled fonts, and application startup.

use std::sync::Arc;

use crate::app::App;
use crate::instance::{Instance, Launch};
use crate::theme::FONT;

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Configure the native window and embedded fonts, then run the Iced event loop.
pub fn run() -> anyhow::Result<()> {
    let Launch::Primary(instance) = Instance::acquire()? else {
        return Ok(());
    };
    // Retain a guard outside App as well, until Iced has destroyed the native window.
    let instance = Arc::new(instance);
    let owner = Arc::clone(&instance);
    let application = iced::application(
        move || {
            let (mut app, task) = App::new();
            app.instance = Some(Arc::clone(&owner));
            (app, task)
        },
        App::update,
        App::view,
    )
    .title("Microsandbox")
    .theme(App::theme)
    .subscription(App::subscription)
    .window(iced::window::Settings {
        size: iced::Size::new(1120.0, 680.0),
        min_size: Some(iced::Size::new(900.0, 600.0)),
        ..Default::default()
    })
    .settings(iced::Settings {
        default_text_size: iced::Pixels(crate::theme::text_size(13)),
        ..Default::default()
    })
    .default_font(FONT)
    .font(
        include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/assets/fonts/Geist-Regular.ttf"
        ))
        .as_slice(),
    )
    .font(
        include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/assets/fonts/Geist-SemiBold.ttf"
        ))
        .as_slice(),
    )
    .font(
        include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/assets/fonts/GeistMono-Regular.ttf"
        ))
        .as_slice(),
    );

    application.run()?;
    drop(instance);
    Ok(())
}
