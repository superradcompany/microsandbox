//! Native window, bundled fonts, and application startup.

use crate::app::App;
use crate::theme::FONT;

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Configure the native window and embedded fonts, then run the Iced event loop.
pub fn run() -> iced::Result {
    let application = iced::application(App::new, App::update, App::view)
        .title("Microsandbox · Iced preview")
        .theme(App::theme)
        .subscription(App::subscription)
        .window(iced::window::Settings {
            size: iced::Size::new(1120.0, 680.0),
            min_size: Some(iced::Size::new(900.0, 600.0)),
            ..Default::default()
        })
        .settings(iced::Settings {
            default_text_size: iced::Pixels(13.0),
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

    application.run()
}
