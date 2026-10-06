//! Logs page.

use iced::widget::{column, container, scrollable};
use iced::{Border, Fill};

use crate::app::App;
use crate::components::{View, txt};
use crate::theme::{Colors, MONO_FONT};

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl App {
    /// Render illustrative event timestamps and console output in a full-height log buffer.
    pub(crate) fn logs(&self, c: Colors) -> View<'_> {
        let b = self.sandbox();
        let value = b
            .events
            .iter()
            .enumerate()
            .map(|(i, e)| format!("10:{:02}:04  INFO  {e}", 42usize.saturating_sub(i)))
            .collect::<Vec<_>>()
            .join("\n")
            + "\n\n"
            + &b.output.join("\n");
        column![
            container(
                scrollable(txt(value, 12).font(MONO_FONT).line_height(1.9))
                    .width(Fill)
                    .height(Fill)
                    .direction(scrollable::Direction::Vertical(
                        scrollable::Scrollbar::new()
                            .width(5)
                            .scroller_width(5)
                            .spacing(8)
                    ))
            )
            .padding(16)
            .width(Fill)
            .height(Fill)
            .style(move |_| container::Style {
                background: Some(c.soft.into()),
                border: Border {
                    color: c.line,
                    width: if c.bg.r < 0.2 { 0.0 } else { 1.0 },
                    radius: 8.0.into()
                },
                ..Default::default()
            })
        ]
        .height(Fill)
        .into()
    }
}
