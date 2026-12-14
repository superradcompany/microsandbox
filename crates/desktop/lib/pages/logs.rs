//! Logs page.

use iced::widget::{column, container, scrollable};
use iced::{Border, Fill};

use crate::app::App;
use crate::components::{View, muted, txt};
use crate::theme::{Colors, MONO_FONT};

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl App {
    /// Render retained session history without guest connection controls or an input prompt.
    pub(crate) fn logs(&self, c: Colors) -> View<'_> {
        let b = self.sandbox();
        let value = [b.events.join("\n"), b.output.join("\n")]
            .into_iter()
            .filter(|part| !part.trim().is_empty())
            .collect::<Vec<_>>()
            .join("\n\n");
        if value.is_empty() {
            return container(muted("No logs recorded", 12, c))
                .center_x(Fill)
                .center_y(Fill)
                .into();
        }
        column![
            container(
                scrollable(
                    container(txt(value, 12).font(MONO_FONT).line_height(1.9))
                        .padding(16)
                        .width(Fill)
                )
                .width(Fill)
                .height(Fill)
                .direction(scrollable::Direction::Vertical(
                    scrollable::Scrollbar::new()
                        .width(5)
                        .scroller_width(5)
                        .margin(3)
                ))
            )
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
