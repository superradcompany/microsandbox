//! Shared stage progress with measured bars and a moving indicator for unknown totals.

use iced::widget::{Space, column, container, progress_bar, row};
use iced::{Border, Fill, Length};

use super::{View, muted, push};
use crate::app::App;
use crate::theme::Colors;

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl App {
    /// Show progress once, in the active dialog or the window footer.
    pub(crate) fn operation_progress(&self, c: Colors) -> View<'_> {
        let label = self
            .progress
            .as_ref()
            .map(|progress| progress.label.as_str())
            .unwrap_or("Working…");
        let fraction = self
            .progress
            .as_ref()
            .and_then(|progress| progress.fraction);
        let mut heading = row![muted(label, 11, c), push()];
        let bar: View<'_> = if let Some(fraction) = fraction {
            heading = heading.push(muted(format!("{:.0}%", fraction * 100.0), 11, c));
            progress_bar(0.0..=1.0, fraction)
                .girth(3)
                .style(move |_| progress_bar::Style {
                    background: c.line.into(),
                    bar: c.accent.into(),
                    border: Border {
                        radius: 2.0.into(),
                        ..Default::default()
                    },
                })
                .into()
        } else {
            let offset = if self.progress_tick < 40 {
                self.progress_tick
            } else {
                80 - self.progress_tick
            };
            container(row![
                Space::new().width(Length::FillPortion(offset + 1)),
                container(Space::new())
                    .height(3)
                    .width(Length::FillPortion(10))
                    .style(move |_| container::Style {
                        background: Some(c.accent.into()),
                        ..Default::default()
                    }),
                Space::new().width(Length::FillPortion(41 - offset)),
            ])
            .style(move |_| container::Style {
                background: Some(c.line.into()),
                ..Default::default()
            })
            .into()
        };
        column![heading, bar].spacing(6).width(Fill).into()
    }
}
