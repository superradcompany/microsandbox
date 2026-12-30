//! Replay and follow retained events across a local home.

use super::event_replay::EventReplay;
use super::{EventStream, EventStreamOptions, EventStreamStart};
use crate::context::LocalContext;
use crate::{MicrosandboxError, MicrosandboxResult};

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl LocalContext {
    pub(crate) async fn all_event_stream(
        &self,
        options: &EventStreamOptions,
    ) -> MicrosandboxResult<EventStream> {
        if matches!(options.start, EventStreamStart::From(_)) {
            return Err(MicrosandboxError::InvalidConfig(
                "all-sandbox replay requires a beginning or time-based start".into(),
            ));
        }

        let replay = EventReplay::open(self.config().home(), None, None, options).await?;
        Ok(replay.into_stream())
    }
}
