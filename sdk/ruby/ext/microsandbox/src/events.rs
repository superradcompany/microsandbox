//! Ruby options and stream for structured sandbox events.

use std::sync::Arc;

use futures::StreamExt;
use magnus::{
    Error, RArray, RClass, RHash, RModule, Ruby, Value, method, prelude::*, scan_args::scan_args,
    typed_data,
};
use microsandbox_core::logs::{EventCategory, EventStream, EventStreamOptions, EventStreamStart};
use tokio::sync::{Mutex, watch};

use super::{
    RubySandbox, RubySandboxBuilder, argument_error, block_without_gvl, keyword, put_builder,
    reject_unknown_keywords, run, string_value,
};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

#[magnus::wrap(class = "Microsandbox::EventStream", free_immediately, size)]
struct RubyEventStream {
    stream: Arc<Mutex<Option<EventStream>>>,
    closed: watch::Sender<bool>,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl RubySandboxBuilder {
    fn record_events(
        ruby: &Ruby,
        this: typed_data::Obj<Self>,
        categories: RArray,
    ) -> Result<(), Error> {
        let categories = parse_categories(ruby, categories)?;
        put_builder(&this, |builder| builder.record_events(categories))
    }
}

impl RubySandbox {
    fn event_stream(
        ruby: &Ruby,
        this: typed_data::Obj<Self>,
        args: &[Value],
    ) -> Result<RubyEventStream, Error> {
        let options = scan_args::<(), (), (), (), RHash, ()>(args)?.keywords;
        reject_unknown_keywords(
            ruby,
            options,
            &["categories", "since", "until", "from_cursor", "follow"],
        )?;
        let categories = categories_option(ruby, options, "categories")?.unwrap_or_default();
        let since = keyword::<String>(options, "since")?;
        let cursor = keyword::<String>(options, "from_cursor")?;
        if since.is_some() && cursor.is_some() {
            return Err(argument_error(
                ruby,
                "since and from_cursor are mutually exclusive",
            ));
        }
        let start =
            if let Some(cursor) = cursor {
                EventStreamStart::From(cursor.parse().map_err(|error| {
                    argument_error(ruby, format!("invalid from_cursor: {error}"))
                })?)
            } else if let Some(since) = since {
                EventStreamStart::Since(since.parse().map_err(|error| {
                    argument_error(ruby, format!("invalid since timestamp: {error}"))
                })?)
            } else {
                EventStreamStart::Beginning
            };
        let until = keyword::<String>(options, "until")?
            .map(|until| {
                until.parse().map_err(|error| {
                    argument_error(ruby, format!("invalid until timestamp: {error}"))
                })
            })
            .transpose()?;
        let follow = keyword::<bool>(options, "follow")?.unwrap_or(false);
        let opts = EventStreamOptions::new(start, until, follow).categories(categories);
        let sandbox = this.inner_clone()?;
        let stream = run(ruby, async move { sandbox.event_stream(&opts).await })?;
        let (closed, _) = watch::channel(false);
        Ok(RubyEventStream {
            stream: Arc::new(Mutex::new(Some(stream))),
            closed,
        })
    }
}

impl RubyEventStream {
    fn next_json(ruby: &Ruby, this: typed_data::Obj<Self>) -> Result<Option<String>, Error> {
        let stream = this.stream.clone();
        let mut closed = this.closed.subscribe();
        let event = run(ruby, async move {
            let mut guard = stream.lock().await;
            let Some(stream) = guard.as_mut() else {
                return Ok(None);
            };
            if *closed.borrow() {
                return Ok(None);
            }
            tokio::select! {
                _ = closed.wait_for(|closed| *closed) => Ok(None),
                item = stream.next() => item.transpose(),
            }
        })?;
        event
            .map(|event| {
                serde_json::to_string(&event)
                    .map_err(|error| Error::new(ruby.exception_runtime_error(), error.to_string()))
            })
            .transpose()
    }

    fn close(ruby: &Ruby, this: typed_data::Obj<Self>) -> Result<(), Error> {
        this.closed.send_replace(true);
        let stream = this.stream.clone();
        block_without_gvl(ruby, async move {
            stream.lock().await.take();
        })
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

pub(super) fn categories_option(
    ruby: &Ruby,
    options: RHash,
    key: &str,
) -> Result<Option<Vec<EventCategory>>, Error> {
    keyword::<RArray>(options, key)?
        .map(|categories| parse_categories(ruby, categories))
        .transpose()
}

fn parse_categories(ruby: &Ruby, categories: RArray) -> Result<Vec<EventCategory>, Error> {
    (0..categories.len())
        .map(|index| {
            let value: Value = categories.entry(index as isize)?;
            let name = string_value(value, "event category")?;
            name.parse::<EventCategory>()
                .map_err(|error| argument_error(ruby, error.to_string()))
        })
        .collect()
}

pub(super) fn register(
    ruby: &Ruby,
    module: RModule,
    sandbox: RClass,
    builder: RClass,
) -> Result<(), Error> {
    sandbox.define_method("event_stream", method!(RubySandbox::event_stream, -1))?;
    builder.define_method(
        "record_events!",
        method!(RubySandboxBuilder::record_events, 1),
    )?;
    let stream = module.define_class("EventStream", ruby.class_object())?;
    stream.define_method("_next_json", method!(RubyEventStream::next_json, 0))?;
    stream.define_method("close", method!(RubyEventStream::close, 0))?;
    Ok(())
}
