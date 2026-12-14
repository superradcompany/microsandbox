//! Microsandbox desktop application with a local runtime and explicit design preview.

#![warn(missing_docs, clippy::missing_docs_in_private_items)]

mod app;
mod bootstrap;
mod components;
mod dialogs;
mod domain;
mod instance;
mod pages;
mod preview;
mod runtime;
mod shell;
mod theme;

#[cfg(test)]
mod workflow_tests;

//--------------------------------------------------------------------------------------------------
// Re-Exports
//--------------------------------------------------------------------------------------------------

pub use bootstrap::run;
