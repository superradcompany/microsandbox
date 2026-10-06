//! Microsandbox desktop application and in-memory preview workflows.

#![warn(missing_docs, clippy::missing_docs_in_private_items)]

mod app;
mod bootstrap;
mod components;
mod dialogs;
mod domain;
mod pages;
mod preview;
mod shell;
mod theme;

#[cfg(test)]
mod workflow_tests;

//--------------------------------------------------------------------------------------------------
// Re-Exports
//--------------------------------------------------------------------------------------------------

pub use bootstrap::run;
