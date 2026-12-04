//! Shared database entity definitions and connection helpers for the
//! microsandbox project.
//!
//! Used by both `microsandbox` (host CLI) and `microsandbox-runtime`
//! (in-VM supervisor). They share the same SQLite file, so the connection
//! builder lives here to keep PRAGMAs in one place.

#![warn(missing_docs)]

//--------------------------------------------------------------------------------------------------
// Exports
//--------------------------------------------------------------------------------------------------

pub mod backup;
pub mod catalog;
pub mod compat;
pub mod connection;
#[allow(missing_docs)]
pub mod entity;
pub mod jailed_bindings;
pub mod pool;
pub mod private_storage;
pub mod protected_state;
pub mod reservation;
pub mod retry;

pub use connection::{DbReadConnection, DbWriteConnection};
