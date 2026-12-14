//! Low-level packet processing and smoltcp integration.

#[cfg(feature = "krun")]
pub mod backend;
#[cfg(feature = "engine")]
pub mod device;
#[cfg(feature = "engine")]
pub mod frames;
#[cfg(feature = "engine")]
pub mod poll;
pub mod shared;
