//! Local supervisor protocol shared by native clients and the supervisor process.
//!
//! The `MSBS` preamble selects this protocol before the ordinary framed setup.
//! Every subsequent record uses the common `{v,t,p}` CBOR envelope.

#[macro_use]
mod macros;
mod construction;
mod handshake;
mod isolation;
mod message;
mod snapshot;
mod types;

//--------------------------------------------------------------------------------------------------
// Re-Exports
//--------------------------------------------------------------------------------------------------

pub use construction::*;
pub use handshake::*;
pub use isolation::{HostIsolationProfile, JailLimitRequest};
pub use message::*;
pub use snapshot::*;
pub use types::*;
