//! WeChat wire formats and authenticated protocol state.
//!
//! supply Unix timestamps and feed each incoming record to the handshake
//! and session state machines. the caller owns all I/O and deadlines.
pub mod auth;
pub mod business;
pub mod crypto;
pub mod errors;
pub mod mmtls;
mod notice;
pub mod protobuf;
pub mod wire;

pub use auth::{AccountState, AuthSnapshot, DeviceProfile};
pub use errors::{OpenImServiceError, Service, ServiceRejected};

pub const MAX_MESSAGE_BYTES: usize = 16 * 1024 * 1024;
