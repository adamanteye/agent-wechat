//! wire codecs with optional host clock conveniences.
use super::{AccountState, DeviceProfile};
#[cfg(target_arch = "wasm32")]
use anyhow::bail;
use anyhow::Result;
#[cfg(not(target_arch = "wasm32"))]
use std::time::{SystemTime, UNIX_EPOCH};
pub use wechat_protocol::wire::*;

/// Current Unix timestamp in seconds from `SystemTime::now()`.
///
/// On `wasm32-unknown-unknown`, `SystemTime::now()` panics; use a [`crate::transport::Clock`] instead.
#[cfg(not(target_arch = "wasm32"))]
pub fn unix_time() -> Result<u32> {
    Ok(u32::try_from(
        SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs(),
    )?)
}

#[cfg(target_arch = "wasm32")]
pub fn unix_time() -> Result<u32> {
    bail!("SystemTime::now() is unavailable on wasm32; supply a Clock via ProtocolTransport")
}
pub fn poll_request(profile: &DeviceProfile, identifier: &[u8]) -> Result<Vec<u8>> {
    #[cfg(not(target_arch = "wasm32"))]
    {
        let ms = u64::try_from(SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis())
            .map_err(|_| anyhow::anyhow!("Clock timestamp overflow"))?;
        poll_request_at(profile, identifier, ms)
    }
    #[cfg(target_arch = "wasm32")]
    {
        let _ = (profile, identifier);
        bail!("SystemTime::now() is unavailable on wasm32; use poll_request_at with a Clock")
    }
}

pub fn heartbeat_request(state: &AccountState, cursor: &[u8]) -> Result<Vec<u8>> {
    heartbeat_request_at(state, cursor, unix_time()?)
}
