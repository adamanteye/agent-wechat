//! seal session and request data before passing it to PostgreSQL.
use aes_gcm::{
    Aes256Gcm, KeyInit,
    aead::{Aead, AeadCore, OsRng, Payload},
};
use anyhow::{Context, Result, anyhow};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Serialize, de::DeserializeOwned};
use zeroize::Zeroizing;

pub struct Vault(Aes256Gcm);

impl Vault {
    /// all replicas use the same external key. never generate one on startup.
    pub fn new(encoded: &str) -> Result<Self> {
        let key = Zeroizing::new(STANDARD.decode(encoded).context("invalid STATE_KEY")?);
        Ok(Self(
            Aes256Gcm::new_from_slice(&key)
                .map_err(|_| anyhow!("STATE_KEY must encode 32 bytes"))?,
        ))
    }

    /// bind each encrypted record to its resource type and identity.
    pub fn seal(&self, id: &str, value: &impl Serialize) -> Result<Vec<u8>> {
        let plain = Zeroizing::new(serde_json::to_vec(value)?);
        let nonce = Aes256Gcm::generate_nonce(&mut OsRng);
        let payload = Payload { msg: &plain, aad: id.as_bytes() };
        let sealed =
            self.0.encrypt(&nonce, payload).map_err(|_| anyhow!("seal state"))?;
        Ok([nonce.as_slice(), &sealed].concat())
    }

    /// authenticate the record before parsing its protocol state.
    pub fn open<T: DeserializeOwned>(&self, id: &str, record: &[u8]) -> Result<T> {
        let (nonce, msg) = record.split_at_checked(12).context("missing nonce")?;
        let payload = Payload { msg, aad: id.as_bytes() };
        let plain = self
            .0
            .decrypt(nonce.into(), payload)
            .map_err(|_| anyhow!("cannot open state"))?;
        Ok(serde_json::from_slice(&Zeroizing::new(plain))?)
    }
}
