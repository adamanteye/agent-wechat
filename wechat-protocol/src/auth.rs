//! device and session state, auth replies and validated server redirects.
use super::{business, crypto::Ecdh, mmtls, protobuf as p};
use anyhow::{bail, ensure, Result};
use serde::{Deserialize, Serialize};
use std::fmt;
use zeroize::Zeroize;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceProfile {
    pub device_id: Vec<u8>,
    pub device_type: String,
    pub client_version: i32,
}
impl fmt::Debug for DeviceProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceProfile")
            .field("device_id", &"[redacted]")
            .field("device_type", &self.device_type)
            .field("client_version", &self.client_version)
            .finish()
    }
}
impl DeviceProfile {
    pub fn generate(device_type: String) -> Result<Self> {
        let bytes = crate::crypto::random::<16>()?;
        let id = format!("l{}", hex::encode(bytes)).into_bytes()[..16].to_vec();
        let p = Self {
            device_id: id,
            device_type,
            client_version: -227271398,
        };
        p.validate()?;
        Ok(p)
    }
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.device_id.len() == 16
                && !self.device_type.is_empty()
                && self.device_type.len() <= 1024
                && !self.device_type.contains('\0'),
            "Invalid native device profile"
        );
        ensure!(
            self.client_version == -227271398,
            "Unsupported native client version"
        );
        Ok(())
    }
}
/// Raw accepted auth sections, retained only inside the encrypted account state.
/// The update mask describes native application gates; presence alone does not
/// mean an optional section changed active account credentials.
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthSnapshot {
    pub update_mask: u32,
    pub response: Vec<u8>,
    pub auth: Vec<u8>,
    pub account: Vec<u8>,
    pub network: Vec<u8>,
    pub ax_auth: Vec<u8>,
}
impl fmt::Debug for AuthSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthSnapshot")
            .field("sections", &"[redacted]")
            .finish()
    }
}
impl Drop for AuthSnapshot {
    fn drop(&mut self) {
        self.response.zeroize();
        self.auth.zeroize();
        self.account.zeroize();
        self.network.zeroize();
        self.ax_auth.zeroize();
    }
}
/// Accepted credentials. Serialize only into the service's encrypted state vault.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountState {
    pub schema: u32,
    pub device: DeviceProfile,
    pub uin: u32,
    pub own_username: String,
    pub cookie: Vec<u8>,
    pub session_key: Vec<u8>,
    pub request_key: Vec<u8>,
    pub response_key: Vec<u8>,
    pub auto_auth_key: Vec<u8>,
    pub key_info: Vec<u8>,
    /// Native AuthSect field 9 SKBuffer. This is the official profile password,
    /// distinct from transport keys, and is never part of an HTTP response.
    #[serde(default)]
    pub database_password: Vec<u8>,
    #[serde(default)]
    pub auth_snapshot: AuthSnapshot,
    pub long_host: String,
    pub short_host: String,
}
impl fmt::Debug for AccountState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccountState")
            .field("schema", &self.schema)
            .field("credentials", &"[redacted]")
            .finish()
    }
}
impl Drop for AccountState {
    fn drop(&mut self) {
        self.cookie.zeroize();
        self.session_key.zeroize();
        self.request_key.zeroize();
        self.response_key.zeroize();
        self.auto_auth_key.zeroize();
        self.key_info.zeroize();
        self.database_password.zeroize();
    }
}
impl AccountState {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.schema == 1
                && self.uin != 0
                && !self.own_username.is_empty()
                && self.own_username.len() <= 256
                && !self.own_username.contains('\0'),
            "Invalid native account identity"
        );
        self.device.validate()?;
        mmtls::validate_host(&self.long_host)?;
        mmtls::validate_host(&self.short_host)?;
        ensure!(
            self.cookie.len() <= 15
                && self.session_key.len() == 16
                && ((self.request_key.is_empty() && self.response_key.is_empty())
                    || (self.request_key.len() == 24 && self.response_key.len() == 24))
                && self.auto_auth_key.len() <= 1024 * 1024
                && self.key_info.len() <= 1024 * 1024
                && (self.database_password.is_empty() || self.database_password.len() == 32)
                && [
                    &self.auth_snapshot.response,
                    &self.auth_snapshot.auth,
                    &self.auth_snapshot.account,
                    &self.auth_snapshot.network,
                    &self.auth_snapshot.ax_auth
                ]
                .iter()
                .all(|v| v.len() <= 1024 * 1024),
            "Invalid native account keys"
        );
        Ok(())
    }
}

/// read the host mapping from a signed login redirect.
pub fn redirect(fields: &[p::Field]) -> Result<(String, String)> {
    let network = p::decode(p::data(fields, 5)?)?;
    let hosts = p::decode(p::data(&network, 1)?)?;
    let target = |source: &[u8]| -> Result<String> {
        let mut out = None;
        for f in hosts.iter().filter(|f| f.number == 2) {
            let p::Value::Bytes(raw) = &f.value else {
                bail!("Invalid redirect map");
            };
            let item = p::decode(raw)?;
            if p::data(&item, 1)? == source {
                ensure!(out.is_none(), "Ambiguous redirect");
                let name = std::str::from_utf8(p::data(&item, 2)?)?.to_string();
                mmtls::validate_host(&name)?;
                out = Some(name);
            }
        }
        out.ok_or_else(|| anyhow::anyhow!("Missing redirect mapping"))
    };
    Ok((
        target(b"long.weixin.qq.com")?,
        target(b"short.weixin.qq.com")?,
    ))
}
/// apply a verified initial authentication or renewal reply.
pub fn reduce_auth(
    plain: &[u8],
    previous: Option<&AccountState>,
    inner: &Ecdh,
    device: &DeviceProfile,
    cookie: &[u8],
) -> Result<AccountState> {
    let f = p::decode(plain)?;
    ensure!(p::base_code(&f)? == 0, "Rejected auth response");
    let mask = u32::try_from(p::scalar(&f, 2)?)?;
    for (bit, n) in [(1, 3), (2, 4), (4, 5)] {
        if mask & bit != 0 {
            p::data(&f, n)?;
        }
    }
    let mut state = previous.cloned().unwrap_or_else(|| AccountState {
        schema: 1,
        device: device.clone(),
        uin: 0,
        own_username: String::new(),
        cookie: vec![],
        session_key: vec![],
        request_key: vec![],
        response_key: vec![],
        auto_auth_key: vec![],
        key_info: vec![],
        database_password: vec![],
        auth_snapshot: AuthSnapshot::default(),
        long_host: "long.weixin.qq.com".into(),
        short_host: "short.weixin.qq.com".into(),
    });
    ensure!(
        plain.len() <= 1024 * 1024,
        "Auth response snapshot too large"
    );
    state.auth_snapshot.update_mask = mask;
    state.auth_snapshot.response = plain.to_vec();
    for (number, target) in [
        (3, &mut state.auth_snapshot.auth),
        (4, &mut state.auth_snapshot.account),
        (5, &mut state.auth_snapshot.network),
        (6, &mut state.auth_snapshot.ax_auth),
    ] {
        if let Some(section) = p::optional_data(&f, number)? {
            *target = section.to_vec();
        }
    }
    if let Some(account) = p::optional_data(&f, 4)? {
        let a = p::decode(account)?;
        if let Some(name) = p::optional_data(&a, 1)? {
            let name = std::str::from_utf8(name)?;
            ensure!(
                previous.is_none_or(|s| s.own_username == name),
                "Auth account identity changed"
            );
            state.own_username = name.to_string();
        }
    }
    if mask & 1 != 0 {
        let auth = p::data(&f, 3)?;
        let a = p::decode(auth)?;
        let uin = u32::try_from(p::scalar(&a, 1)?)?;
        ensure!(
            uin != 0 && previous.is_none_or(|s| s.uin == uin),
            "Auth UIN changed"
        );
        let (session, request, response) = business::account_keys(inner, auth)?;
        state.uin = uin;
        state.session_key = session;
        state.request_key = request;
        state.response_key = response;
        state.auto_auth_key = p::optional_data(&a, 4)?
            .map(p::unbuffer)
            .transpose()?
            .unwrap_or_default();
        if let Some(password) = p::optional_data(&a, 9)? {
            let password = p::unbuffer(password)?;
            ensure!(
                password.is_empty() || password.len() == 32,
                "Invalid native database password"
            );
            state.database_password.zeroize();
            state.database_password = password;
        }
        state.key_info = p::optional_data(&a, 10)?
            .map(p::unbuffer)
            .transpose()?
            .unwrap_or_default();
    } else {
        ensure!(previous.is_some(), "Initial auth has no key section");
    }
    ensure!(cookie.len() <= 15, "Invalid auth cookie");
    if !cookie.is_empty() {
        state.cookie = cookie.to_vec();
    }
    state.validate()?;
    Ok(state)
}
