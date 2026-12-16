use std::fmt;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;
use tt_domain::errors::DomainError;

pub const SIWC_CALLBACK_PATH: &str = "/auth/callback";

/// In-memory secret string that redacts itself in `Debug` output and overwrites
/// its heap bytes before dropping.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretString(String);

impl SecretString {
    pub fn new(value: String) -> Self {
        Self(value)
    }

    pub fn expose(&self) -> &str {
        &self.0
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl Drop for SecretString {
    fn drop(&mut self) {
        // SAFETY: Overwriting owned UTF-8 bytes with 0x00 preserves UTF-8 validity
        // before `clear()` and prevents dead-store elimination.
        let bytes = unsafe { self.0.as_bytes_mut() };
        for byte in bytes {
            unsafe {
                std::ptr::write_volatile(byte, 0);
            }
        }
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
        self.0.clear();
    }
}

/// Owned byte buffer that redacts `Debug` output and volatile-zeros its bytes on drop.
/// Implements `AsRef<[u8]>` so `bytes::Bytes::from_owner` can hand it directly to HTTP
/// clients without duplicating the underlying allocation.
pub struct ZeroizingBytes(Vec<u8>);

impl ZeroizingBytes {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    pub fn with_capacity(capacity: usize) -> Self {
        Self(Vec::with_capacity(capacity))
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }

    pub fn as_mut_vec(&mut self) -> &mut Vec<u8> {
        &mut self.0
    }
}

impl AsRef<[u8]> for ZeroizingBytes {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for ZeroizingBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[REDACTED {} bytes]", self.0.len())
    }
}

impl Drop for ZeroizingBytes {
    fn drop(&mut self) {
        for byte in &mut self.0 {
            unsafe {
                std::ptr::write_volatile(byte, 0);
            }
        }
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
        self.0.clear();
    }
}

#[derive(Clone)]
pub struct SiwcCallbackParams {
    pub code: Option<SecretString>,
    pub state: Option<SecretString>,
    pub client_id: Option<String>,
    pub error: Option<String>,
}

impl fmt::Debug for SiwcCallbackParams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SiwcCallbackParams")
            .field("has_code", &self.code.is_some())
            .field("has_state", &self.state.is_some())
            .field("client_id", &self.client_id)
            .field("has_error", &self.error.is_some())
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiwcDiscoveryDocument {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub revocation_endpoint: String,
    pub jwks_uri: String,
}

#[derive(Debug)]
pub struct SiwcTokenExchangeRequest {
    pub token_endpoint: String,
    pub client_id: String,
    pub code: SecretString,
    pub redirect_uri: String,
    pub code_verifier: SecretString,
    pub resource: String,
}

#[derive(Debug)]
pub struct SiwcTokenRefreshRequest {
    pub token_endpoint: String,
    pub client_id: String,
    pub refresh_token: SecretString,
    pub resource: String,
}

#[derive(Debug)]
pub struct SiwcTokenResponse {
    pub access_token: Option<SecretString>,
    pub refresh_token: Option<SecretString>,
    pub id_token: Option<SecretString>,
    pub token_type: Option<String>,
    pub scope: Option<String>,
    pub expires_in: Option<u64>,
    pub protocol_error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiwcVerifiedIdentity {
    pub sub: String,
    pub email: Option<String>,
}

/// Active SIWC session persisted in OS-protected credential storage (iOS Keychain).
#[derive(Clone)]
pub struct StoredSiwcSession {
    pub client_id: String,
    pub access_token: SecretString,
    pub refresh_token: Option<SecretString>,
    pub granted_scope: Option<String>,
    pub has_direct_plan_permission: bool,
    pub expires_at_unix: Option<i64>,
    pub verified_subject: String,
    pub token_endpoint: String,
    pub revocation_endpoint: String,
}

impl fmt::Debug for StoredSiwcSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredSiwcSession")
            .field("client_id", &self.client_id)
            .field("has_refresh_token", &self.refresh_token.is_some())
            .field(
                "has_direct_plan_permission",
                &self.has_direct_plan_permission,
            )
            .field("expires_at_unix", &self.expires_at_unix)
            .finish()
    }
}

/// Persistent SIWC device registration + optional active session.
/// Stored exclusively in OS-protected credential storage; NEVER written to `secrets.json`,
/// plaintext data_root files, user backups, or logs.
#[derive(Clone)]
pub struct StoredSiwcState {
    pub host_id: String,
    pub issued_client_id: Option<String>,
    pub bound_subject_sub: Option<String>,
    pub needs_consent_prompt: bool,
    pub session: Option<StoredSiwcSession>,
}

impl fmt::Debug for StoredSiwcState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredSiwcState")
            .field("host_id", &self.host_id)
            .field("issued_client_id", &self.issued_client_id)
            .field("has_bound_subject_sub", &self.bound_subject_sub.is_some())
            .field("needs_consent_prompt", &self.needs_consent_prompt)
            .field("has_session", &self.session.is_some())
            .finish()
    }
}

const STORED_SIWC_SCHEMA_VERSION: u32 = 1;

#[derive(Serialize)]
struct StoredSiwcStateWireRef<'a> {
    version: u32,
    host_id: &'a str,
    issued_client_id: Option<&'a str>,
    bound_subject_sub: Option<&'a str>,
    needs_consent_prompt: bool,
    session: Option<StoredSiwcSessionWireRef<'a>>,
}

#[derive(Serialize)]
struct StoredSiwcSessionWireRef<'a> {
    client_id: &'a str,
    access_token: &'a str,
    refresh_token: Option<&'a str>,
    granted_scope: Option<&'a str>,
    has_direct_plan_permission: bool,
    expires_at_unix: Option<i64>,
    verified_subject: &'a str,
    token_endpoint: &'a str,
    revocation_endpoint: &'a str,
}

#[derive(Clone)]
pub struct SiwcAccessLease {
    pub session_epoch: u64,
    pub credential_version: u64,
    pub access_token: SecretString,
}

impl fmt::Debug for SiwcAccessLease {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SiwcAccessLease")
            .field("session_epoch", &self.session_epoch)
            .field("credential_version", &self.credential_version)
            .field("access_token", &"[REDACTED]")
            .finish()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredSiwcStateWireOwned {
    version: u32,
    host_id: String,
    #[serde(default)]
    issued_client_id: Option<String>,
    #[serde(default)]
    bound_subject_sub: Option<String>,
    #[serde(default)]
    needs_consent_prompt: bool,
    #[serde(default)]
    session: Option<StoredSiwcSessionWireOwned>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredSiwcSessionWireOwned {
    client_id: String,
    access_token: String,
    #[serde(default)]
    refresh_token: Option<String>,
    #[serde(default)]
    granted_scope: Option<String>,
    has_direct_plan_permission: bool,
    #[serde(default)]
    expires_at_unix: Option<i64>,
    verified_subject: String,
    token_endpoint: String,
    revocation_endpoint: String,
}

impl StoredSiwcState {
    /// Serializes into a pre-allocated `ZeroizingBytes` buffer suitable for writing to OS Keychain.
    pub fn to_zeroizing_json_bytes(&self) -> Result<ZeroizingBytes, DomainError> {
        let wire = StoredSiwcStateWireRef {
            version: STORED_SIWC_SCHEMA_VERSION,
            host_id: &self.host_id,
            issued_client_id: self.issued_client_id.as_deref(),
            bound_subject_sub: self.bound_subject_sub.as_deref(),
            needs_consent_prompt: self.needs_consent_prompt,
            session: self.session.as_ref().map(|s| StoredSiwcSessionWireRef {
                client_id: &s.client_id,
                access_token: s.access_token.expose(),
                refresh_token: s.refresh_token.as_ref().map(SecretString::expose),
                granted_scope: s.granted_scope.as_deref(),
                has_direct_plan_permission: s.has_direct_plan_permission,
                expires_at_unix: s.expires_at_unix,
                verified_subject: &s.verified_subject,
                token_endpoint: &s.token_endpoint,
                revocation_endpoint: &s.revocation_endpoint,
            }),
        };
        let max_len = 512usize
            .saturating_add(self.host_id.len().saturating_mul(6))
            .saturating_add(
                self.issued_client_id
                    .as_deref()
                    .map_or(0, str::len)
                    .saturating_mul(6),
            )
            .saturating_add(
                self.bound_subject_sub
                    .as_deref()
                    .map_or(0, str::len)
                    .saturating_mul(6),
            )
            .saturating_add(self.session.as_ref().map_or(0, |s| {
                512usize
                    .saturating_add(s.client_id.len().saturating_mul(6))
                    .saturating_add(s.access_token.expose().len().saturating_mul(6))
                    .saturating_add(
                        s.refresh_token
                            .as_ref()
                            .map_or(0, |r| r.expose().len())
                            .saturating_mul(6),
                    )
                    .saturating_add(
                        s.granted_scope
                            .as_deref()
                            .map_or(0, str::len)
                            .saturating_mul(6),
                    )
                    .saturating_add(s.verified_subject.len().saturating_mul(6))
                    .saturating_add(s.token_endpoint.len().saturating_mul(6))
                    .saturating_add(s.revocation_endpoint.len().saturating_mul(6))
            }));
        let mut out = ZeroizingBytes::with_capacity(max_len);
        serde_json::to_writer(out.as_mut_vec(), &wire).map_err(|_| {
            DomainError::InternalError("Failed to serialize SIWC credential record".to_string())
        })?;
        debug_assert!(out.as_slice().len() <= max_len);
        Ok(out)
    }

    /// Deserializes a versioned SIWC credential record from Keychain bytes, failing fast
    /// on schema corruption without echoing secret bytes in error messages.
    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self, DomainError> {
        let owned: StoredSiwcStateWireOwned = serde_json::from_slice(bytes).map_err(|_| {
            DomainError::InvalidData("Stored SIWC credential record is malformed".to_string())
        })?;
        if owned.version != STORED_SIWC_SCHEMA_VERSION {
            return Err(DomainError::InvalidData(format!(
                "Unsupported stored SIWC credential record version: {}",
                owned.version
            )));
        }
        if owned.host_id.trim().is_empty() {
            return Err(DomainError::InvalidData(
                "Stored SIWC credential record is missing host_id".to_string(),
            ));
        }
        if owned
            .issued_client_id
            .as_deref()
            .is_some_and(|v| v.trim().is_empty())
        {
            return Err(DomainError::InvalidData(
                "Stored SIWC credential record has blank issued_client_id".to_string(),
            ));
        }
        if owned
            .bound_subject_sub
            .as_deref()
            .is_some_and(|v| v.trim().is_empty())
        {
            return Err(DomainError::InvalidData(
                "Stored SIWC credential record has blank bound_subject_sub".to_string(),
            ));
        }
        let session = match owned.session {
            Some(s) => {
                if s.access_token.trim().is_empty()
                    || s.client_id.trim().is_empty()
                    || s.token_endpoint.trim().is_empty()
                    || s.revocation_endpoint.trim().is_empty()
                {
                    return Err(DomainError::InvalidData(
                        "Stored SIWC session is missing required credentials or endpoints"
                            .to_string(),
                    ));
                }
                let refresh_token = match s.refresh_token {
                    None => None,
                    Some(t) if t.trim().is_empty() => {
                        return Err(DomainError::InvalidData(
                            "Stored SIWC session contains a blank refresh_token".to_string(),
                        ));
                    }
                    Some(t) => Some(SecretString::new(t)),
                };
                Some(StoredSiwcSession {
                    client_id: s.client_id,
                    access_token: SecretString::new(s.access_token),
                    refresh_token,
                    granted_scope: s.granted_scope,
                    has_direct_plan_permission: s.has_direct_plan_permission,
                    expires_at_unix: s.expires_at_unix,
                    verified_subject: s.verified_subject,
                    token_endpoint: s.token_endpoint,
                    revocation_endpoint: s.revocation_endpoint,
                })
            }
            None => None,
        };
        Ok(Self {
            host_id: owned.host_id,
            issued_client_id: owned.issued_client_id,
            bound_subject_sub: owned.bound_subject_sub,
            needs_consent_prompt: owned.needs_consent_prompt,
            session,
        })
    }
}

#[async_trait]
pub trait SiwcCredentialStore: Send + Sync {
    fn backend_name(&self) -> &'static str;

    async fn load(&self) -> Result<Option<StoredSiwcState>, DomainError>;

    async fn save(&self, state: &StoredSiwcState) -> Result<(), DomainError>;

    async fn clear(&self) -> Result<(), DomainError>;
}

/// Explicit non-persistent in-memory credential store used on non-iOS dev builds and tests.
#[derive(Default)]
pub struct InMemorySiwcCredentialStore {
    slot: Mutex<Option<StoredSiwcState>>,
}

#[async_trait]
impl SiwcCredentialStore for InMemorySiwcCredentialStore {
    fn backend_name(&self) -> &'static str {
        "memory"
    }

    async fn load(&self) -> Result<Option<StoredSiwcState>, DomainError> {
        Ok(self.slot.lock().await.clone())
    }

    async fn save(&self, state: &StoredSiwcState) -> Result<(), DomainError> {
        *self.slot.lock().await = Some(state.clone());
        Ok(())
    }

    async fn clear(&self) -> Result<(), DomainError> {
        *self.slot.lock().await = None;
        Ok(())
    }
}

#[async_trait]
pub trait SiwcAuthGateway: Send + Sync {
    async fn fetch_discovery(&self) -> Result<SiwcDiscoveryDocument, DomainError>;

    async fn exchange_authorization_code(
        &self,
        request: SiwcTokenExchangeRequest,
    ) -> Result<SiwcTokenResponse, DomainError>;

    async fn refresh_access_token(
        &self,
        request: SiwcTokenRefreshRequest,
    ) -> Result<SiwcTokenResponse, DomainError>;

    async fn verify_id_token(
        &self,
        jwks_uri: &str,
        id_token: &SecretString,
        expected_client_id: &str,
        expected_nonce: &str,
    ) -> Result<SiwcVerifiedIdentity, DomainError>;

    async fn revoke_token(
        &self,
        revocation_endpoint: &str,
        client_id: &str,
        token: &SecretString,
        token_type_hint: &str,
    ) -> Result<(), DomainError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stored_siwc_state_round_trips_and_rejects_corrupt_or_unknown_version() {
        let state = StoredSiwcState {
            host_id: "urn:uuid:11111111-2222-3333-4444-555555555555".to_string(),
            issued_client_id: Some("oaiapp_test".to_string()),
            bound_subject_sub: Some("sub-123".to_string()),
            needs_consent_prompt: false,
            session: Some(StoredSiwcSession {
                client_id: "oaiapp_test".to_string(),
                access_token: SecretString::new("at-\"escaped\"\\\nvalue".to_string()),
                refresh_token: Some(SecretString::new("rt-secret".to_string())),
                granted_scope: Some("openid chatgpt.tokens.use.direct offline_access".to_string()),
                has_direct_plan_permission: true,
                expires_at_unix: Some(1_800_000_000),
                verified_subject: "user@example.com".to_string(),
                token_endpoint: "https://auth.openai.com/oauth/token".to_string(),
                revocation_endpoint: "https://auth.openai.com/oauth/revoke".to_string(),
            }),
        };

        let bytes = state
            .to_zeroizing_json_bytes()
            .expect("serialize stored SIWC state");
        let restored = StoredSiwcState::from_json_bytes(bytes.as_slice())
            .expect("deserialize stored SIWC state");

        assert_eq!(restored.host_id, state.host_id);
        assert_eq!(restored.issued_client_id, state.issued_client_id);
        assert_eq!(restored.bound_subject_sub, state.bound_subject_sub);
        let session = restored.session.expect("session restored");
        assert_eq!(session.access_token.expose(), "at-\"escaped\"\\\nvalue");
        assert_eq!(
            session.refresh_token.as_ref().map(SecretString::expose),
            Some("rt-secret")
        );

        assert!(StoredSiwcState::from_json_bytes(b"{bad json").is_err());
        assert!(
            StoredSiwcState::from_json_bytes(
                br#"{"version":999,"host_id":"urn:uuid:1","needs_consent_prompt":false}"#
            )
            .is_err()
        );
        assert!(
            StoredSiwcState::from_json_bytes(
                br#"{"version":1,"host_id":"   ","needs_consent_prompt":false}"#
            )
            .is_err()
        );
    }
}
