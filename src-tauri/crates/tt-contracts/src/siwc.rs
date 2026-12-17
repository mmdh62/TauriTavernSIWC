use serde::{Deserialize, Serialize};

/// Non-secret status of the ChatGPT Subscription (Official SIWC) session.
/// Access tokens, refresh tokens, and ID tokens are intentionally excluded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SiwcSessionStatusDto {
    pub authenticated: bool,
    pub has_direct_plan_permission: bool,
    pub needs_consent_prompt: bool,
    pub revocation_in_progress: bool,
    pub last_revocation_note: Option<String>,
    pub expires_at_unix: Option<i64>,
    pub has_refresh_token: bool,
    pub storage_backend: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SiwcClearResultDto {
    pub cleared: bool,
    pub revoked: bool,
    pub revocation_note: Option<String>,
}
