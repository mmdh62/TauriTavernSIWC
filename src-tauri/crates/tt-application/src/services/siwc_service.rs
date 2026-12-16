use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::Utc;
use rand::RngExt;
use sha2::{Digest, Sha256};
use tokio::sync::{Mutex, watch};
use tokio_util::sync::CancellationToken;
use tt_contracts::siwc::{SiwcClearResultDto, SiwcSessionStatusDto};
use tt_domain::errors::DomainError;
use tt_ports::siwc::{
    SIWC_CALLBACK_PATH, SecretString, SiwcAccessLease, SiwcAuthGateway, SiwcCallbackParams,
    SiwcCredentialStore, SiwcTokenExchangeRequest, SiwcTokenRefreshRequest, StoredSiwcSession,
    StoredSiwcState,
};
use url::Url;
use uuid::Uuid;

pub const SIWC_DYNAMIC_CLIENT_ID: &str = "dynamic_agent_client";
pub const SIWC_RESOURCE: &str = "https://api.openai.com/v1";
pub const SIWC_DIRECT_PLAN_SCOPE: &str = "chatgpt.tokens.use.direct";
pub const SIWC_SCOPE: &str =
    "openid profile email offline_access resource.invoke chatgpt.tokens.use.direct";
pub const SIWC_AGENT_NAME_HINT: &str = "TauriTavernSIWC";

const PENDING_FLOW_TTL: Duration = Duration::from_secs(300);
/// Proactively refresh access tokens 2 minutes before expiry so active chats never
/// stall mid-turn on a 1-hour ChatGPT subscription token boundary.
const ACCESS_TOKEN_REFRESH_SKEW_SECS: i64 = 120;

const ALLOWED_OAUTH_ERROR_CODES: &[&str] = &[
    "access_denied",
    "invalid_request",
    "unauthorized_client",
    "unsupported_response_type",
    "invalid_scope",
    "server_error",
    "temporarily_unavailable",
    "login_required",
    "consent_required",
    "interaction_required",
];

pub struct SiwcSignInStart {
    pub flow_id: u64,
    pub authorize_url: String,
    pub expected_state: SecretString,
    pub cancel: CancellationToken,
}

struct PendingSiwcFlow {
    flow_id: u64,
    start_epoch: u64,
    state: SecretString,
    nonce: String,
    code_verifier: SecretString,
    redirect_uri: String,
    requested_client_id: String,
    is_dynamic_registration: bool,
    token_endpoint: String,
    revocation_endpoint: String,
    jwks_uri: String,
    created_at: Instant,
}

#[derive(Clone)]
enum RefreshFailure {
    Auth(String),
    RateLimited(String),
    Transient(String),
    InvalidData(String),
    Internal(String),
}

impl RefreshFailure {
    fn from_domain(err: DomainError) -> Self {
        match err {
            DomainError::AuthenticationError(m) => Self::Auth(m),
            DomainError::RateLimited { message } => Self::RateLimited(message),
            DomainError::Transient(m) => Self::Transient(m),
            DomainError::InvalidData(m) => Self::InvalidData(m),
            other => Self::Internal(other.to_string()),
        }
    }

    fn into_domain(self) -> DomainError {
        match self {
            Self::Auth(m) => DomainError::AuthenticationError(m),
            Self::RateLimited(message) => DomainError::RateLimited { message },
            Self::Transient(m) => DomainError::Transient(m),
            Self::InvalidData(m) => DomainError::InvalidData(m),
            Self::Internal(m) => DomainError::InternalError(m),
        }
    }
}

type RefreshWatchRx = watch::Receiver<Option<Result<SiwcAccessLease, RefreshFailure>>>;

struct SiwcMemoryState {
    hydrated: bool,
    host_id: String,
    next_flow_id: u64,
    session_epoch: u64,
    credential_version: u64,
    /// Set when OpenAI has rotated a refresh token in memory but Keychain `save()` failed;
    /// flushed under `mutation_lock` before issuing any further access lease.
    persistence_dirty: bool,
    /// Active detached refresh workers keyed by `(session_epoch, credential_version)`;
    /// entries are never evicted by stale callers and are removed when the worker finishes.
    in_flight_refreshes: HashMap<(u64, u64), RefreshWatchRx>,
    active_flow_id: Option<u64>,
    active_flow_cancel: Option<CancellationToken>,
    issued_client_id: Option<String>,
    bound_subject_sub: Option<String>,
    needs_consent_prompt: bool,
    last_revocation_note: Option<String>,
    pending_flow: Option<PendingSiwcFlow>,
    session: Option<StoredSiwcSession>,
}

struct RevocationInProgressGuard(Arc<AtomicBool>);

impl Drop for RevocationInProgressGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

struct SiwcInner {
    gateway: Arc<dyn SiwcAuthGateway>,
    credential_store: Arc<dyn SiwcCredentialStore>,
    revocation_in_progress: Arc<AtomicBool>,
    /// Single-owner lock serializing ALL Keychain reads/writes, refresh registration,
    /// lease issuance decisions, and durable session commits.
    mutation_lock: Mutex<()>,
    state: Mutex<SiwcMemoryState>,
}

pub struct SiwcService {
    inner: Arc<SiwcInner>,
}

impl SiwcService {
    pub fn new(
        gateway: Arc<dyn SiwcAuthGateway>,
        credential_store: Arc<dyn SiwcCredentialStore>,
    ) -> Self {
        Self {
            inner: Arc::new(SiwcInner {
                gateway,
                credential_store,
                revocation_in_progress: Arc::new(AtomicBool::new(false)),
                mutation_lock: Mutex::new(()),
                state: Mutex::new(SiwcMemoryState {
                    hydrated: false,
                    host_id: format!("urn:uuid:{}", Uuid::new_v4()),
                    next_flow_id: 1,
                    session_epoch: 1,
                    credential_version: 1,
                    persistence_dirty: false,
                    in_flight_refreshes: HashMap::new(),
                    active_flow_id: None,
                    active_flow_cancel: None,
                    issued_client_id: None,
                    bound_subject_sub: None,
                    needs_consent_prompt: false,
                    last_revocation_note: None,
                    pending_flow: None,
                    session: None,
                }),
            }),
        }
    }

    /// Loads persisted SIWC registration & session state from OS-protected storage once.
    /// Fails fast if Keychain cannot be read or decoded so we never silently treat a
    /// locked/corrupt Keychain as signed out and overwrite it.
    async fn ensure_hydrated(&self) -> Result<(), DomainError> {
        {
            let guard = self.inner.state.lock().await;
            if guard.hydrated {
                return Ok(());
            }
        }

        let _mutation_guard = self.inner.mutation_lock.lock().await;
        Self::ensure_hydrated_locked(&self.inner).await
    }

    async fn ensure_hydrated_locked(inner: &SiwcInner) -> Result<(), DomainError> {
        {
            let guard = inner.state.lock().await;
            if guard.hydrated {
                return Ok(());
            }
        }

        let loaded = inner.credential_store.load().await?;
        let mut guard = inner.state.lock().await;
        if !guard.hydrated {
            if let Some(stored) = loaded {
                guard.host_id = stored.host_id;
                guard.issued_client_id = stored.issued_client_id;
                guard.bound_subject_sub = stored.bound_subject_sub;
                guard.needs_consent_prompt = stored.needs_consent_prompt;
                guard.session = stored.session;
            }
            guard.hydrated = true;
        }
        Ok(())
    }

    pub async fn get_status(&self) -> Result<SiwcSessionStatusDto, DomainError> {
        self.ensure_hydrated().await?;
        let guard = self.inner.state.lock().await;
        Ok(status_from_state(
            &guard,
            self.inner.revocation_in_progress.load(Ordering::Acquire),
            self.inner.credential_store.backend_name(),
        ))
    }

    /// Starts a new single-flight SIWC PKCE authorization flow targeting a local
    /// loopback callback URI (`http://127.0.0.1:<port>/auth/callback`).
    ///
    /// When `force_consent` is true and an existing session is missing direct plan permission,
    /// the mutation owner checks eligibility, persists the subject-preserving clear, and
    /// reserves the new consent flow as ONE atomic transition before staging remote revocation
    /// and discovery against that reservation.
    pub async fn begin_sign_in(
        &self,
        redirect_uri: &str,
        force_consent: bool,
    ) -> Result<SiwcSignInStart, DomainError> {
        validate_loopback_redirect_uri(redirect_uri)?;

        let (
            flow_id,
            start_epoch,
            requested_client_id,
            is_dynamic_registration,
            prompt_consent,
            host_id,
            flow_cancel,
            cleared_for_consent_session,
        ) = {
            let _mutation_guard = self.inner.mutation_lock.lock().await;
            Self::ensure_hydrated_locked(&self.inner).await?;

            // Persist the installation identity even if the first authorization is cancelled.
            let registration = {
                let guard = self.inner.state.lock().await;
                guard.issued_client_id.is_none().then(|| StoredSiwcState {
                    host_id: guard.host_id.clone(),
                    issued_client_id: None,
                    bound_subject_sub: None,
                    needs_consent_prompt: guard.needs_consent_prompt,
                    session: None,
                })
            };
            if let Some(snapshot) = registration {
                self.inner.credential_store.save(&snapshot).await?;
            }

            let mut cleared_session: Option<(StoredSiwcSession, RevocationInProgressGuard)> = None;
            {
                let guard = self.inner.state.lock().await;
                if self.inner.revocation_in_progress.load(Ordering::Acquire) {
                    return Err(DomainError::InvalidData(
                        "SIWC session revocation is still in progress; wait for Sign out to finish before signing in again"
                            .to_string(),
                    ));
                }
                if let Some(session) = guard.session.as_ref() {
                    if !(force_consent && !session.has_direct_plan_permission) {
                        return Err(DomainError::InvalidData(
                            "An active ChatGPT Subscription session already exists; sign out first before signing in again"
                                .to_string(),
                        ));
                    }
                    let snapshot = StoredSiwcState {
                        host_id: guard.host_id.clone(),
                        issued_client_id: guard.issued_client_id.clone(),
                        bound_subject_sub: guard.bound_subject_sub.clone(),
                        needs_consent_prompt: true,
                        session: None,
                    };
                    drop(guard);
                    self.inner.credential_store.save(&snapshot).await?;
                    let mut guard = self.inner.state.lock().await;
                    guard.session_epoch = guard.session_epoch.wrapping_add(1);
                    guard.credential_version = guard.credential_version.wrapping_add(1);
                    guard.persistence_dirty = false;
                    guard.needs_consent_prompt = true;
                    if let Some(taken) = guard.session.take() {
                        self.inner
                            .revocation_in_progress
                            .store(true, Ordering::Release);
                        cleared_session = Some((
                            taken,
                            RevocationInProgressGuard(self.inner.revocation_in_progress.clone()),
                        ));
                    }
                }
            }

            let mut guard = self.inner.state.lock().await;
            if let Some(prev_cancel) = guard.active_flow_cancel.take() {
                prev_cancel.cancel();
            }
            let flow_id = guard.next_flow_id;
            guard.next_flow_id = guard.next_flow_id.wrapping_add(1);
            let cancel = CancellationToken::new();
            guard.active_flow_id = Some(flow_id);
            guard.active_flow_cancel = Some(cancel.clone());
            guard.pending_flow = None;

            let (requested_client_id, is_dynamic) = match guard.issued_client_id.clone() {
                Some(issued) => (issued, false),
                None => (SIWC_DYNAMIC_CLIENT_ID.to_string(), true),
            };
            let prompt_consent = force_consent || guard.needs_consent_prompt;
            (
                flow_id,
                guard.session_epoch,
                requested_client_id,
                is_dynamic,
                prompt_consent,
                guard.host_id.clone(),
                cancel,
                cleared_session,
            )
        };

        if let Some((old_session, rev_guard)) = cleared_for_consent_session {
            let revoked = Self::best_effort_revoke_parts(
                &self.inner,
                &old_session.revocation_endpoint,
                &old_session.client_id,
                old_session.refresh_token,
                Some(old_session.access_token),
            )
            .await;
            {
                let mut guard = self.inner.state.lock().await;
                guard.last_revocation_note = match revoked {
                    Some(true) | None => None,
                    Some(false) => Some(
                        "Local credentials cleared; remote revocation at OpenAI could not be confirmed."
                            .to_string(),
                    ),
                };
            }
            drop(rev_guard);
        }

        let discovery = match self.inner.gateway.fetch_discovery().await {
            Ok(doc) => doc,
            Err(error) => {
                self.cancel_pending_sign_in(flow_id).await;
                return Err(error);
            }
        };

        let (code_verifier, code_challenge) = generate_pkce_pair();
        let state_token = generate_random_url_token();
        let nonce = generate_random_url_token();

        let authorize_url = build_authorize_url(
            &discovery.authorization_endpoint,
            &requested_client_id,
            is_dynamic_registration,
            prompt_consent,
            redirect_uri,
            &state_token,
            &nonce,
            &code_challenge,
            &host_id,
        )?;

        let mut guard = self.inner.state.lock().await;
        if guard.session_epoch != start_epoch || guard.active_flow_id != Some(flow_id) {
            return Err(DomainError::InvalidData(
                "Sign in with ChatGPT was cleared or superseded during discovery".to_string(),
            ));
        }

        let expected_state = SecretString::new(state_token);
        guard.pending_flow = Some(PendingSiwcFlow {
            flow_id,
            start_epoch,
            state: expected_state.clone(),
            nonce,
            code_verifier: SecretString::new(code_verifier),
            redirect_uri: redirect_uri.to_string(),
            requested_client_id,
            is_dynamic_registration,
            token_endpoint: discovery.token_endpoint,
            revocation_endpoint: discovery.revocation_endpoint,
            jwks_uri: discovery.jwks_uri,
            created_at: Instant::now(),
        });

        Ok(SiwcSignInStart {
            flow_id,
            authorize_url,
            expected_state,
            cancel: flow_cancel,
        })
    }

    /// Cancels the pending login flow ONLY if it still matches `flow_id`.
    pub async fn cancel_pending_sign_in(&self, flow_id: u64) {
        let mut guard = self.inner.state.lock().await;
        if guard.active_flow_id == Some(flow_id) {
            guard.active_flow_id = None;
            if let Some(cancel) = guard.active_flow_cancel.take() {
                cancel.cancel();
            }
        }
        if guard
            .pending_flow
            .as_ref()
            .is_some_and(|pending| pending.flow_id == flow_id)
        {
            guard.pending_flow = None;
        }
    }

    /// Validates OAuth loopback callback, exchanges authorization code, cryptographically
    /// verifies `id_token` against OpenAI JWKS (`RS256` + `iss`/`aud`/`exp`/`sub`/`nonce`),
    /// persists the session atomically into OS-protected storage under the single mutation
    /// owner lock, and commits in-memory state.
    pub async fn complete_callback(
        &self,
        flow_id: u64,
        params: SiwcCallbackParams,
    ) -> Result<SiwcSessionStatusDto, DomainError> {
        let pending = {
            let mut guard = self.inner.state.lock().await;
            let matches = guard
                .pending_flow
                .as_ref()
                .is_some_and(|flow| flow.flow_id == flow_id);
            if !matches || guard.active_flow_id != Some(flow_id) {
                return Err(DomainError::InvalidData(
                    "No matching pending Sign in with ChatGPT flow exists".to_string(),
                ));
            }
            guard.pending_flow.take().expect("checked above")
        };

        if pending.created_at.elapsed() > PENDING_FLOW_TTL {
            self.clear_active_flow_if_matches(flow_id).await;
            return Err(DomainError::InvalidData(
                "Sign in with ChatGPT authorization flow expired; please try again".to_string(),
            ));
        }

        let callback_state = match params.state.as_ref() {
            Some(state) => state,
            None => {
                self.clear_active_flow_if_matches(flow_id).await;
                return Err(DomainError::InvalidData(
                    "SIWC callback is missing required state parameter".to_string(),
                ));
            }
        };
        if !constant_time_eq(
            callback_state.expose().as_bytes(),
            pending.state.expose().as_bytes(),
        ) {
            self.clear_active_flow_if_matches(flow_id).await;
            return Err(DomainError::InvalidData(
                "SIWC callback state mismatch (possible CSRF or stale browser tab)".to_string(),
            ));
        }

        if let Some(error_code) = params.error.as_deref() {
            self.clear_active_flow_if_matches(flow_id).await;
            let safe_code = sanitize_oauth_error_code(error_code);
            return Err(DomainError::InvalidData(format!(
                "OpenAI SIWC authorization was not granted (error={safe_code})"
            )));
        }

        let code = match params.code.filter(|c| !c.expose().trim().is_empty()) {
            Some(code) => code,
            None => {
                self.clear_active_flow_if_matches(flow_id).await;
                return Err(DomainError::InvalidData(
                    "SIWC callback is missing required authorization code".to_string(),
                ));
            }
        };

        let effective_client_id = match resolve_effective_client_id(
            &pending.requested_client_id,
            pending.is_dynamic_registration,
            params.client_id.as_deref(),
        ) {
            Ok(id) => id,
            Err(error) => {
                self.clear_active_flow_if_matches(flow_id).await;
                return Err(error);
            }
        };

        let token_response = match self
            .inner
            .gateway
            .exchange_authorization_code(SiwcTokenExchangeRequest {
                token_endpoint: pending.token_endpoint.clone(),
                client_id: effective_client_id.clone(),
                code,
                redirect_uri: pending.redirect_uri,
                code_verifier: pending.code_verifier,
                resource: SIWC_RESOURCE.to_string(),
            })
            .await
        {
            Ok(resp) => resp,
            Err(error) => {
                self.clear_active_flow_if_matches(flow_id).await;
                return Err(error);
            }
        };

        if !self
            .is_flow_still_current(flow_id, pending.start_epoch)
            .await
        {
            let revoked = Self::best_effort_revoke_parts(
                &self.inner,
                &pending.revocation_endpoint,
                &effective_client_id,
                token_response.refresh_token,
                token_response.access_token,
            )
            .await;
            return Err(DomainError::InvalidData(format!(
                "Sign in with ChatGPT was cleared or superseded during token exchange ({})",
                revocation_outcome_note(revoked)
            )));
        }

        if let Some(protocol_error) = token_response.protocol_error {
            self.clear_active_flow_if_matches(flow_id).await;
            let revoked = Self::best_effort_revoke_parts(
                &self.inner,
                &pending.revocation_endpoint,
                &effective_client_id,
                token_response.refresh_token,
                token_response.access_token,
            )
            .await;
            return Err(DomainError::InvalidData(format!(
                "{protocol_error} ({})",
                revocation_outcome_note(revoked)
            )));
        }

        let Some(access_token) = token_response.access_token else {
            self.clear_active_flow_if_matches(flow_id).await;
            let revoked = Self::best_effort_revoke_parts(
                &self.inner,
                &pending.revocation_endpoint,
                &effective_client_id,
                token_response.refresh_token,
                None,
            )
            .await;
            return Err(DomainError::InvalidData(format!(
                "OpenAI SIWC token response returned an empty or missing access_token ({})",
                revocation_outcome_note(revoked)
            )));
        };

        if !token_response
            .token_type
            .as_deref()
            .is_some_and(|tt| tt.eq_ignore_ascii_case("bearer"))
        {
            self.clear_active_flow_if_matches(flow_id).await;
            let revoked = Self::best_effort_revoke_parts(
                &self.inner,
                &pending.revocation_endpoint,
                &effective_client_id,
                token_response.refresh_token,
                Some(access_token),
            )
            .await;
            return Err(DomainError::InvalidData(format!(
                "OpenAI SIWC token exchange returned unsupported token_type ({})",
                revocation_outcome_note(revoked)
            )));
        }

        let Some(id_token) = token_response.id_token.as_ref() else {
            self.clear_active_flow_if_matches(flow_id).await;
            let revoked = Self::best_effort_revoke_parts(
                &self.inner,
                &pending.revocation_endpoint,
                &effective_client_id,
                token_response.refresh_token,
                Some(access_token),
            )
            .await;
            return Err(DomainError::InvalidData(format!(
                "OpenAI SIWC token response is missing required id_token ({})",
                revocation_outcome_note(revoked)
            )));
        };

        let identity = match self
            .inner
            .gateway
            .verify_id_token(
                &pending.jwks_uri,
                id_token,
                &effective_client_id,
                &pending.nonce,
            )
            .await
        {
            Ok(identity) => identity,
            Err(error) => {
                self.clear_active_flow_if_matches(flow_id).await;
                let revoked = Self::best_effort_revoke_parts(
                    &self.inner,
                    &pending.revocation_endpoint,
                    &effective_client_id,
                    token_response.refresh_token,
                    Some(access_token),
                )
                .await;
                return Err(DomainError::InvalidData(format!(
                    "{error} ({})",
                    revocation_outcome_note(revoked)
                )));
            }
        };

        let expires_at_unix = token_response
            .expires_in
            .and_then(|secs| i64::try_from(secs).ok())
            .map(|secs| Utc::now().timestamp() + secs);
        let granted_scope = token_response
            .scope
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        let has_direct_plan_permission = granted_scope
            .as_deref()
            .is_some_and(scope_contains_direct_plan_permission);
        let verified_subject = identity.email.unwrap_or_else(|| identity.sub.clone());

        let new_session = StoredSiwcSession {
            client_id: effective_client_id.clone(),
            access_token,
            refresh_token: token_response.refresh_token,
            granted_scope,
            has_direct_plan_permission,
            expires_at_unix,
            verified_subject,
            token_endpoint: pending.token_endpoint,
            revocation_endpoint: pending.revocation_endpoint.clone(),
        };

        // Serialize validation, durable Keychain persistence, and in-memory commit under
        // `mutation_lock` so no stale writer can overwrite a sign-out or newer login.
        let mutation_guard = self.inner.mutation_lock.lock().await;
        let snapshot_to_persist = {
            let mut guard = self.inner.state.lock().await;
            if guard.session_epoch != pending.start_epoch
                || guard.active_flow_id != Some(flow_id)
                || guard.session.is_some()
            {
                drop(guard);
                drop(mutation_guard);
                let revoked = Self::best_effort_revoke_parts(
                    &self.inner,
                    &pending.revocation_endpoint,
                    &effective_client_id,
                    new_session.refresh_token,
                    Some(new_session.access_token),
                )
                .await;
                return Err(DomainError::InvalidData(format!(
                    "Sign in with ChatGPT session was cleared or superseded before completion ({})",
                    revocation_outcome_note(revoked)
                )));
            }

            if let Some(bound_sub) = guard.bound_subject_sub.as_deref()
                && !constant_time_eq(bound_sub.as_bytes(), identity.sub.as_bytes())
            {
                guard.active_flow_id = None;
                guard.active_flow_cancel = None;
                drop(guard);
                drop(mutation_guard);
                let revoked = Self::best_effort_revoke_parts(
                    &self.inner,
                    &pending.revocation_endpoint,
                    &effective_client_id,
                    new_session.refresh_token,
                    Some(new_session.access_token),
                )
                .await;
                return Err(DomainError::InvalidData(format!(
                    "Re-authorized ChatGPT account subject (sub) did not match the bound session identity ({})",
                    revocation_outcome_note(revoked)
                )));
            }

            StoredSiwcState {
                host_id: guard.host_id.clone(),
                issued_client_id: Some(effective_client_id.clone()),
                bound_subject_sub: Some(identity.sub.clone()),
                needs_consent_prompt: !has_direct_plan_permission,
                session: Some(new_session.clone()),
            }
        };

        if let Err(save_err) = self.inner.credential_store.save(&snapshot_to_persist).await {
            self.clear_active_flow_if_matches(flow_id).await;
            drop(mutation_guard);
            let revoked = Self::best_effort_revoke_parts(
                &self.inner,
                &pending.revocation_endpoint,
                &effective_client_id,
                new_session.refresh_token,
                Some(new_session.access_token),
            )
            .await;
            return Err(DomainError::InternalError(format!(
                "Failed to persist SIWC credentials securely: {save_err} ({})",
                revocation_outcome_note(revoked)
            )));
        }

        let mut guard = self.inner.state.lock().await;
        guard.active_flow_id = None;
        guard.active_flow_cancel = None;
        guard.issued_client_id = Some(effective_client_id);
        guard.bound_subject_sub = Some(identity.sub);
        guard.needs_consent_prompt = !has_direct_plan_permission;
        guard.last_revocation_note = None;
        guard.persistence_dirty = false;
        guard.credential_version = guard.credential_version.wrapping_add(1);
        guard.session = Some(new_session);

        Ok(status_from_state(
            &guard,
            self.inner.revocation_in_progress.load(Ordering::Acquire),
            self.inner.credential_store.backend_name(),
        ))
    }

    /// Returns a fresh, verified access lease bound to `(session_epoch, credential_version)`,
    /// flushing any unpersisted rotated token or running a cancellation-safe detached refresh
    /// as one ordered decision under `mutation_lock`.
    pub async fn get_valid_access_lease(&self) -> Result<SiwcAccessLease, DomainError> {
        self.acquire_lease_or_join_refresh(None).await
    }

    /// Convenience wrapper returning only the access token.
    pub async fn get_valid_access_token(&self) -> Result<SecretString, DomainError> {
        self.get_valid_access_lease()
            .await
            .map(|lease| lease.access_token)
    }

    /// Handles a 401 rejection strictly within `rejected.session_epoch`:
    /// - Validates `rejected.session_epoch` under `mutation_lock` BEFORE any storage work
    ///   so a delayed prompt can never flush or retry against a different account.
    /// - Flushes any dirty persistence before issuing a lease.
    /// - Reuses an already-rotated credential within the same epoch without double-refreshing.
    /// - Otherwise joins or spawns a cancellation-safe detached refresh and revalidates epoch
    ///   before delivering the resulting lease.
    pub async fn refresh_for_rejected_lease(
        &self,
        rejected: &SiwcAccessLease,
    ) -> Result<SiwcAccessLease, DomainError> {
        self.acquire_lease_or_join_refresh(Some(rejected)).await
    }

    async fn acquire_lease_or_join_refresh(
        &self,
        rejected: Option<&SiwcAccessLease>,
    ) -> Result<SiwcAccessLease, DomainError> {
        enum LeaseOrWait {
            Ready(SiwcAccessLease),
            Wait(RefreshWatchRx),
        }

        // Run the locked hydration + dirty Keychain flush + refresh registration inside a
        // detached task so cancelling the calling generation future can NEVER drop
        // `mutation_lock` while a physical Keychain `spawn_blocking` write is still in flight.
        let inner = Arc::clone(&self.inner);
        let rejected_owned = rejected.cloned();
        let decision = tokio::spawn(async move {
            let _mutation_guard = inner.mutation_lock.lock().await;
            Self::ensure_hydrated_locked(&inner).await?;

            // Validate rejected epoch FIRST before any Keychain flush or refresh work.
            if let Some(rej) = rejected_owned.as_ref() {
                let guard = inner.state.lock().await;
                if guard.session_epoch != rej.session_epoch {
                    return Err(DomainError::AuthenticationError(
                        "ChatGPT Subscription session changed; please retry your request"
                            .to_string(),
                    ));
                }
            }

            // Flush any previously unpersisted rotated credential under the SAME mutation_lock
            // before issuing any lease so callers never receive an unpersisted rotated token.
            let dirty_snapshot = {
                let guard = inner.state.lock().await;
                if guard.persistence_dirty {
                    Some(StoredSiwcState {
                        host_id: guard.host_id.clone(),
                        issued_client_id: guard.issued_client_id.clone(),
                        bound_subject_sub: guard.bound_subject_sub.clone(),
                        needs_consent_prompt: guard.needs_consent_prompt,
                        session: guard.session.clone(),
                    })
                } else {
                    None
                }
            };
            if let Some(snapshot) = dirty_snapshot {
                inner.credential_store.save(&snapshot).await?;
                inner.state.lock().await.persistence_dirty = false;
            }

            let mut guard = inner.state.lock().await;
            let session = guard.session.as_ref().ok_or_else(|| {
                DomainError::AuthenticationError(
                    "Not signed in to ChatGPT Subscription; sign in first in API Connection settings"
                        .to_string(),
                )
            })?;
            if !session.has_direct_plan_permission {
                return Err(DomainError::AuthenticationError(format!(
                    "ChatGPT Subscription session is missing required '{SIWC_DIRECT_PLAN_SCOPE}' permission; re-authorize with consent"
                )));
            }

            let current_lease = SiwcAccessLease {
                session_epoch: guard.session_epoch,
                credential_version: guard.credential_version,
                access_token: session.access_token.clone(),
            };
            if let Some(rej) = rejected_owned.as_ref() {
                if guard.credential_version > rej.credential_version {
                    return Ok(LeaseOrWait::Ready(current_lease));
                }
            } else if is_access_token_fresh(session.expires_at_unix) {
                return Ok(LeaseOrWait::Ready(current_lease));
            }

            let key = (guard.session_epoch, guard.credential_version);
            let rx = if let Some(existing_rx) = guard.in_flight_refreshes.get(&key) {
                existing_rx.clone()
            } else {
                let (tx, rx) = watch::channel(None);
                guard.in_flight_refreshes.insert(key, rx.clone());
                let worker_inner = Arc::clone(&inner);
                tokio::spawn(async move {
                    let result =
                        Self::execute_detached_refresh(worker_inner.clone(), key.0, key.1)
                            .await
                            .map_err(RefreshFailure::from_domain);
                    let _ = tx.send(Some(result));
                    let mut guard = worker_inner.state.lock().await;
                    guard.in_flight_refreshes.remove(&key);
                });
                rx
            };
            Ok(LeaseOrWait::Wait(rx))
        })
        .await
        .map_err(|_| {
            DomainError::InternalError(
                "ChatGPT Subscription credential coordinator terminated unexpectedly".to_string(),
            )
        })??;

        let lease = match decision {
            LeaseOrWait::Ready(lease) => lease,
            LeaseOrWait::Wait(mut rx) => loop {
                if let Some(result) = rx.borrow().clone() {
                    break result.map_err(RefreshFailure::into_domain)?;
                }
                if rx.changed().await.is_err() {
                    return Err(DomainError::InternalError(
                        "ChatGPT Subscription refresh worker terminated unexpectedly".to_string(),
                    ));
                }
            },
        };

        // Revalidate session epoch and durable persistence on BOTH Ready and Wait paths
        // before delivering a lease so a concurrent sign-out never leaks a superseded token.
        let guard = self.inner.state.lock().await;
        if guard.session_epoch != lease.session_epoch
            || guard.session.is_none()
            || guard.persistence_dirty
        {
            return Err(DomainError::AuthenticationError(
                "ChatGPT Subscription session changed; please retry your request".to_string(),
            ));
        }
        Ok(lease)
    }

    async fn execute_detached_refresh(
        inner: Arc<SiwcInner>,
        expected_epoch: u64,
        expected_version: u64,
    ) -> Result<SiwcAccessLease, DomainError> {
        let current_session = {
            let _mutation_guard = inner.mutation_lock.lock().await;
            let guard = inner.state.lock().await;
            if guard.session_epoch != expected_epoch {
                return Err(DomainError::AuthenticationError(
                    "ChatGPT Subscription session changed; please retry your request".to_string(),
                ));
            }
            let session = guard.session.as_ref().ok_or_else(|| {
                DomainError::AuthenticationError(
                    "Not signed in to ChatGPT Subscription; sign in first".to_string(),
                )
            })?;
            if !session.has_direct_plan_permission {
                return Err(DomainError::AuthenticationError(format!(
                    "ChatGPT Subscription session is missing required '{SIWC_DIRECT_PLAN_SCOPE}' permission; re-authorize with consent"
                )));
            }
            if guard.credential_version > expected_version && !guard.persistence_dirty {
                return Ok(SiwcAccessLease {
                    session_epoch: guard.session_epoch,
                    credential_version: guard.credential_version,
                    access_token: session.access_token.clone(),
                });
            }
            if guard.credential_version != expected_version {
                return Err(DomainError::AuthenticationError(
                    "ChatGPT Subscription credentials changed before refresh; please retry"
                        .to_string(),
                ));
            }
            session.clone()
        };

        let Some(refresh_token) = current_session.refresh_token.clone() else {
            return Err(DomainError::AuthenticationError(
                "ChatGPT Subscription access token expired and no refresh_token is available; please sign in again"
                    .to_string(),
            ));
        };

        let token_response = match inner
            .gateway
            .refresh_access_token(SiwcTokenRefreshRequest {
                token_endpoint: current_session.token_endpoint.clone(),
                client_id: current_session.client_id.clone(),
                refresh_token,
                resource: SIWC_RESOURCE.to_string(),
            })
            .await
        {
            Ok(resp) => resp,
            Err(DomainError::AuthenticationError(msg)) => {
                // Terminal OAuth refresh failure (invalid_grant / token_revoked):
                // wipe the dead session ONLY if BOTH epoch and credential_version still match.
                Self::clear_dead_session_if_matches(&inner, expected_epoch, expected_version)
                    .await?;
                return Err(DomainError::AuthenticationError(format!(
                    "ChatGPT Subscription session expired or was revoked ({msg}); please sign in again"
                )));
            }
            Err(other) => {
                // Transient network / 429 / 5xx failure: preserve existing session & refresh token.
                return Err(other);
            }
        };

        if let Some(protocol_error) = token_response.protocol_error {
            let revoked = Self::best_effort_revoke_parts(
                &inner,
                &current_session.revocation_endpoint,
                &current_session.client_id,
                token_response.refresh_token,
                token_response.access_token,
            )
            .await;
            return Err(DomainError::InvalidData(format!(
                "{protocol_error} ({})",
                revocation_outcome_note(revoked)
            )));
        }

        let Some(new_access_token) = token_response.access_token else {
            let revoked = Self::best_effort_revoke_parts(
                &inner,
                &current_session.revocation_endpoint,
                &current_session.client_id,
                token_response.refresh_token,
                None,
            )
            .await;
            return Err(DomainError::InvalidData(format!(
                "OpenAI SIWC token refresh returned an empty access_token ({})",
                revocation_outcome_note(revoked)
            )));
        };

        if !token_response
            .token_type
            .as_deref()
            .is_some_and(|tt| tt.eq_ignore_ascii_case("bearer"))
        {
            let revoked = Self::best_effort_revoke_parts(
                &inner,
                &current_session.revocation_endpoint,
                &current_session.client_id,
                token_response.refresh_token,
                Some(new_access_token),
            )
            .await;
            return Err(DomainError::InvalidData(format!(
                "OpenAI SIWC token refresh returned unsupported token_type ({})",
                revocation_outcome_note(revoked)
            )));
        }

        let granted_scope = token_response
            .scope
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .or_else(|| current_session.granted_scope.clone());
        let has_direct_plan_permission = granted_scope
            .as_deref()
            .is_some_and(scope_contains_direct_plan_permission);
        let expires_at_unix = token_response
            .expires_in
            .and_then(|secs| i64::try_from(secs).ok())
            .map(|secs| Utc::now().timestamp() + secs);
        let next_refresh_token = token_response
            .refresh_token
            .or(current_session.refresh_token);

        let updated_session = StoredSiwcSession {
            client_id: current_session.client_id.clone(),
            access_token: new_access_token.clone(),
            refresh_token: next_refresh_token,
            granted_scope,
            has_direct_plan_permission,
            expires_at_unix,
            verified_subject: current_session.verified_subject,
            token_endpoint: current_session.token_endpoint,
            revocation_endpoint: current_session.revocation_endpoint.clone(),
        };

        // Serialize BOTH epoch + version verification, in-memory rotation retention, and durable
        // Keychain persistence under `mutation_lock` so no stale refresh can ever commit.
        let mutation_guard = inner.mutation_lock.lock().await;
        let (next_stored_state, next_version) = {
            let mut guard = inner.state.lock().await;
            if guard.session_epoch != expected_epoch
                || guard.credential_version != expected_version
                || guard.session.is_none()
            {
                drop(guard);
                drop(mutation_guard);
                let revoked = Self::best_effort_revoke_parts(
                    &inner,
                    &updated_session.revocation_endpoint,
                    &updated_session.client_id,
                    updated_session.refresh_token,
                    Some(updated_session.access_token),
                )
                .await;
                return Err(DomainError::AuthenticationError(format!(
                    "ChatGPT Subscription session changed during token refresh ({})",
                    revocation_outcome_note(revoked)
                )));
            }

            // Retain the newly rotated credential in memory marked `persistence_dirty = true`
            // while still holding `mutation_lock` so no caller can read it until Keychain `save`
            // finishes, and even a transient Keychain failure never drops the rotated refresh_token.
            guard.credential_version = guard.credential_version.wrapping_add(1);
            guard.needs_consent_prompt = !has_direct_plan_permission;
            guard.persistence_dirty = true;
            guard.session = Some(updated_session.clone());
            let version = guard.credential_version;
            let state = StoredSiwcState {
                host_id: guard.host_id.clone(),
                issued_client_id: Some(current_session.client_id.clone()),
                bound_subject_sub: guard.bound_subject_sub.clone(),
                needs_consent_prompt: !has_direct_plan_permission,
                session: Some(updated_session),
            };
            (state, version)
        };

        if let Err(save_err) = inner.credential_store.save(&next_stored_state).await {
            return Err(DomainError::InternalError(format!(
                "Failed to persist rotated SIWC credentials to Keychain (retained in memory for retry): {save_err}"
            )));
        }

        {
            let mut guard = inner.state.lock().await;
            if guard.session_epoch == expected_epoch && guard.credential_version == next_version {
                guard.persistence_dirty = false;
            }
        }
        drop(mutation_guard);

        if !has_direct_plan_permission {
            return Err(DomainError::AuthenticationError(format!(
                "Refreshed ChatGPT Subscription token no longer includes '{SIWC_DIRECT_PLAN_SCOPE}'; re-authorize with consent"
            )));
        }

        Ok(SiwcAccessLease {
            session_epoch: expected_epoch,
            credential_version: next_version,
            access_token: new_access_token,
        })
    }

    async fn clear_dead_session_if_matches(
        inner: &SiwcInner,
        expected_epoch: u64,
        expected_version: u64,
    ) -> Result<(), DomainError> {
        let _mutation_guard = inner.mutation_lock.lock().await;
        let next_state = {
            let guard = inner.state.lock().await;
            if guard.session_epoch != expected_epoch || guard.credential_version != expected_version
            {
                return Ok(());
            }
            StoredSiwcState {
                host_id: guard.host_id.clone(),
                issued_client_id: None,
                bound_subject_sub: None,
                needs_consent_prompt: guard.needs_consent_prompt,
                session: None,
            }
        };
        inner.credential_store.save(&next_state).await?;
        let mut guard = inner.state.lock().await;
        if guard.session_epoch == expected_epoch && guard.credential_version == expected_version {
            guard.session_epoch = guard.session_epoch.wrapping_add(1);
            guard.credential_version = guard.credential_version.wrapping_add(1);
            guard.persistence_dirty = false;
            guard.session = None;
            guard.bound_subject_sub = None;
            guard.issued_client_id = None;
        }
        Ok(())
    }

    /// Invalidates the current session generation, cancels any in-flight sign-in, wipes
    /// tokens durably from OS Keychain and memory under the single mutation lock (failing
    /// fast on corrupt/unreadable Keychain without overwriting it!), and performs remote
    /// revocation at OpenAI.
    pub async fn sign_out(
        &self,
        preserve_subject_for_consent: bool,
    ) -> Result<SiwcClearResultDto, DomainError> {
        let mutation_guard = self.inner.mutation_lock.lock().await;
        Self::ensure_hydrated_locked(&self.inner).await?;

        let signed_out_snapshot = {
            let guard = self.inner.state.lock().await;
            StoredSiwcState {
                host_id: guard.host_id.clone(),
                issued_client_id: if preserve_subject_for_consent {
                    guard.issued_client_id.clone()
                } else {
                    None
                },
                bound_subject_sub: if preserve_subject_for_consent {
                    guard.bound_subject_sub.clone()
                } else {
                    None
                },
                needs_consent_prompt: preserve_subject_for_consent && guard.needs_consent_prompt,
                session: None,
            }
        };

        // Persist wiped session to Keychain FIRST while holding mutation_lock; fail fast on error
        // so memory and Keychain never diverge and corrupt records are never overwritten.
        self.inner
            .credential_store
            .save(&signed_out_snapshot)
            .await?;

        let (taken, revocation_guard) = {
            let mut guard = self.inner.state.lock().await;
            guard.session_epoch = guard.session_epoch.wrapping_add(1);
            guard.credential_version = guard.credential_version.wrapping_add(1);
            guard.persistence_dirty = false;
            if let Some(flow_cancel) = guard.active_flow_cancel.take() {
                flow_cancel.cancel();
            }
            guard.active_flow_id = None;
            guard.pending_flow = None;
            if !preserve_subject_for_consent {
                guard.bound_subject_sub = None;
                guard.issued_client_id = None;
                guard.needs_consent_prompt = false;
            }
            let taken = guard.session.take();
            let rev_guard = if taken.is_some() {
                self.inner
                    .revocation_in_progress
                    .store(true, Ordering::Release);
                Some(RevocationInProgressGuard(
                    self.inner.revocation_in_progress.clone(),
                ))
            } else {
                None
            };
            (taken, rev_guard)
        };
        drop(mutation_guard);

        let Some(session) = taken else {
            return Ok(SiwcClearResultDto {
                cleared: true,
                revoked: false,
                revocation_note: Some(
                    "No active ChatGPT Subscription session was present.".to_string(),
                ),
            });
        };

        let StoredSiwcSession {
            client_id,
            access_token,
            refresh_token,
            revocation_endpoint,
            ..
        } = session;

        let (token_to_revoke, hint) = match refresh_token {
            Some(refresh) => {
                drop(access_token);
                (refresh, "refresh_token")
            }
            None => (access_token, "access_token"),
        };

        let revoke_res = self
            .inner
            .gateway
            .revoke_token(&revocation_endpoint, &client_id, &token_to_revoke, hint)
            .await;
        drop(token_to_revoke);

        match revoke_res {
            Ok(()) => {
                let mut guard = self.inner.state.lock().await;
                guard.last_revocation_note = None;
                drop(revocation_guard);
                Ok(SiwcClearResultDto {
                    cleared: true,
                    revoked: true,
                    revocation_note: Some(format!(
                        "Revoked {hint} at OpenAI and cleared local Keychain credentials."
                    )),
                })
            }
            Err(_) => {
                let note = "Local credentials cleared; remote revocation at OpenAI could not be confirmed."
                    .to_string();
                let mut guard = self.inner.state.lock().await;
                guard.last_revocation_note = Some(note.clone());
                drop(revocation_guard);
                Ok(SiwcClearResultDto {
                    cleared: true,
                    revoked: false,
                    revocation_note: Some(note),
                })
            }
        }
    }

    async fn is_flow_still_current(&self, flow_id: u64, expected_epoch: u64) -> bool {
        let guard = self.inner.state.lock().await;
        guard.session_epoch == expected_epoch
            && guard.active_flow_id == Some(flow_id)
            && guard.session.is_none()
    }

    async fn clear_active_flow_if_matches(&self, flow_id: u64) {
        let mut guard = self.inner.state.lock().await;
        if guard.active_flow_id == Some(flow_id) {
            guard.active_flow_id = None;
            guard.active_flow_cancel = None;
        }
    }

    async fn best_effort_revoke_parts(
        inner: &SiwcInner,
        revocation_endpoint: &str,
        client_id: &str,
        refresh_token: Option<SecretString>,
        access_token: Option<SecretString>,
    ) -> Option<bool> {
        let (token, hint) = match (refresh_token, access_token) {
            (Some(refresh), maybe_access) => {
                drop(maybe_access);
                (refresh, "refresh_token")
            }
            (None, Some(access)) => (access, "access_token"),
            (None, None) => return None,
        };
        let ok = inner
            .gateway
            .revoke_token(revocation_endpoint, client_id, &token, hint)
            .await
            .is_ok();
        drop(token);
        Some(ok)
    }
}

fn is_access_token_fresh(expires_at_unix: Option<i64>) -> bool {
    match expires_at_unix {
        Some(exp) => Utc::now().timestamp() + ACCESS_TOKEN_REFRESH_SKEW_SECS < exp,
        None => true,
    }
}

fn revocation_outcome_note(revoked: Option<bool>) -> &'static str {
    match revoked {
        Some(true) => "issued token revoked at OpenAI",
        Some(false) => "remote revocation unconfirmed; revoke in ChatGPT settings if needed",
        None => "no recoverable token was present to revoke",
    }
}

fn status_from_state(
    state: &SiwcMemoryState,
    revocation_in_progress: bool,
    storage_backend: &str,
) -> SiwcSessionStatusDto {
    match state.session.as_ref() {
        Some(session) => SiwcSessionStatusDto {
            authenticated: true,
            has_direct_plan_permission: session.has_direct_plan_permission,
            needs_consent_prompt: state.needs_consent_prompt,
            revocation_in_progress,
            last_revocation_note: state.last_revocation_note.clone(),
            expires_at_unix: session.expires_at_unix,
            has_refresh_token: session.refresh_token.is_some(),
            storage_backend: storage_backend.to_string(),
        },
        None => SiwcSessionStatusDto {
            authenticated: false,
            has_direct_plan_permission: false,
            needs_consent_prompt: state.needs_consent_prompt,
            revocation_in_progress,
            last_revocation_note: state.last_revocation_note.clone(),
            expires_at_unix: None,
            has_refresh_token: false,
            storage_backend: storage_backend.to_string(),
        },
    }
}

fn scope_contains_direct_plan_permission(scope: &str) -> bool {
    scope
        .split_whitespace()
        .any(|token| token == SIWC_DIRECT_PLAN_SCOPE)
}

fn sanitize_oauth_error_code(raw: &str) -> &'static str {
    let trimmed = raw.trim();
    ALLOWED_OAUTH_ERROR_CODES
        .iter()
        .copied()
        .find(|allowed| *allowed == trimmed)
        .unwrap_or("unknown_oauth_error")
}

fn validate_loopback_redirect_uri(raw: &str) -> Result<(), DomainError> {
    let parsed = Url::parse(raw).map_err(|_| {
        DomainError::InvalidData("Invalid loopback redirect_uri for SIWC".to_string())
    })?;
    if parsed.scheme() != "http"
        || parsed.host_str() != Some("127.0.0.1")
        || parsed.port().is_none()
        || parsed.path() != SIWC_CALLBACK_PATH
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err(DomainError::InvalidData(format!(
            "SIWC redirect_uri must be http://127.0.0.1:<port>{SIWC_CALLBACK_PATH}"
        )));
    }
    Ok(())
}

fn is_valid_issued_client_id(candidate: &str) -> bool {
    let Some(suffix) = candidate.strip_prefix("oaiapp_") else {
        return false;
    };
    (4..=120).contains(&suffix.len())
        && suffix
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

fn resolve_effective_client_id(
    requested_client_id: &str,
    is_dynamic_registration: bool,
    callback_client_id: Option<&str>,
) -> Result<String, DomainError> {
    if is_dynamic_registration {
        let Some(issued) = callback_client_id else {
            return Err(DomainError::InvalidData(
                "OpenAI dynamic registration callback did not return an issued oaiapp_ client_id"
                    .to_string(),
            ));
        };
        if !is_valid_issued_client_id(issued) {
            return Err(DomainError::InvalidData(
                "OpenAI dynamic registration callback returned an invalid client_id format"
                    .to_string(),
            ));
        }
        return Ok(issued.to_string());
    }

    // Re-authorization: accept ONLY absent parameter or exact byte-for-byte match.
    match callback_client_id {
        None => Ok(requested_client_id.to_string()),
        Some(returned_id) if returned_id == requested_client_id => {
            Ok(requested_client_id.to_string())
        }
        Some(_) => Err(DomainError::InvalidData(
            "OpenAI re-authorization callback returned a mismatched client_id".to_string(),
        )),
    }
}

fn generate_random_url_token() -> String {
    let mut bytes = [0u8; 32];
    rand::rng().fill(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

pub(crate) fn generate_pkce_pair() -> (String, String) {
    let verifier = generate_random_url_token();
    let digest = Sha256::digest(verifier.as_bytes());
    let challenge = URL_SAFE_NO_PAD.encode(digest);
    (verifier, challenge)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_authorize_url(
    authorization_endpoint: &str,
    client_id: &str,
    is_dynamic_registration: bool,
    prompt_consent: bool,
    redirect_uri: &str,
    state: &str,
    nonce: &str,
    code_challenge: &str,
    host_id: &str,
) -> Result<String, DomainError> {
    let mut url = Url::parse(authorization_endpoint).map_err(|_| {
        DomainError::InvalidData("Invalid SIWC authorization_endpoint URL".to_string())
    })?;
    {
        let mut pairs = url.query_pairs_mut();
        pairs.append_pair("response_type", "code");
        pairs.append_pair("client_id", client_id);
        pairs.append_pair("redirect_uri", redirect_uri);
        pairs.append_pair("scope", SIWC_SCOPE);
        pairs.append_pair("resource", SIWC_RESOURCE);
        pairs.append_pair("state", state);
        pairs.append_pair("nonce", nonce);
        pairs.append_pair("code_challenge", code_challenge);
        pairs.append_pair("code_challenge_method", "S256");
        pairs.append_pair("ext_agent_host_id", host_id);
        if is_dynamic_registration {
            pairs.append_pair("agent_name_hint", SIWC_AGENT_NAME_HINT);
        }
        if prompt_consent {
            pairs.append_pair("prompt", "consent");
        }
    }
    Ok(url.to_string())
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&a, &b) in left.iter().zip(right.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use std::sync::atomic::AtomicUsize;
    use tokio::sync::Notify;
    use tt_ports::siwc::{
        InMemorySiwcCredentialStore, SiwcDiscoveryDocument, SiwcTokenResponse, SiwcVerifiedIdentity,
    };

    struct FakeSiwcGateway {
        revoke_calls: AtomicUsize,
        revoke_should_fail: AtomicBool,
        revoke_entered: Option<Arc<Notify>>,
        revoke_release: Option<Arc<Notify>>,
        refresh_calls: AtomicUsize,
        refresh_entered: Option<Arc<Notify>>,
        refresh_release: Option<Arc<Notify>>,
        refresh_mode: Mutex<RefreshMode>,
        jwks_calls: AtomicUsize,
        token_type: Mutex<Option<String>>,
        include_access_token: AtomicBool,
        protocol_error: Mutex<Option<String>>,
        expires_in: Mutex<Option<u64>>,
        verified_sub: Mutex<String>,
        granted_scope: Mutex<Option<String>>,
        include_id_token: AtomicBool,
        exchange_entered: Option<Arc<Notify>>,
        exchange_release: Option<Arc<Notify>>,
    }

    #[derive(Clone, Copy)]
    enum RefreshMode {
        Rotate,
        TerminalAuthError,
        TransientError,
    }

    impl FakeSiwcGateway {
        fn new() -> Self {
            Self {
                revoke_calls: AtomicUsize::new(0),
                revoke_should_fail: AtomicBool::new(false),
                revoke_entered: None,
                revoke_release: None,
                refresh_calls: AtomicUsize::new(0),
                refresh_entered: None,
                refresh_release: None,
                refresh_mode: Mutex::new(RefreshMode::Rotate),
                jwks_calls: AtomicUsize::new(0),
                token_type: Mutex::new(Some("Bearer".to_string())),
                include_access_token: AtomicBool::new(true),
                protocol_error: Mutex::new(None),
                expires_in: Mutex::new(Some(3600)),
                verified_sub: Mutex::new("user_verified_sub".to_string()),
                granted_scope: Mutex::new(Some(SIWC_SCOPE.to_string())),
                include_id_token: AtomicBool::new(true),
                exchange_entered: None,
                exchange_release: None,
            }
        }
    }

    #[async_trait]
    impl SiwcAuthGateway for FakeSiwcGateway {
        async fn fetch_discovery(&self) -> Result<SiwcDiscoveryDocument, DomainError> {
            Ok(SiwcDiscoveryDocument {
                issuer: "https://auth.openai.com".to_string(),
                authorization_endpoint: "https://auth.openai.com/api/accounts/authorize"
                    .to_string(),
                token_endpoint: "https://auth.openai.com/api/accounts/oauth/token".to_string(),
                revocation_endpoint: "https://auth.openai.com/api/accounts/oauth/revoke"
                    .to_string(),
                jwks_uri: "https://auth.openai.com/.well-known/jwks.json".to_string(),
            })
        }

        async fn exchange_authorization_code(
            &self,
            _request: SiwcTokenExchangeRequest,
        ) -> Result<SiwcTokenResponse, DomainError> {
            if let Some(entered) = &self.exchange_entered {
                entered.notify_one();
            }
            if let Some(release) = &self.exchange_release {
                release.notified().await;
            }
            Ok(SiwcTokenResponse {
                access_token: self
                    .include_access_token
                    .load(Ordering::SeqCst)
                    .then(|| SecretString::new("tok_access_initial".to_string())),
                refresh_token: Some(SecretString::new("tok_refresh_initial".to_string())),
                id_token: self
                    .include_id_token
                    .load(Ordering::SeqCst)
                    .then(|| SecretString::new("header.payload.sig".to_string())),
                token_type: self.token_type.lock().await.clone(),
                scope: self.granted_scope.lock().await.clone(),
                expires_in: *self.expires_in.lock().await,
                protocol_error: self.protocol_error.lock().await.clone(),
            })
        }

        async fn refresh_access_token(
            &self,
            _request: SiwcTokenRefreshRequest,
        ) -> Result<SiwcTokenResponse, DomainError> {
            let n = self.refresh_calls.fetch_add(1, Ordering::SeqCst) + 1;
            if let Some(entered) = &self.refresh_entered {
                entered.notify_one();
            }
            if let Some(release) = &self.refresh_release {
                release.notified().await;
            }
            match *self.refresh_mode.lock().await {
                RefreshMode::Rotate => Ok(SiwcTokenResponse {
                    access_token: Some(SecretString::new(format!("tok_access_refreshed_{n}"))),
                    refresh_token: Some(SecretString::new(format!("tok_refresh_rotated_{n}"))),
                    id_token: None,
                    token_type: Some("Bearer".to_string()),
                    scope: Some(SIWC_SCOPE.to_string()),
                    expires_in: Some(3600),
                    protocol_error: None,
                }),
                RefreshMode::TerminalAuthError => Err(DomainError::AuthenticationError(
                    "OpenAI SIWC token refresh failed (HTTP 400, code=invalid_grant)".to_string(),
                )),
                RefreshMode::TransientError => Err(DomainError::transient(
                    "OpenAI SIWC token refresh failed (HTTP 503, code=service_unavailable)"
                        .to_string(),
                )),
            }
        }

        async fn verify_id_token(
            &self,
            _jwks_uri: &str,
            _id_token: &SecretString,
            _expected_client_id: &str,
            _expected_nonce: &str,
        ) -> Result<SiwcVerifiedIdentity, DomainError> {
            self.jwks_calls.fetch_add(1, Ordering::SeqCst);
            Ok(SiwcVerifiedIdentity {
                sub: self.verified_sub.lock().await.clone(),
                email: Some("sub@example.com".to_string()),
            })
        }

        async fn revoke_token(
            &self,
            _revocation_endpoint: &str,
            _client_id: &str,
            _token: &SecretString,
            _token_type_hint: &str,
        ) -> Result<(), DomainError> {
            self.revoke_calls.fetch_add(1, Ordering::SeqCst);
            if let Some(entered) = &self.revoke_entered {
                entered.notify_one();
            }
            if let Some(release) = &self.revoke_release {
                release.notified().await;
            }
            if self.revoke_should_fail.load(Ordering::SeqCst) {
                return Err(DomainError::InternalError("revoke failed".to_string()));
            }
            Ok(())
        }
    }

    #[tokio::test]
    async fn cancelled_registration_keeps_host_across_restart() {
        let store = Arc::new(InMemorySiwcCredentialStore::default());
        let gateway = Arc::new(FakeSiwcGateway::new());
        let mut hosts = Vec::new();
        for _ in 0..2 {
            let service = SiwcService::new(gateway.clone(), store.clone());
            let flow = service
                .begin_sign_in("http://127.0.0.1:43210/auth/callback", false)
                .await
                .unwrap();
            let url = Url::parse(&flow.authorize_url).unwrap();
            hosts.push(
                url.query_pairs()
                    .find(|(k, _)| k == "ext_agent_host_id")
                    .unwrap()
                    .1
                    .into_owned(),
            );
            service.cancel_pending_sign_in(flow.flow_id).await;
        }
        assert_eq!(hosts[0], hosts[1]);
    }

    #[tokio::test]
    async fn siwc_persists_across_restart_and_serializes_concurrent_refresh_with_rotation() {
        let store = Arc::new(InMemorySiwcCredentialStore::default());
        let entered = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let mut gw = FakeSiwcGateway::new();
        // Force immediate expiry skew so get_valid_access_token triggers refresh.
        *gw.expires_in.lock().await = Some(60);
        gw.refresh_entered = Some(entered.clone());
        gw.refresh_release = Some(release.clone());
        let gateway = Arc::new(gw);

        let service1 = SiwcService::new(gateway.clone(), store.clone());
        let start = service1
            .begin_sign_in("http://127.0.0.1:43210/auth/callback", false)
            .await
            .expect("start");
        let status1 = service1
            .complete_callback(
                start.flow_id,
                SiwcCallbackParams {
                    code: Some(SecretString::new("code_1".to_string())),
                    state: Some(start.expected_state),
                    client_id: Some("oaiapp_valid123".to_string()),
                    error: None,
                },
            )
            .await
            .expect("complete");
        assert!(status1.authenticated);

        // Simulate app restart with a brand-new SiwcService sharing the same Keychain store.
        let service2 = Arc::new(SiwcService::new(gateway.clone(), store.clone()));
        let hydrated = service2.get_status().await.expect("hydrate");
        assert!(hydrated.authenticated);

        // Fire two concurrent token requests against the expiring session; only ONE refresh may run!
        let s_a = service2.clone();
        let s_b = service2.clone();
        let task_a = tokio::spawn(async move { s_a.get_valid_access_token().await });
        entered.notified().await;
        let task_b = tokio::spawn(async move { s_b.get_valid_access_token().await });
        tokio::task::yield_now().await;
        release.notify_one();

        let tok_a = task_a.await.expect("join a").expect("tok a");
        let tok_b = task_b.await.expect("join b").expect("tok b");
        assert_eq!(tok_a.expose(), "tok_access_refreshed_1");
        assert_eq!(tok_b.expose(), "tok_access_refreshed_1");
        assert_eq!(
            gateway.refresh_calls.load(Ordering::SeqCst),
            1,
            "concurrent callers must serialize into a single refresh"
        );

        // Rotated refresh_token must be atomically persisted in the credential store.
        let stored = store.load().await.expect("load").expect("present");
        assert_eq!(
            stored
                .session
                .as_ref()
                .and_then(|s| s.refresh_token.as_ref())
                .map(SecretString::expose),
            Some("tok_refresh_rotated_1")
        );
    }

    #[tokio::test]
    async fn transient_refresh_error_keeps_session_while_terminal_error_clears_it() {
        let store = Arc::new(InMemorySiwcCredentialStore::default());
        let gateway = Arc::new(FakeSiwcGateway::new());
        *gateway.expires_in.lock().await = Some(30);
        *gateway.refresh_mode.lock().await = RefreshMode::TransientError;

        let service = SiwcService::new(gateway.clone(), store.clone());
        let start = service
            .begin_sign_in("http://127.0.0.1:43211/auth/callback", false)
            .await
            .expect("start");
        service
            .complete_callback(
                start.flow_id,
                SiwcCallbackParams {
                    code: Some(SecretString::new("code_t".to_string())),
                    state: Some(start.expected_state),
                    client_id: Some("oaiapp_valid123".to_string()),
                    error: None,
                },
            )
            .await
            .expect("complete");

        // Transient 503 preserves session and refresh_token for retry
        assert!(service.get_valid_access_token().await.is_err());
        assert!(service.get_status().await.expect("status").authenticated);

        // Terminal invalid_grant wipes dead session from memory and Keychain and releases the old client binding
        *gateway.refresh_mode.lock().await = RefreshMode::TerminalAuthError;
        assert!(service.get_valid_access_token().await.is_err());
        let status = service.get_status().await.expect("status");
        assert!(!status.authenticated);
        assert!(
            store
                .load()
                .await
                .unwrap()
                .unwrap()
                .issued_client_id
                .is_none()
        );
        assert!(store.load().await.unwrap().unwrap().session.is_none());
    }

    #[tokio::test]
    async fn consent_recovery_preserves_sub_binding_and_sends_prompt_consent() {
        let store = Arc::new(InMemorySiwcCredentialStore::default());
        let gateway = Arc::new(FakeSiwcGateway::new());
        *gateway.granted_scope.lock().await =
            Some("openid profile email offline_access".to_string());
        let service = SiwcService::new(gateway.clone(), store);

        let start = service
            .begin_sign_in("http://127.0.0.1:43212/auth/callback", false)
            .await
            .expect("start");
        let status = service
            .complete_callback(
                start.flow_id,
                SiwcCallbackParams {
                    code: Some(SecretString::new("code_noconsent".to_string())),
                    state: Some(start.expected_state),
                    client_id: Some("oaiapp_valid123".to_string()),
                    error: None,
                },
            )
            .await
            .expect("complete");
        assert!(status.authenticated);
        assert!(!status.has_direct_plan_permission);
        assert!(status.needs_consent_prompt);

        let _ = service.sign_out(true).await.expect("sign out");

        let recover = service
            .begin_sign_in("http://127.0.0.1:43213/auth/callback", false)
            .await
            .expect("recover");
        let query: std::collections::HashMap<String, String> = Url::parse(&recover.authorize_url)
            .unwrap()
            .query_pairs()
            .into_owned()
            .collect();
        assert_eq!(query.get("prompt").map(String::as_str), Some("consent"));
        assert_eq!(
            query.get("client_id").map(String::as_str),
            Some("oaiapp_valid123")
        );
        assert!(!query.contains_key("agent_name_hint"));

        // Different account sub must be rejected when consent recovery preserved subject binding
        *gateway.verified_sub.lock().await = "different_sub".to_string();
        let err = service
            .complete_callback(
                recover.flow_id,
                SiwcCallbackParams {
                    code: Some(SecretString::new("code_wrong_sub".to_string())),
                    state: Some(recover.expected_state),
                    client_id: Some("oaiapp_valid123".to_string()),
                    error: None,
                },
            )
            .await
            .expect_err("wrong sub must fail");
        assert!(err.to_string().contains("subject (sub)"));
        assert_eq!(gateway.revoke_calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn sign_out_blocks_overlap_and_surfaces_failed_revocation_note() {
        let store = Arc::new(InMemorySiwcCredentialStore::default());
        let rev_entered = Arc::new(Notify::new());
        let rev_release = Arc::new(Notify::new());
        let mut gw = FakeSiwcGateway::new();
        gw.revoke_entered = Some(rev_entered.clone());
        gw.revoke_release = Some(rev_release.clone());
        gw.revoke_should_fail.store(true, Ordering::SeqCst);
        let gateway = Arc::new(gw);
        let service = Arc::new(SiwcService::new(gateway, store));

        let start = service
            .begin_sign_in("http://127.0.0.1:43214/auth/callback", false)
            .await
            .expect("start");
        service
            .complete_callback(
                start.flow_id,
                SiwcCallbackParams {
                    code: Some(SecretString::new("code_so".to_string())),
                    state: Some(start.expected_state),
                    client_id: Some("oaiapp_valid123".to_string()),
                    error: None,
                },
            )
            .await
            .expect("complete");

        let svc_bg = service.clone();
        let sign_out_handle = tokio::spawn(async move { svc_bg.sign_out(false).await });
        rev_entered.notified().await;

        assert!(
            service
                .get_status()
                .await
                .expect("status")
                .revocation_in_progress
        );
        let blocked = match service
            .begin_sign_in("http://127.0.0.1:43215/auth/callback", false)
            .await
        {
            Ok(_) => panic!("begin_sign_in must fail during revocation"),
            Err(err) => err,
        };
        assert!(
            blocked
                .to_string()
                .contains("revocation is still in progress")
        );

        rev_release.notify_one();
        let cleared = sign_out_handle
            .await
            .expect("join")
            .expect("sign out result");
        assert!(cleared.cleared);
        assert!(!cleared.revoked);

        let status = service.get_status().await.expect("status");
        assert!(!status.revocation_in_progress);
        assert!(
            status
                .last_revocation_note
                .as_deref()
                .is_some_and(|n| n.contains("could not be confirmed"))
        );
    }

    struct FailingLoadStore {
        save_calls: Arc<AtomicUsize>,
    }

    #[async_trait::async_trait]
    impl SiwcCredentialStore for FailingLoadStore {
        fn backend_name(&self) -> &'static str {
            "failing_test"
        }

        async fn load(&self) -> Result<Option<StoredSiwcState>, DomainError> {
            Err(DomainError::InvalidData(
                "corrupt keychain item".to_string(),
            ))
        }

        async fn save(&self, _state: &StoredSiwcState) -> Result<(), DomainError> {
            self.save_calls.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }

        async fn clear(&self) -> Result<(), DomainError> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn sign_out_fails_fast_on_corrupt_store_without_overwriting() {
        let save_calls = Arc::new(AtomicUsize::new(0));
        let store = Arc::new(FailingLoadStore {
            save_calls: save_calls.clone(),
        });
        let gateway = Arc::new(FakeSiwcGateway::new());
        let service = SiwcService::new(gateway, store);

        let err = service
            .sign_out(false)
            .await
            .expect_err("corrupt store must fail fast on sign_out");
        assert!(err.to_string().contains("corrupt keychain"));
        assert_eq!(
            save_calls.load(Ordering::SeqCst),
            0,
            "sign_out must never overwrite an unreadable Keychain record"
        );
    }

    #[tokio::test]
    async fn detached_refresh_persists_rotation_even_when_caller_is_cancelled_and_rejects_cross_account_retry()
     {
        let store = Arc::new(InMemorySiwcCredentialStore::default());
        let refresh_entered = Arc::new(Notify::new());
        let refresh_release = Arc::new(Notify::new());
        let mut gw = FakeSiwcGateway::new();
        gw.refresh_entered = Some(refresh_entered.clone());
        gw.refresh_release = Some(refresh_release.clone());
        let gateway = Arc::new(gw);
        *gateway.expires_in.lock().await = Some(30); // within refresh skew

        let service = Arc::new(SiwcService::new(gateway.clone(), store.clone()));
        let start = service
            .begin_sign_in("http://127.0.0.1:43216/auth/callback", false)
            .await
            .expect("start");
        service
            .complete_callback(
                start.flow_id,
                SiwcCallbackParams {
                    code: Some(SecretString::new("code_cancel".to_string())),
                    state: Some(start.expected_state),
                    client_id: Some("oaiapp_valid123".to_string()),
                    error: None,
                },
            )
            .await
            .expect("complete");

        // Start a refresh and immediately cancel/drop the calling task mid-flight.
        let svc_c = service.clone();
        let caller = tokio::spawn(async move { svc_c.get_valid_access_lease().await });
        refresh_entered.notified().await;
        caller.abort();
        let _ = caller.await;

        // Release gateway; the detached worker must finish persisting rotated refresh_token.
        refresh_release.notify_one();
        let lease_after = service
            .get_valid_access_lease()
            .await
            .expect("detached refresh must complete and persist");
        assert_eq!(lease_after.access_token.expose(), "tok_access_refreshed_1");
        assert_eq!(gateway.refresh_calls.load(Ordering::SeqCst), 1);

        // Now sign out and sign in as a different account; delayed 401 on the old lease must fail fast.
        service.sign_out(false).await.expect("sign out");
        *gateway.expires_in.lock().await = Some(3600);
        *gateway.verified_sub.lock().await = "second_account_sub".to_string();
        let start2 = service
            .begin_sign_in("http://127.0.0.1:43217/auth/callback", false)
            .await
            .expect("start2");
        assert!(
            Url::parse(&start2.authorize_url)
                .unwrap()
                .query_pairs()
                .any(|(k, v)| k == "client_id" && v == SIWC_DYNAMIC_CLIENT_ID)
        );
        service
            .complete_callback(
                start2.flow_id,
                SiwcCallbackParams {
                    code: Some(SecretString::new("code_acct2".to_string())),
                    state: Some(start2.expected_state),
                    client_id: Some("oaiapp_other456".to_string()),
                    error: None,
                },
            )
            .await
            .expect("complete2");

        let cross_acct_err = service
            .refresh_for_rejected_lease(&lease_after)
            .await
            .expect_err("delayed 401 from previous session must never return new account token");
        assert!(cross_acct_err.to_string().contains("session changed"));
    }

    #[tokio::test]
    async fn begin_sign_in_with_force_consent_recovers_active_incomplete_session_in_one_step() {
        let store = Arc::new(InMemorySiwcCredentialStore::default());
        let gateway = Arc::new(FakeSiwcGateway::new());
        *gateway.granted_scope.lock().await =
            Some("openid profile email offline_access".to_string());
        let service = SiwcService::new(gateway.clone(), store);

        let start = service
            .begin_sign_in("http://127.0.0.1:43218/auth/callback", false)
            .await
            .expect("start");
        let incomplete = service
            .complete_callback(
                start.flow_id,
                SiwcCallbackParams {
                    code: Some(SecretString::new("code_inc".to_string())),
                    state: Some(start.expected_state),
                    client_id: Some("oaiapp_valid123".to_string()),
                    error: None,
                },
            )
            .await
            .expect("complete");
        assert!(incomplete.authenticated);
        assert!(!incomplete.has_direct_plan_permission);

        // One-step Re-authorize (force_consent=true) clears the incomplete session while
        // preserving subject binding and opens prompt=consent directly.
        let recover = service
            .begin_sign_in("http://127.0.0.1:43219/auth/callback", true)
            .await
            .expect("one-step consent recovery must succeed");
        let query: std::collections::HashMap<String, String> = Url::parse(&recover.authorize_url)
            .unwrap()
            .query_pairs()
            .into_owned()
            .collect();
        assert_eq!(query.get("prompt").map(String::as_str), Some("consent"));
        assert_eq!(gateway.revoke_calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn pkce_challenge_matches_rfc7636_s256() {
        let (verifier, challenge) = generate_pkce_pair();
        assert_eq!(verifier.len(), 43);
        let expected = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        assert_eq!(challenge, expected);
    }
}
