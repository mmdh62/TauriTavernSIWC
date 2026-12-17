use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use futures_util::StreamExt;
use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use reqwest::header::CONTENT_TYPE;
use reqwest::{Body, Response, Url};
use serde::Deserialize;
use serde::de::{Deserializer, MapAccess, Visitor};
use serde_json::{Value, value::RawValue};
use tt_adapter_http::{HttpClientPool, HttpClientProfile, upstream};
use tt_domain::errors::DomainError;
use tt_ports::siwc::{
    SecretString, SiwcAuthGateway, SiwcDiscoveryDocument, SiwcTokenExchangeRequest,
    SiwcTokenRefreshRequest, SiwcTokenResponse, SiwcVerifiedIdentity, ZeroizingBytes,
};

const OPENAI_OIDC_ISSUER: &str = "https://auth.openai.com";
const OPENAI_OIDC_DISCOVERY_URL: &str = "https://auth.openai.com/.well-known/openid-configuration";
const OPENAI_AUTH_HOST: &str = "auth.openai.com";
const OPENAI_AUTHORIZE_PATH: &str = "/api/accounts/authorize";
const OPENAI_TOKEN_PATH: &str = "/api/accounts/oauth/token";
const OPENAI_REVOKE_PATH: &str = "/api/accounts/oauth/revoke";
const OPENAI_JWKS_PATH: &str = "/.well-known/jwks.json";

const AUTH_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

const MAX_SMALL_JSON_BYTES: usize = 256 * 1024;
const MAX_ERROR_BODY_BYTES: usize = 64 * 1024;

const ALLOWED_UPSTREAM_ERROR_CODES: &[&str] = &[
    "invalid_request",
    "invalid_client",
    "invalid_grant",
    "unauthorized_client",
    "unsupported_grant_type",
    "invalid_scope",
    "access_denied",
    "invalid_token",
    "token_expired",
    "token_revoked",
    "insufficient_scope",
    "insufficient_quota",
    "usage_limit_reached",
    "usage_not_included",
    "subscription_sharing_usage_limit_exceeded",
    "subscription_sharing_usage_unavailable",
    "subscription_sharing_user_not_eligible",
    "subscription_sharing_invalid_user",
    "subscription_sharing_user_unavailable",
    "subscription_sharing_unsupported_capability",
    "subscription_sharing_route_not_supported",
    "chatpass_v2_scope_not_authorized",
    "chatpass_v2_invalid_authorization_context",
    "rate_limit_exceeded",
    "rate_limit_error",
    "slow_down",
    "model_not_found",
    "context_length_exceeded",
    "invalid_request_error",
    "authentication_error",
    "permission_error",
    "not_found_error",
    "api_error",
    "upstream_error",
    "server_error",
    "service_unavailable",
    "server_is_overloaded",
    "temporarily_unavailable",
    "max_output_tokens",
    "content_filter",
];

#[derive(Debug, Deserialize)]
struct OidcDiscoveryPayload {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    #[serde(default)]
    revocation_endpoint: Option<String>,
    #[serde(default)]
    jwks_uri: Option<String>,
    #[serde(default)]
    code_challenge_methods_supported: Vec<String>,
}

struct TolerantOAuthTokenResponse(SiwcTokenResponse);

impl<'de> Deserialize<'de> for TolerantOAuthTokenResponse {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct TokenObjectVisitor;

        impl<'de> Visitor<'de> for TokenObjectVisitor {
            type Value = TolerantOAuthTokenResponse;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a JSON object representing an OAuth token response")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut access_token: Option<SecretString> = None;
                let mut refresh_token: Option<SecretString> = None;
                let mut id_token: Option<SecretString> = None;
                let mut token_type: Option<String> = None;
                let mut scope: Option<String> = None;
                let mut expires_in: Option<u64> = None;
                let mut protocol_error: Option<String> = None;

                let mut seen_access = false;
                let mut seen_refresh = false;
                let mut seen_id = false;
                let mut seen_type = false;
                let mut seen_scope = false;
                let mut seen_expires = false;

                while let Some(key) = map.next_key::<String>()? {
                    let raw: &'de RawValue = map.next_value()?;
                    let raw_str = raw.get();
                    match key.as_str() {
                        "access_token" => {
                            if seen_access {
                                protocol_error.get_or_insert_with(|| {
                                    "OpenAI SIWC token response contained duplicate access_token"
                                        .to_string()
                                });
                                if access_token.is_none()
                                    && let Ok(s) = serde_json::from_str::<String>(raw_str)
                                    && !s.trim().is_empty()
                                {
                                    access_token = Some(SecretString::new(s));
                                }
                                continue;
                            }
                            seen_access = true;
                            match serde_json::from_str::<String>(raw_str) {
                                Ok(s) if !s.trim().is_empty() => {
                                    access_token = Some(SecretString::new(s));
                                }
                                Ok(_) => {
                                    protocol_error.get_or_insert_with(|| {
                                        "OpenAI SIWC token response returned an empty access_token"
                                            .to_string()
                                    });
                                }
                                Err(_) => {
                                    protocol_error.get_or_insert_with(|| {
                                        "OpenAI SIWC token response returned non-string access_token"
                                            .to_string()
                                    });
                                }
                            }
                        }
                        "refresh_token" => {
                            if seen_refresh {
                                protocol_error.get_or_insert_with(|| {
                                    "OpenAI SIWC token response contained duplicate refresh_token"
                                        .to_string()
                                });
                                if refresh_token.is_none()
                                    && let Ok(s) = serde_json::from_str::<String>(raw_str)
                                    && !s.trim().is_empty()
                                {
                                    refresh_token = Some(SecretString::new(s));
                                }
                                continue;
                            }
                            seen_refresh = true;
                            if raw_str == "null" {
                                continue;
                            }
                            match serde_json::from_str::<String>(raw_str) {
                                Ok(s) if !s.trim().is_empty() => {
                                    refresh_token = Some(SecretString::new(s));
                                }
                                Ok(_) => {}
                                Err(_) => {
                                    protocol_error.get_or_insert_with(|| {
                                        "OpenAI SIWC token response returned non-string refresh_token"
                                            .to_string()
                                    });
                                }
                            }
                        }
                        "id_token" => {
                            if seen_id {
                                protocol_error.get_or_insert_with(|| {
                                    "OpenAI SIWC token response contained duplicate id_token"
                                        .to_string()
                                });
                                continue;
                            }
                            seen_id = true;
                            if raw_str == "null" {
                                continue;
                            }
                            match serde_json::from_str::<String>(raw_str) {
                                Ok(s) if !s.trim().is_empty() => {
                                    id_token = Some(SecretString::new(s));
                                }
                                Ok(_) => {}
                                Err(_) => {
                                    protocol_error.get_or_insert_with(|| {
                                        "OpenAI SIWC token response returned non-string id_token"
                                            .to_string()
                                    });
                                }
                            }
                        }
                        "token_type" => {
                            if seen_type {
                                protocol_error.get_or_insert_with(|| {
                                    "OpenAI SIWC token response contained duplicate token_type"
                                        .to_string()
                                });
                                continue;
                            }
                            seen_type = true;
                            if raw_str == "null" {
                                continue;
                            }
                            match serde_json::from_str::<String>(raw_str) {
                                Ok(s) => token_type = Some(s),
                                Err(_) => {
                                    protocol_error.get_or_insert_with(|| {
                                        "OpenAI SIWC token response returned non-string token_type"
                                            .to_string()
                                    });
                                }
                            }
                        }
                        "scope" => {
                            if seen_scope {
                                protocol_error.get_or_insert_with(|| {
                                    "OpenAI SIWC token response contained duplicate scope"
                                        .to_string()
                                });
                                continue;
                            }
                            seen_scope = true;
                            if raw_str == "null" {
                                continue;
                            }
                            match serde_json::from_str::<String>(raw_str) {
                                Ok(s) => scope = Some(s),
                                Err(_) => {
                                    protocol_error.get_or_insert_with(|| {
                                        "OpenAI SIWC token response returned non-string scope"
                                            .to_string()
                                    });
                                }
                            }
                        }
                        "expires_in" => {
                            if seen_expires {
                                protocol_error.get_or_insert_with(|| {
                                    "OpenAI SIWC token response contained duplicate expires_in"
                                        .to_string()
                                });
                                continue;
                            }
                            seen_expires = true;
                            if raw_str == "null" {
                                continue;
                            }
                            match serde_json::from_str::<u64>(raw_str) {
                                Ok(secs) => expires_in = Some(secs),
                                Err(_) => {
                                    protocol_error.get_or_insert_with(|| {
                                        "OpenAI SIWC token response returned invalid expires_in"
                                            .to_string()
                                    });
                                }
                            }
                        }
                        _ => {}
                    }
                }

                if access_token.is_none() {
                    protocol_error.get_or_insert_with(|| {
                        "OpenAI SIWC token response returned an empty or missing access_token"
                            .to_string()
                    });
                }

                Ok(TolerantOAuthTokenResponse(SiwcTokenResponse {
                    access_token,
                    refresh_token,
                    id_token,
                    token_type,
                    scope,
                    expires_in,
                    protocol_error,
                }))
            }
        }

        deserializer.deserialize_map(TokenObjectVisitor)
    }
}

/// Decodes a token-endpoint JSON object via streaming `&RawValue` field capture so
/// duplicate keys, wrong-typed metadata, out-of-range JSON numbers (`1e999`), or an
/// empty `access_token` never discard a recoverable `refresh_token` / `access_token`
/// before `SiwcService` can run remote revocation.
pub(crate) fn parse_oauth_token_response(bytes: &[u8]) -> Result<SiwcTokenResponse, DomainError> {
    let parsed: TolerantOAuthTokenResponse = serde_json::from_slice(bytes).map_err(|_| {
        DomainError::InvalidData("Invalid OpenAI SIWC token response JSON".to_string())
    })?;
    Ok(parsed.0)
}

#[derive(Debug, Deserialize)]
struct IdTokenClaims {
    sub: String,
    #[serde(default)]
    nonce: Option<String>,
    #[serde(default)]
    email: Option<String>,
}

pub struct HttpSiwcGateway {
    http_clients: Arc<HttpClientPool>,
}

impl HttpSiwcGateway {
    pub fn new(http_clients: Arc<HttpClientPool>) -> Self {
        Self { http_clients }
    }
}

pub(crate) fn validate_pinned_openai_auth_endpoint(
    raw: &str,
    expected_path: &str,
    field_name: &str,
) -> Result<String, DomainError> {
    let parsed = Url::parse(raw).map_err(|_| {
        DomainError::InvalidData(format!(
            "Invalid SIWC {field_name} URL in discovery document"
        ))
    })?;
    if parsed.scheme() != "https"
        || parsed.host_str() != Some(OPENAI_AUTH_HOST)
        || parsed.port().is_some()
        || parsed.path() != expected_path
        || parsed.query().is_some()
        || parsed.fragment().is_some()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
    {
        return Err(DomainError::InvalidData(format!(
            "SIWC {field_name} did not match pinned official endpoint https://{OPENAI_AUTH_HOST}{expected_path}"
        )));
    }
    Ok(parsed.to_string())
}

fn map_allowlisted_error_code(raw: &str) -> Option<&'static str> {
    let trimmed = raw.trim();
    ALLOWED_UPSTREAM_ERROR_CODES
        .iter()
        .copied()
        .find(|allowed| *allowed == trimmed)
}

fn sanitize_openai_request_id(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let suffix = trimmed.strip_prefix("req_")?;
    if (8..=64).contains(&suffix.len()) && suffix.bytes().all(|b| b.is_ascii_alphanumeric()) {
        Some(trimmed.to_string())
    } else {
        None
    }
}

fn extract_safe_request_id(response: &Response) -> Option<String> {
    response
        .headers()
        .get("x-request-id")
        .and_then(|value| value.to_str().ok())
        .and_then(sanitize_openai_request_id)
}

/// Maps upstream error fields ONLY to a static local allowlist (never echoes
/// arbitrary upstream strings or credentials into logs or IPC errors).
pub(crate) fn extract_safe_upstream_error_code(body: &[u8]) -> &'static str {
    let Ok(json_val) = serde_json::from_slice::<Value>(body) else {
        return "upstream_error";
    };
    let candidates = [
        json_val.get("error").and_then(Value::as_str),
        json_val.pointer("/error/code").and_then(Value::as_str),
        json_val.pointer("/error/type").and_then(Value::as_str),
    ];
    for candidate in candidates.into_iter().flatten() {
        if let Some(mapped) = map_allowlisted_error_code(candidate) {
            return mapped;
        }
    }
    "upstream_error"
}

fn is_terminal_oauth_error(status_code: u16, error_code: &str) -> bool {
    matches!(
        error_code,
        "invalid_grant"
            | "invalid_client"
            | "unauthorized_client"
            | "access_denied"
            | "token_revoked"
            | "invalid_token"
            | "insufficient_scope"
            | "subscription_sharing_invalid_user"
            | "subscription_sharing_user_not_eligible"
    ) || status_code == 401
}

fn format_safe_http_failure(
    operation: &str,
    status_code: u16,
    error_code: &'static str,
    request_id: Option<String>,
) -> DomainError {
    let mut parts = vec![format!("HTTP {status_code}"), format!("code={error_code}")];
    if let Some(req_id) = request_id {
        parts.push(format!("request_id={req_id}"));
    }
    let message = format!("{operation} failed ({})", parts.join(", "));
    // Classify 429 / 5xx as transient BEFORE checking OAuth error codes so an upstream
    // outage or rate limit never clears a valid session.
    if status_code == 429 || status_code >= 500 {
        DomainError::transient(message)
    } else if is_terminal_oauth_error(status_code, error_code) {
        DomainError::AuthenticationError(message)
    } else {
        DomainError::InternalError(message)
    }
}

/// Bounded, allowlisted diagnostic mapper for ChatGPT Subscription (SIWC) resource endpoints
/// (`/v1/models`, `/v1/responses`). Never echoes arbitrary upstream response bodies, and maps
/// ONLY HTTP 401 to `DomainError::AuthenticationError` (so HTTP 403 never triggers a refresh).
pub(crate) async fn map_siwc_resource_error_response(
    operation: &str,
    response: Response,
) -> DomainError {
    let status_code = response.status().as_u16();
    let request_id = extract_safe_request_id(&response);
    let error_code = match read_bounded_body(response, MAX_ERROR_BODY_BYTES).await {
        Ok(body) => extract_safe_upstream_error_code(body.as_slice()),
        Err(_) => "upstream_error",
    };

    let mut parts = vec![format!("HTTP {status_code}"), format!("code={error_code}")];
    if let Some(req_id) = request_id {
        parts.push(format!("request_id={req_id}"));
    }
    let message = format!("{operation} failed ({})", parts.join(", "));

    match status_code {
        401 => DomainError::AuthenticationError(message),
        403 => DomainError::InvalidData(message),
        429 => DomainError::rate_limited(message),
        408 | 425 | 500..=599 => DomainError::transient(message),
        400 | 404 | 422 => DomainError::InvalidData(message),
        _ => DomainError::InternalError(message),
    }
}

/// Bounded, allowlisted diagnostic mapper for ChatGPT Subscription SSE `response.failed` / `error`
/// events so reflected tokens or arbitrary upstream strings are never exposed.
pub(crate) fn safe_siwc_sse_failure_error(error: &Value) -> DomainError {
    let candidates = [
        error.get("code").and_then(Value::as_str),
        error.get("type").and_then(Value::as_str),
        error.pointer("/error/code").and_then(Value::as_str),
        error.pointer("/error/type").and_then(Value::as_str),
    ];
    let code = candidates
        .into_iter()
        .flatten()
        .find_map(map_allowlisted_error_code)
        .unwrap_or("upstream_error");
    let message = format!("ChatGPT Subscription stream failed (code={code})");
    if matches!(code, "rate_limit_exceeded" | "temporarily_unavailable") {
        DomainError::rate_limited(message)
    } else if matches!(code, "server_error" | "service_unavailable") {
        DomainError::transient(message)
    } else {
        DomainError::InternalError(message)
    }
}

async fn read_bounded_body(
    response: Response,
    max_bytes: usize,
) -> Result<ZeroizingBytes, DomainError> {
    let endpoint = response.url().clone();
    // Pre-allocate full upper bound so Vec never reallocates/abandons secret bytes on heap.
    let mut out = ZeroizingBytes::with_capacity(max_bytes);
    let mut stream = response.bytes_stream();
    while let Some(chunk_res) = stream.next().await {
        let chunk = chunk_res.map_err(|error| upstream::body_failure(error, &endpoint))?;
        if out.as_slice().len().saturating_add(chunk.len()) > max_bytes {
            return Err(DomainError::InvalidData(format!(
                "OpenAI response body exceeded safety limit ({max_bytes} bytes)"
            )));
        }
        out.as_mut_vec().extend_from_slice(&chunk);
    }
    Ok(out)
}

/// Serializes `application/x-www-form-urlencoded` directly into a pre-allocated
/// `ZeroizingBytes` buffer whose capacity bounds the worst-case percent-encoded size
/// (`3 * byte_len` per key/value plus separators), ensuring zero Vec reallocations
/// after secret bytes are written.
fn encode_form_body(pairs: &[(&str, &str)]) -> ZeroizingBytes {
    let max_len = pairs.iter().fold(0usize, |acc, (key, value)| {
        acc.saturating_add(key.len().saturating_mul(3))
            .saturating_add(value.len().saturating_mul(3))
            .saturating_add(2)
    });
    let mut out = ZeroizingBytes::with_capacity(max_len);
    let buf = out.as_mut_vec();
    for (index, &(key, value)) in pairs.iter().enumerate() {
        if index > 0 {
            buf.push(b'&');
        }
        for chunk in url::form_urlencoded::byte_serialize(key.as_bytes()) {
            buf.extend_from_slice(chunk.as_bytes());
        }
        buf.push(b'=');
        for chunk in url::form_urlencoded::byte_serialize(value.as_bytes()) {
            buf.extend_from_slice(chunk.as_bytes());
        }
    }
    debug_assert_eq!(buf.capacity(), max_len);
    out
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

pub(crate) fn verify_id_token_against_jwks(
    jwks: &JwkSet,
    id_token: &str,
    expected_client_id: &str,
    expected_nonce: &str,
) -> Result<SiwcVerifiedIdentity, DomainError> {
    let header = decode_header(id_token)
        .map_err(|_| DomainError::InvalidData("OpenAI ID token header is malformed".to_string()))?;
    if header.alg != Algorithm::RS256 {
        return Err(DomainError::InvalidData(
            "OpenAI ID token must use RS256 signature algorithm".to_string(),
        ));
    }

    let jwk = match header.kid.as_deref() {
        Some(kid) => jwks.find(kid).ok_or_else(|| {
            DomainError::InvalidData(
                "OpenAI ID token signing key (kid) was not found in JWKS".to_string(),
            )
        })?,
        None if jwks.keys.len() == 1 => &jwks.keys[0],
        None => {
            return Err(DomainError::InvalidData(
                "OpenAI ID token is missing required kid header".to_string(),
            ));
        }
    };

    let decoding_key = DecodingKey::from_jwk(jwk).map_err(|_| {
        DomainError::InvalidData("OpenAI JWKS key is invalid for RS256 verification".to_string())
    })?;

    let mut validation = Validation::new(Algorithm::RS256);
    validation.validate_exp = true;
    validation.set_issuer(&[OPENAI_OIDC_ISSUER]);
    validation.set_audience(&[expected_client_id]);
    validation.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);

    let token_data =
        decode::<IdTokenClaims>(id_token, &decoding_key, &validation).map_err(|_| {
            DomainError::InvalidData(
                "OpenAI ID token failed cryptographic signature or claims verification".to_string(),
            )
        })?;

    // Preserve exact signed `sub` without trimming so distinct subject strings cannot collapse.
    let sub = token_data.claims.sub;
    if sub.is_empty() || sub.trim().is_empty() || sub.chars().any(char::is_control) {
        return Err(DomainError::InvalidData(
            "OpenAI ID token is missing a valid non-empty sub claim".to_string(),
        ));
    }

    let token_nonce = token_data.claims.nonce.as_deref().ok_or_else(|| {
        DomainError::InvalidData("OpenAI ID token is missing required nonce claim".to_string())
    })?;
    if !constant_time_eq(token_nonce.as_bytes(), expected_nonce.as_bytes()) {
        return Err(DomainError::InvalidData(
            "OpenAI ID token nonce mismatch".to_string(),
        ));
    }

    let email = token_data
        .claims
        .email
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    Ok(SiwcVerifiedIdentity { sub, email })
}

#[async_trait]
impl SiwcAuthGateway for HttpSiwcGateway {
    async fn fetch_discovery(&self) -> Result<SiwcDiscoveryDocument, DomainError> {
        let client = self
            .http_clients
            .client(HttpClientProfile::ProviderAuthentication)?;
        let response = client
            .get(OPENAI_OIDC_DISCOVERY_URL)
            .header("Accept", "application/json")
            .timeout(AUTH_REQUEST_TIMEOUT)
            .send()
            .await
            .map_err(upstream::request_failure)?;

        let status = response.status();
        let request_id = extract_safe_request_id(&response);
        if !status.is_success() {
            let err_body = read_bounded_body(response, MAX_ERROR_BODY_BYTES).await?;
            return Err(format_safe_http_failure(
                "OpenAI OIDC discovery",
                status.as_u16(),
                extract_safe_upstream_error_code(err_body.as_slice()),
                request_id,
            ));
        }

        let body = read_bounded_body(response, MAX_SMALL_JSON_BYTES).await?;
        let parsed: OidcDiscoveryPayload =
            serde_json::from_slice(body.as_slice()).map_err(|_| {
                DomainError::InvalidData("Invalid OpenAI OIDC discovery JSON".to_string())
            })?;

        if parsed.issuer != OPENAI_OIDC_ISSUER {
            return Err(DomainError::InvalidData(
                "Unexpected OpenAI OIDC issuer in discovery document".to_string(),
            ));
        }
        if !parsed
            .code_challenge_methods_supported
            .iter()
            .any(|method| method == "S256")
        {
            return Err(DomainError::InvalidData(
                "OpenAI OIDC discovery does not advertise PKCE S256 support".to_string(),
            ));
        }

        let authorization_endpoint = validate_pinned_openai_auth_endpoint(
            &parsed.authorization_endpoint,
            OPENAI_AUTHORIZE_PATH,
            "authorization_endpoint",
        )?;
        let token_endpoint = validate_pinned_openai_auth_endpoint(
            &parsed.token_endpoint,
            OPENAI_TOKEN_PATH,
            "token_endpoint",
        )?;
        let revocation_raw = parsed.revocation_endpoint.as_deref().ok_or_else(|| {
            DomainError::InvalidData(
                "OpenAI OIDC discovery is missing required revocation_endpoint".to_string(),
            )
        })?;
        let revocation_endpoint = validate_pinned_openai_auth_endpoint(
            revocation_raw,
            OPENAI_REVOKE_PATH,
            "revocation_endpoint",
        )?;
        let jwks_raw = parsed.jwks_uri.as_deref().ok_or_else(|| {
            DomainError::InvalidData(
                "OpenAI OIDC discovery is missing required jwks_uri".to_string(),
            )
        })?;
        let jwks_uri =
            validate_pinned_openai_auth_endpoint(jwks_raw, OPENAI_JWKS_PATH, "jwks_uri")?;

        Ok(SiwcDiscoveryDocument {
            issuer: parsed.issuer,
            authorization_endpoint,
            token_endpoint,
            revocation_endpoint,
            jwks_uri,
        })
    }

    async fn exchange_authorization_code(
        &self,
        request: SiwcTokenExchangeRequest,
    ) -> Result<SiwcTokenResponse, DomainError> {
        let token_endpoint = validate_pinned_openai_auth_endpoint(
            &request.token_endpoint,
            OPENAI_TOKEN_PATH,
            "token_endpoint",
        )?;
        let client = self
            .http_clients
            .client(HttpClientProfile::ProviderAuthentication)?;

        let form_body = encode_form_body(&[
            ("grant_type", "authorization_code"),
            ("client_id", request.client_id.as_str()),
            ("code", request.code.expose()),
            ("redirect_uri", request.redirect_uri.as_str()),
            ("code_verifier", request.code_verifier.expose()),
            ("resource", request.resource.as_str()),
        ]);

        // Transfer ZeroizingBytes directly into reqwest::Body without copying.
        let response = client
            .post(&token_endpoint)
            .header("Accept", "application/json")
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(Bytes::from_owner(form_body)))
            .timeout(AUTH_REQUEST_TIMEOUT)
            .send()
            .await
            .map_err(upstream::request_failure)?;

        let status = response.status();
        let request_id = extract_safe_request_id(&response);
        if !status.is_success() {
            let error_code = match read_bounded_body(response, MAX_ERROR_BODY_BYTES).await {
                Ok(err_body) => extract_safe_upstream_error_code(err_body.as_slice()),
                Err(_) => "upstream_error",
            };
            return Err(format_safe_http_failure(
                "OpenAI SIWC token exchange",
                status.as_u16(),
                error_code,
                request_id,
            ));
        }

        let body = read_bounded_body(response, MAX_SMALL_JSON_BYTES).await?;
        let parsed = parse_oauth_token_response(body.as_slice())?;
        drop(body);
        Ok(parsed)
    }

    async fn refresh_access_token(
        &self,
        request: SiwcTokenRefreshRequest,
    ) -> Result<SiwcTokenResponse, DomainError> {
        let token_endpoint = validate_pinned_openai_auth_endpoint(
            &request.token_endpoint,
            OPENAI_TOKEN_PATH,
            "token_endpoint",
        )?;
        let client = self
            .http_clients
            .client(HttpClientProfile::ProviderAuthentication)?;

        let form_body = encode_form_body(&[
            ("grant_type", "refresh_token"),
            ("client_id", request.client_id.as_str()),
            ("refresh_token", request.refresh_token.expose()),
            ("resource", request.resource.as_str()),
        ]);

        let response = client
            .post(&token_endpoint)
            .header("Accept", "application/json")
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(Bytes::from_owner(form_body)))
            .timeout(AUTH_REQUEST_TIMEOUT)
            .send()
            .await
            .map_err(upstream::request_failure)?;

        let status = response.status();
        let request_id = extract_safe_request_id(&response);
        if !status.is_success() {
            let error_code = match read_bounded_body(response, MAX_ERROR_BODY_BYTES).await {
                Ok(err_body) => extract_safe_upstream_error_code(err_body.as_slice()),
                Err(_) => "upstream_error",
            };
            return Err(format_safe_http_failure(
                "OpenAI SIWC token refresh",
                status.as_u16(),
                error_code,
                request_id,
            ));
        }

        let body = read_bounded_body(response, MAX_SMALL_JSON_BYTES).await?;
        let parsed = parse_oauth_token_response(body.as_slice())?;
        drop(body);
        Ok(parsed)
    }

    async fn verify_id_token(
        &self,
        jwks_uri: &str,
        id_token: &SecretString,
        expected_client_id: &str,
        expected_nonce: &str,
    ) -> Result<SiwcVerifiedIdentity, DomainError> {
        let pinned_jwks =
            validate_pinned_openai_auth_endpoint(jwks_uri, OPENAI_JWKS_PATH, "jwks_uri")?;
        let client = self
            .http_clients
            .client(HttpClientProfile::ProviderAuthentication)?;

        let response = client
            .get(&pinned_jwks)
            .header("Accept", "application/json")
            .timeout(AUTH_REQUEST_TIMEOUT)
            .send()
            .await
            .map_err(upstream::request_failure)?;

        let status = response.status();
        let request_id = extract_safe_request_id(&response);
        if !status.is_success() {
            let err_body = read_bounded_body(response, MAX_ERROR_BODY_BYTES).await?;
            return Err(format_safe_http_failure(
                "OpenAI JWKS fetch",
                status.as_u16(),
                extract_safe_upstream_error_code(err_body.as_slice()),
                request_id,
            ));
        }

        let body = read_bounded_body(response, MAX_SMALL_JSON_BYTES).await?;
        let jwks: JwkSet = serde_json::from_slice(body.as_slice())
            .map_err(|_| DomainError::InvalidData("Invalid OpenAI JWKS JSON".to_string()))?;

        verify_id_token_against_jwks(&jwks, id_token.expose(), expected_client_id, expected_nonce)
    }

    async fn revoke_token(
        &self,
        revocation_endpoint: &str,
        client_id: &str,
        token: &SecretString,
        token_type_hint: &str,
    ) -> Result<(), DomainError> {
        let endpoint = validate_pinned_openai_auth_endpoint(
            revocation_endpoint,
            OPENAI_REVOKE_PATH,
            "revocation_endpoint",
        )?;
        let client = self
            .http_clients
            .client(HttpClientProfile::ProviderAuthentication)?;

        let form_body = encode_form_body(&[
            ("client_id", client_id),
            ("token", token.expose()),
            ("token_type_hint", token_type_hint),
        ]);

        let response = client
            .post(&endpoint)
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(Bytes::from_owner(form_body)))
            .timeout(AUTH_REQUEST_TIMEOUT)
            .send()
            .await
            .map_err(upstream::request_failure)?;

        let status = response.status();
        let request_id = extract_safe_request_id(&response);
        if !status.is_success() {
            let err_body = read_bounded_body(response, MAX_ERROR_BODY_BYTES).await?;
            return Err(format_safe_http_failure(
                "OpenAI SIWC token revocation",
                status.as_u16(),
                extract_safe_upstream_error_code(err_body.as_slice()),
                request_id,
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use jsonwebtoken::{EncodingKey, Header, encode};
    use serde::Serialize;
    use serde_json::json;

    // Throwaway unit-test-only RSA-2048 fixture (never used outside this test module).
    const TEST_RSA_N_B64U: &str = "uxOyPF_47bgovgmbq7Q2fJzFx6Zg18_MUA9k9MdWpeSkZLZ0SyU1WKmICPBqwIb2YmkXlA2lWM91NdpskU-oZfVUjfQ9G_XOj3h5Fi8KrT-vIIkWPuO8ODveoci3OOy1bgo6ZaHievD0XeBUDpgqPA4C-4f7deuoEWmKQYuqILg9cvLVv_KUAVC6ypC1ChVu23EJ4o2eMgXaXxCTPWciNp9ZOGq50YSWxgRVCoA0oxmjL8mm1TFCQ2rDU5q7DYl5VM2iQ8_sb3EOyTC3JE7XxadUUEOcsbE6tczEDqTxsYfTWTLCBnXSVxmGxAkxjdPj43e7mk9oYYUCqr5IaA8Yuw";
    const TEST_RSA_E_B64U: &str = "AQAB";
    const TEST_RSA_DER_B64: &str = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7E7I8X/jtuCi+CZurtDZ8nMXHpmDXz8xQD2T0x1al5KRktnRLJTVYqYgI8GrAhvZiaReUDaVYz3U12myRT6hl9VSN9D0b9c6PeHkWLwqtP68giRY+47w4O96hyLc47LVuCjploeJ68PRd4FQOmCo8DgL7h/t166gRaYpBi6oguD1y8tW/8pQBULrKkLUKFW7bcQnijZ4yBdpfEJM9ZyI2n1k4arnRhJbGBFUKgDSjGaMvyabVMUJDasNTmrsNiXlUzaJDz+xvcQ7JMLckTtfFp1RQQ5yxsTq1zMQOpPGxh9NZMsIGddJXGYbECTGN0+Pjd7uaT2hhhQKqvkhoDxi7AgMBAAECggEAC6aW35a0iI2DEA7GIKPpDsqusJfmiRo6ZbQHvAzcExnRuSn5xSJMl7h7Ld9XLqVZG9jirIhLB2RoLtHrGAOnf64PNYYD9kVRN3Mvy1djqVWBgRu4hHMnajMkUtwOuR9Yz0EY0PKLic+O0HfjlEMawkG3ItYdrYLfJTJ2900M69uiFt5aJOls2j579eOpcI/1yAKIaxPisW/O/i2kMmVT8N3Jq3AVxgds3wScoQQLvEHFtbaH/F3T7Rmf6fSDBIsrPjo3LTGCfj5zyYRGftgicQL0j4qbcy325P2V3S7TDuzWbBVCa4AIV4tulqtMC1i7WYHJnUiYdTNxJ8kIivZYTQKBgQD29upq2lZ+wuhiZ/z3nG/by7ytIvBMGXPGz4LfUQbZPvBbFbpwyNLEOxA+Jk8Tiv99T7Huwnvfrhb5qYBq29t9HrvxWPs+IUmn0qJKWx5dTW6PVpWp6KK2FWgk4J8RRBl0zT2YGVNB8EpFDKbewGeChLEi8XSWFl+2HtyYvfIZRwKBgQDB69605HHqzTxlSEn1TLFQM5fcETpsIwODfTLrpkhd54y2ficZU6KOTgUj/gW9wTtMc0lBySWzr/shGA8mgwS2OExfoqBD0Zdj9FNnGh++u7+eBm7Rtn8RcLm+pj/RE4aO6Q6g9NpRdIdOYT4WjIUkq/JWW6F6ds54J8Pvc/2+7QKBgEoKPL1MOCJIzOKzymNxwxdiPW6qyuAFwXAZRmMtJ6B5/hVQrlSh4I50Jqp7UbnKMk6fVfj+1aR5zOmMp7NhtqwMSsxQoQI/eJWX0I/6QWA3lq3ih3wpAp8US+TCcu36PKeH4K946D0cjSemY2DkziOTJIgVW56jlo5DMl+YkryBAoGBAL/h9OxpX49GpYxSi1v+FzWU158aLQTzYHarW8dxMgo5JDMvgOC+sQq+iLekk2m/2j07ljFSJ8w1RfjpJZSl7/OeoXPAJ3Tz3yk4iY5rex3wCRsEooNAYVuQfzr2pg7rkym10pPRtHUFKR2Veyo0wUoYGiL5aD8VcBfUwTwfOeXBAoGAKaWoLDLG6egwwkF14xSpASc7Pw3WAIN4/ea/rDUV8hXEnElg5oZHpB1xaB68K7GciGR0sJtQWUWsF52dpIefqo3ZUkOh2PrGDUBUEaga3CmvxZxnnwNXKxxi6QEV/8eAM+7zk705K3fqd41qsTDqEgknBboDIfxEVs22FqZpJjo=";

    #[derive(Serialize)]
    struct TestIdClaims<'a> {
        iss: &'a str,
        aud: &'a str,
        sub: &'a str,
        nonce: &'a str,
        email: &'a str,
        exp: usize,
    }

    #[test]
    fn verify_id_token_against_jwks_validates_signature_aud_and_nonce() {
        let jwks: JwkSet = serde_json::from_value(json!({
            "keys": [{
                "kty": "RSA",
                "kid": "test-kid-1",
                "alg": "RS256",
                "use": "sig",
                "n": TEST_RSA_N_B64U,
                "e": TEST_RSA_E_B64U
            }]
        }))
        .expect("jwks");
        let pem =
            format!("-----BEGIN PRIVATE KEY-----\n{TEST_RSA_DER_B64}\n-----END PRIVATE KEY-----");
        let encoding_key = EncodingKey::from_rsa_pem(pem.as_bytes()).expect("rsa pem");

        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some("test-kid-1".to_string());
        let exp = (std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 3600) as usize;

        let token = encode(
            &header,
            &TestIdClaims {
                iss: OPENAI_OIDC_ISSUER,
                aud: "oaiapp_test123",
                sub: "user-abc",
                nonce: "nonce-xyz",
                email: "user@example.com",
                exp,
            },
            &encoding_key,
        )
        .expect("sign jwt");

        // Valid token succeeds
        let identity = verify_id_token_against_jwks(&jwks, &token, "oaiapp_test123", "nonce-xyz")
            .expect("valid id_token");
        assert_eq!(identity.sub, "user-abc");
        assert_eq!(identity.email.as_deref(), Some("user@example.com"));

        // Tampered signature fails
        let mut tampered = token.clone();
        let last = tampered.pop().unwrap();
        tampered.push(if last == 'a' { 'b' } else { 'a' });
        assert!(
            verify_id_token_against_jwks(&jwks, &tampered, "oaiapp_test123", "nonce-xyz").is_err()
        );

        // Wrong aud fails
        assert!(
            verify_id_token_against_jwks(&jwks, &token, "oaiapp_wrong999", "nonce-xyz").is_err()
        );

        // Wrong nonce fails
        assert!(
            verify_id_token_against_jwks(&jwks, &token, "oaiapp_test123", "wrong-nonce").is_err()
        );
    }

    #[test]
    fn validate_pinned_openai_auth_endpoint_enforces_exact_origin_and_path() {
        assert!(
            validate_pinned_openai_auth_endpoint(
                "https://auth.openai.com/api/accounts/oauth/token",
                OPENAI_TOKEN_PATH,
                "token_endpoint"
            )
            .is_ok()
        );
        for bad in [
            "http://auth.openai.com/api/accounts/oauth/token",
            "https://auth.openai.com:8443/api/accounts/oauth/token",
            "https://auth.openai.com/api/accounts/oauth/token?x=1",
            "https://auth.openai.com/other/path",
            "https://evil.example/api/accounts/oauth/token",
        ] {
            assert!(
                validate_pinned_openai_auth_endpoint(bad, OPENAI_TOKEN_PATH, "token_endpoint")
                    .is_err(),
                "expected rejection for {bad}"
            );
        }
    }

    #[test]
    fn safe_http_error_maps_unknown_codes_to_static_sentinel_and_validates_request_id() {
        let body = br#"{"error":"SECRET_TOKEN_12345","error_description":"verifier=XYZ"}"#;
        let code = extract_safe_upstream_error_code(body);
        assert_eq!(code, "upstream_error");
        assert_eq!(
            extract_safe_upstream_error_code(br#"{"error":{"code":"usage_limit_reached"}}"#),
            "usage_limit_reached"
        );
        assert_eq!(
            extract_safe_upstream_error_code(br#"{"error":{"code":"service_unavailable"}}"#),
            "service_unavailable"
        );
        assert_eq!(
            extract_safe_upstream_error_code(
                br#"{"error":{"code":"subscription_sharing_usage_limit_exceeded"}}"#
            ),
            "subscription_sharing_usage_limit_exceeded"
        );
        assert_eq!(
            extract_safe_upstream_error_code(
                br#"{"error":{"code":"subscription_sharing_usage_unavailable"}}"#
            ),
            "subscription_sharing_usage_unavailable"
        );
        assert_eq!(sanitize_openai_request_id("SECRET_TOKEN_12345"), None);
        assert_eq!(
            sanitize_openai_request_id("req_a1b2c3d4e5f6"),
            Some("req_a1b2c3d4e5f6".to_string())
        );

        let err = format_safe_http_failure(
            "OpenAI SIWC token exchange",
            400,
            code,
            sanitize_openai_request_id("req_a1b2c3d4e5f6"),
        );
        let msg = err.to_string();
        assert!(msg.contains("code=upstream_error"));
        assert!(msg.contains("request_id=req_a1b2c3d4e5f6"));
        assert!(!msg.contains("SECRET_TOKEN_12345"));
        assert!(!msg.contains("XYZ"));
    }

    #[test]
    fn encode_form_body_encodes_without_reallocation() {
        let pairs = [
            ("grant_type", "authorization_code"),
            ("code", "abc/def+ghi=jkl m"),
            ("code_verifier", "v_1234567890-._~"),
        ];
        let encoded = encode_form_body(&pairs);
        let text = std::str::from_utf8(encoded.as_slice()).expect("utf8");
        assert_eq!(
            text,
            "grant_type=authorization_code&code=abc%2Fdef%2Bghi%3Djkl+m&code_verifier=v_1234567890-._%7E"
        );
    }

    #[test]
    fn parse_oauth_token_response_recovers_refresh_token_on_malformed_metadata_or_empty_access() {
        let bad_type = br#"{"access_token":"at_1","refresh_token":"rt_1","token_type":123}"#;
        let parsed = parse_oauth_token_response(bad_type).expect("should recover credentials");
        assert_eq!(
            parsed.access_token.as_ref().map(SecretString::expose),
            Some("at_1")
        );
        assert_eq!(
            parsed.refresh_token.as_ref().map(SecretString::expose),
            Some("rt_1")
        );
        assert!(parsed.protocol_error.is_some());

        let empty_access = br#"{"access_token":"","refresh_token":"rt_2","token_type":"Bearer"}"#;
        let parsed2 =
            parse_oauth_token_response(empty_access).expect("should recover refresh_token");
        assert!(parsed2.access_token.is_none());
        assert_eq!(
            parsed2.refresh_token.as_ref().map(SecretString::expose),
            Some("rt_2")
        );
        assert!(parsed2.protocol_error.is_some());

        let dup_and_huge = br#"{"token_type":"Bearer","token_type":"Bearer","expires_in":1e999,"refresh_token":"rt_3","access_token":"at_3"}"#;
        let parsed3 = parse_oauth_token_response(dup_and_huge)
            .expect("must recover credentials despite duplicate metadata and out-of-range numbers");
        assert_eq!(
            parsed3.refresh_token.as_ref().map(SecretString::expose),
            Some("rt_3")
        );
        assert_eq!(
            parsed3.access_token.as_ref().map(SecretString::expose),
            Some("at_3")
        );
        assert!(parsed3.protocol_error.is_some());

        let null_then_valid = br#"{"refresh_token":null,"refresh_token":"rt_4","access_token":"","access_token":"at_4","token_type":"Bearer"}"#;
        let parsed4 = parse_oauth_token_response(null_then_valid)
            .expect("must recover later usable duplicate credentials after null/empty");
        assert_eq!(
            parsed4.refresh_token.as_ref().map(SecretString::expose),
            Some("rt_4")
        );
        assert_eq!(
            parsed4.access_token.as_ref().map(SecretString::expose),
            Some("at_4")
        );
        assert!(parsed4.protocol_error.is_some());
    }
}
