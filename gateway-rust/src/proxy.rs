use arc_swap::ArcSwap;
use async_trait::async_trait;
use bytes::Bytes;
use ipnet::IpNet;
use pingora_core::upstreams::peer::HttpPeer;
use pingora_core::Result;
use pingora_http::{RequestHeader, ResponseHeader};
use pingora_limits::rate::Rate;
use pingora_proxy::{ProxyHttp, Session};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;
use uuid::Uuid;

use base64::Engine;
use chrono::Utc;
use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};

use crate::policy_engine::{
    apply_query_param_policy, collect_matching_policies, evaluate_cors_origin,
    execute_body_policies, get_config_str, has_body_transform_policy, parse_kv_pairs,
    parse_name_list, CorsPolicy, PolicyFlow,
};
use crate::resilience::{
    is_retry_safe, AccessLogRecord, BoundedAuditLogger, CircuitBreakerRegistry, GatewayMetrics,
};
use crate::security::{
    build_rfc9457_body, check_json_threat, enforce_tenant_anti_spoofing, is_ip_allowed,
    normalize_request_path, resolve_client_ip, scrub_pii, sign_internal_identity_context,
    verify_hmac_snap_signature, JwtVerifier, MobileAttestationPolicy, MobileAttestationVerifier,
};
use crate::storage::HostDatastores;

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

fn default_retry_after() -> u32 { 120 }
fn default_rl_strategy() -> String { "jwt_sub_tenant".to_string() }
fn default_fail_mode() -> String { "fail_open".to_string() }
fn default_max_body() -> usize { 2_097_152 }
fn default_max_depth() -> usize { 16 }
fn default_oas_mode() -> String { "shadow".to_string() }
fn default_hmac_window() -> i64 { 300 }
fn default_true() -> bool { true }
fn default_cb_threshold() -> u32 { 5 }
fn default_cb_open() -> u64 { 30 }
fn default_connect_ms() -> u64 { 1500 }
fn default_read_ms() -> u64 { 8000 }
fn default_write_ms() -> u64 { 5000 }
fn default_retries() -> u32 { 2 }
fn default_attest_mode() -> String { "off".to_string() }
fn default_nonce_ttl() -> u64 { 180 }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouteRule {
    #[serde(default)]
    pub service_id: Option<String>,
    pub tenant_slug: String,
    pub service_slug: String,
    pub path_prefix: String,
    #[serde(default)]
    pub upstream_base_url: String,
    pub upstream_pool: Vec<String>,
    pub load_balancer: String,
    pub rate_limit_rpm: isize,
    pub converter_mode: String,
    pub oauth_required: bool,
    pub mesh_mtls_spiffe: Option<String>,
    #[serde(default)]
    pub kill_switch_enabled: bool,
    #[serde(default = "default_retry_after")]
    pub kill_switch_retry_after_sec: u32,
    #[serde(default = "default_rl_strategy")]
    pub rate_limit_key_strategy: String,
    #[serde(default = "default_fail_mode")]
    pub redis_fail_mode: String,
    #[serde(default = "default_max_body")]
    pub max_body_bytes: usize,
    #[serde(default = "default_max_depth")]
    pub max_json_depth: usize,
    #[serde(default)]
    pub ip_allowlist_cidrs: Vec<String>,
    #[serde(default)]
    pub ip_denylist_cidrs: Vec<String>,
    #[serde(default = "default_oas_mode")]
    pub oas_validation_mode: String,
    #[serde(default)]
    pub hmac_snap_enabled: bool,
    #[serde(default = "default_hmac_window")]
    pub hmac_timestamp_window_sec: i64,
    #[serde(default)]
    pub idempotency_required: bool,
    #[serde(default = "default_true")]
    pub pii_scrubbing_enabled: bool,
    #[serde(default)]
    pub response_cache_ttl_sec: u64,
    #[serde(default = "default_cb_threshold")]
    pub cb_failure_threshold: u32,
    #[serde(default = "default_cb_open")]
    pub cb_open_seconds: u64,
    #[serde(default = "default_connect_ms")]
    pub connect_timeout_ms: u64,
    #[serde(default = "default_read_ms")]
    pub read_timeout_ms: u64,
    #[serde(default = "default_write_ms")]
    pub write_timeout_ms: u64,
    #[serde(default = "default_retries")]
    pub safe_retry_max_attempts: u32,
    #[serde(default)]
    pub required_scopes: Vec<String>,
    #[serde(default)]
    pub policy_flows: Vec<PolicyFlow>,
    #[serde(default)]
    pub cors_policy: Option<CorsPolicy>,
    #[serde(default = "default_attest_mode")]
    pub mobile_attestation_mode: String,
    #[serde(default)]
    pub android_package_names: Vec<String>,
    #[serde(default)]
    pub android_cert_sha256_digests: Vec<String>,
    #[serde(default)]
    pub android_require_strong_integrity: bool,
    #[serde(default)]
    pub ios_team_id: String,
    #[serde(default)]
    pub ios_bundle_ids: Vec<String>,
    #[serde(default = "default_nonce_ttl")]
    pub attestation_nonce_ttl_sec: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct GatewayRuntimeConfig {
    pub routes: Vec<RouteRule>,
}

impl GatewayRuntimeConfig {
    pub fn load_or_default(path: &str) -> Self {
        std::fs::read_to_string(path)
            .ok()
            .and_then(|raw| serde_yaml::from_str(&raw).ok())
            .unwrap_or_default()
    }
}

/// Resolves an upstream pool entry + upstream_base_url into (host:port, use_tls, sni_host).
/// Uses TLS only when the entry or upstream_base_url explicitly specifies https://.
fn resolve_upstream_target(entry: &str, upstream_base_url: &str) -> (String, bool, String) {
    let trimmed = entry.trim();
    let base_trimmed = upstream_base_url.trim();
    let (scheme_https, without_scheme) = if let Some(rest) = trimmed.strip_prefix("https://") {
        (true, rest)
    } else if let Some(rest) = trimmed.strip_prefix("http://") {
        (false, rest)
    } else if base_trimmed.starts_with("https://") {
        (true, trimmed)
    } else {
        (false, trimmed)
    };

    let authority = without_scheme.split('/').next().unwrap_or(without_scheme);
    let (host_part, addr) = if authority.contains(':') {
        let host = authority
            .rsplit_once(':')
            .map(|(h, _)| h)
            .unwrap_or(authority);
        (host.to_string(), authority.to_string())
    } else {
        let default_port = if scheme_https { 443 } else { 80 };
        (authority.to_string(), format!("{}:{}", authority, default_port))
    };

    (addr, scheme_https, host_part)
}

fn extract_base_path(upstream_base_url: &str) -> String {
    let trimmed = upstream_base_url.trim().trim_end_matches('/');
    let after_scheme = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .unwrap_or(trimmed);
    match after_scheme.find('/') {
        Some(idx) => {
            let p = after_scheme[idx..].trim_end_matches('/');
            if p.is_empty() {
                String::new()
            } else {
                p.to_string()
            }
        }
        None => String::new(),
    }
}

/// Strips the gateway context_path prefix from an incoming path while preserving leading slash.
fn strip_context_prefix(full_path: &str, context_prefix: &str, upstream_base_url: &str) -> String {
    let clean_prefix = context_prefix.trim_end_matches('/');
    let stripped = if clean_prefix.is_empty() || clean_prefix == "/" {
        if full_path.starts_with('/') {
            full_path.to_string()
        } else {
            format!("/{}", full_path)
        }
    } else if let Some(rest) = full_path.strip_prefix(clean_prefix) {
        if rest.is_empty() {
            "/".to_string()
        } else if rest.starts_with('/') {
            rest.to_string()
        } else {
            format!("/{}", rest)
        }
    } else if full_path.starts_with('/') {
        full_path.to_string()
    } else {
        format!("/{}", full_path)
    };

    let base_path = extract_base_path(upstream_base_url);
    if base_path.is_empty() {
        stripped
    } else if stripped == "/" {
        base_path
    } else {
        format!("{}{}", base_path, stripped)
    }
}

pub struct ProxyContext {
    pub trace_id: String,
    pub started_at: Instant,
    pub normalized_path: String,
    pub method: String,
    pub verified_sub: String,
    pub matched_route: Option<RouteRule>,
    pub remaining_quota: isize,
    pub selected_upstream: String,
    pub buffered_req_body: Vec<u8>,
    pub buffered_resp_body: Vec<u8>,
    pub cache_key: Option<String>,
    pub attested_platform: Option<String>,
    pub response_status: u16,
    pub request_origin: Option<String>,
    pub matched_cors: Option<CorsPolicy>,
    pub applied_policies: Vec<String>,
    pub verified_client_dn: Option<String>,
    pub verified_client_fp: Option<String>,
    /// H-1: real client IP resolved from the downstream socket (+ trusted XFF chain).
    pub client_ip: Option<IpAddr>,
    /// H-3: body SHA-256 declared by the client inside the signed HMAC-SNAP canonical string.
    pub hmac_body_sha256: Option<String>,
}

pub struct AegisGatewayProxy {
    config: Arc<ArcSwap<GatewayRuntimeConfig>>,
    datastores: Arc<HostDatastores>,
    jwt_verifier: Arc<JwtVerifier>,
    mobile_attest_verifier: Arc<MobileAttestationVerifier>,
    circuit_breakers: Arc<CircuitBreakerRegistry>,
    audit_logger: BoundedAuditLogger,
    metrics: Arc<GatewayMetrics>,
    rate_limiter: Rate,
    rr_counters: parking_lot::Mutex<HashMap<String, usize>>,
    trusted_proxies: Vec<IpNet>,
    internal_signing_secret: Vec<u8>,
    hmac_snap_secret: Option<Vec<u8>>,
    oauth_hs256_secret: Option<Vec<u8>>,
    oauth_issuer: String,
    oauth_audience: Option<String>,
    mtls_proxy_secret: Option<Vec<u8>>,
}

impl AegisGatewayProxy {
    pub fn new(
        config: Arc<ArcSwap<GatewayRuntimeConfig>>,
        datastores: Arc<HostDatastores>,
        metrics: Arc<GatewayMetrics>,
        audit_logger: BoundedAuditLogger,
    ) -> Self {
        let trusted_proxies = std::env::var("AEGIS_TRUSTED_PROXY_CIDRS")
            .unwrap_or_else(|_| "127.0.0.1/32,10.0.0.0/8,172.16.0.0/12".to_string())
            .split(',')
            .filter_map(|s| s.trim().parse::<IpNet>().ok())
            .collect();

        let internal_signing_secret = std::env::var("AEGIS_INTERNAL_IDENTITY_SECRET")
            .unwrap_or_else(|_| Uuid::new_v4().to_string())
            .into_bytes();

        let hmac_snap_secret = std::env::var("AEGIS_HMAC_SNAP_SECRET")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .map(String::into_bytes);

        let oauth_hs256_secret = std::env::var("AEGIS_JWT_HS256_SECRET")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .map(String::into_bytes);
        let oauth_issuer = std::env::var("AEGIS_JWT_ISSUER")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| "https://api-gateway.arahint.id".to_string());
        let oauth_audience = std::env::var("AEGIS_JWT_AUDIENCE")
            .ok()
            .filter(|v| !v.trim().is_empty());
        let mtls_proxy_secret = std::env::var("AEGIS_MTLS_PROXY_SECRET")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .map(String::into_bytes);

        Self {
            config,
            datastores,
            jwt_verifier: Arc::new(JwtVerifier::from_env()),
            mobile_attest_verifier: Arc::new(MobileAttestationVerifier::from_env()),
            circuit_breakers: Arc::new(CircuitBreakerRegistry::new()),
            audit_logger,
            metrics,
            rate_limiter: Rate::new(Duration::from_secs(60)),
            rr_counters: parking_lot::Mutex::new(HashMap::new()),
            trusted_proxies,
            internal_signing_secret,
            hmac_snap_secret,
            oauth_hs256_secret,
            oauth_issuer,
            oauth_audience,
            mtls_proxy_secret,
        }
    }

    fn match_route(&self, normalized_path: &str) -> Option<RouteRule> {
        let cfg = self.config.load();
        cfg.routes
            .iter()
            .find(|r| {
                // M-7: match on path segment boundaries so "/api" never matches "/apievil".
                let prefix = r.path_prefix.trim_end_matches('/');
                prefix.is_empty()
                    || normalized_path == prefix
                    || normalized_path
                        .strip_prefix(prefix)
                        .map(|rest| rest.starts_with('/'))
                        .unwrap_or(false)
            })
            .cloned()
    }

    async fn send_problem(
        &self,
        session: &mut Session,
        ctx: &mut ProxyContext,
        status: u16,
        code: &str,
        title: &str,
        detail: &str,
        extra_headers: &[(&'static str, String)],
    ) -> Result<bool> {
        ctx.response_status = status;
        let body = build_rfc9457_body(status, code, title, detail, &ctx.normalized_path, &ctx.trace_id);
        let mut resp = ResponseHeader::build(status, None)?;
        resp.insert_header("Content-Type", "application/problem+json; charset=utf-8")?;
        resp.insert_header("X-Request-Id", ctx.trace_id.as_str())?;
        resp.insert_header("Content-Length", body.len().to_string())?;
        if let Some(ref cors) = ctx.matched_cors {
            if let Some(allow_origin) = evaluate_cors_origin(cors, ctx.request_origin.as_deref()) {
                resp.insert_header("Access-Control-Allow-Origin", allow_origin)?;
                resp.insert_header("Vary", "Origin")?;
                if cors.allow_credentials {
                    resp.insert_header("Access-Control-Allow-Credentials", "true")?;
                }
            }
        }
        for (k, v) in extra_headers {
            resp.insert_header(*k, v.as_str())?;
        }
        session.write_response_header(Box::new(resp), false).await?;
        session.write_response_body(Some(Bytes::from(body)), true).await?;
        Ok(true)
    }
}

#[async_trait]
impl ProxyHttp for AegisGatewayProxy {
    type CTX = ProxyContext;

    fn new_ctx(&self) -> Self::CTX {
        ProxyContext {
            trace_id: Uuid::new_v4().to_string(),
            started_at: Instant::now(),
            normalized_path: "/".to_string(),
            method: "GET".to_string(),
            verified_sub: "anonymous".to_string(),
            matched_route: None,
            remaining_quota: 0,
            selected_upstream: String::new(),
            buffered_req_body: Vec::new(),
            buffered_resp_body: Vec::new(),
            cache_key: None,
            attested_platform: None,
            response_status: 200,
            request_origin: None,
            matched_cors: None,
            applied_policies: Vec::new(),
            verified_client_dn: None,
            verified_client_fp: None,
            client_ip: None,
            hmac_body_sha256: None,
        }
    }

    async fn request_filter(&self, session: &mut Session, ctx: &mut Self::CTX) -> Result<bool> {
        let req_hdr = session.req_header();
        ctx.method = req_hdr.method.as_str().to_string();
        if let Some(incoming_id) = req_hdr.headers.get("x-request-id").and_then(|v| v.to_str().ok()) {
            // L-1: only accept a bounded, safe charset from clients (prevents log/header injection).
            if incoming_id.len() <= 64
                && !incoming_id.is_empty()
                && incoming_id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
            {
                ctx.trace_id = incoming_id.to_string();
            }
        }

        // Stage 1: Anti-Smuggling header guard (reject conflicting Content-Length + Transfer-Encoding)
        if req_hdr.headers.contains_key("content-length")
            && req_hdr.headers.contains_key("transfer-encoding")
        {
            return self
                .send_problem(
                    session,
                    ctx,
                    400,
                    "http-smuggling-guard",
                    "Bad Request",
                    "Conflicting Content-Length and Transfer-Encoding headers rejected",
                    &[],
                )
                .await;
        }

        // Stage 2: Path Normalization & Anti-Bypass Routing
        let raw_path = req_hdr.uri.path().to_string();
        let normalized = match normalize_request_path(&raw_path) {
            Ok(p) => p,
            Err(reason) => {
                return self
                    .send_problem(session, ctx, 400, "invalid-path", "Malformed Path", reason, &[])
                    .await;
            }
        };
        ctx.normalized_path = normalized.clone();

        // Built-in Mobile App Attestation Challenge Nonce Endpoint (single-use Redis TTL)
        if normalized == "/_aegis/attestation/challenge" && ctx.method == "GET" {
            // M-6: throttle unauthenticated nonce issuance per client IP.
            let challenge_peer = session
                .client_addr()
                .and_then(|a| a.as_inet())
                .map(|sa| sa.ip())
                .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
            let challenge_xff = req_hdr
                .headers
                .get("x-forwarded-for")
                .and_then(|v| v.to_str().ok());
            let challenge_ip =
                resolve_client_ip(challenge_peer, challenge_xff, &self.trusted_proxies);
            let challenge_bucket = format!("attest:challenge:{}", challenge_ip);
            let challenge_count = match self.datastores.check_redis_rate_limit(&challenge_bucket).await {
                Some(c) => c,
                None => self.rate_limiter.observe(&challenge_bucket, 1),
            };
            if challenge_count > 60 {
                return self
                    .send_problem(
                        session,
                        ctx,
                        429,
                        "rate-limit-exceeded",
                        "Too Many Requests",
                        "Too many attestation challenge requests from this client IP",
                        &[("Retry-After", "60".to_string())],
                    )
                    .await;
            }
            let nonce = format!("att_{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
            let ttl_sec: u64 = 180;
            let _ = self.datastores.issue_attestation_nonce(&nonce, ttl_sec).await;
            let body = serde_json::json!({
                "challenge": nonce,
                "expires_in_sec": ttl_sec,
                "supported_providers": ["google_play_integrity", "apple_app_attest"]
            })
            .to_string();
            let mut resp = ResponseHeader::build(200, None)?;
            resp.insert_header("Content-Type", "application/json; charset=utf-8")?;
            resp.insert_header("Cache-Control", "no-store")?;
            resp.insert_header("X-Request-Id", ctx.trace_id.as_str())?;
            resp.insert_header("Content-Length", body.len().to_string())?;
            session.write_response_header(Box::new(resp), false).await?;
            session.write_response_body(Some(Bytes::from(body)), true).await?;
            return Ok(true);
        }

        // Built-in Gateway Health Endpoint on Data Plane (:8131)
        if normalized == "/healthz" && (ctx.method == "GET" || ctx.method == "HEAD") {
            let body = r#"{"service":"aegisgate-proxy","status":"ok","pqc_kex":"X25519MLKEM768"}"#;
            let mut resp = ResponseHeader::build(200, None)?;
            resp.insert_header("Content-Type", "application/json; charset=utf-8")?;
            resp.insert_header("Cache-Control", "no-store")?;
            resp.insert_header("X-Request-Id", ctx.trace_id.as_str())?;
            resp.insert_header("Content-Length", body.len().to_string())?;
            session.write_response_header(Box::new(resp), ctx.method == "HEAD").await?;
            if ctx.method != "HEAD" {
                session.write_response_body(Some(Bytes::from_static(body.as_bytes())), true).await?;
            }
            return Ok(true);
        }

        // Built-in OAuth2 Authorization Server Metadata
        if normalized == "/.well-known/oauth-authorization-server" && ctx.method == "GET" {
            let body = serde_json::json!({
                "issuer": self.oauth_issuer,
                "token_endpoint": format!("{}/oauth/token", self.oauth_issuer.trim_end_matches('/')),
                "grant_types_supported": ["client_credentials"],
                "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post"],
                "response_types_supported": ["token"]
            })
            .to_string();
            let mut resp = ResponseHeader::build(200, None)?;
            resp.insert_header("Content-Type", "application/json; charset=utf-8")?;
            resp.insert_header("Cache-Control", "no-store")?;
            resp.insert_header("Content-Length", body.len().to_string())?;
            session.write_response_header(Box::new(resp), false).await?;
            session.write_response_body(Some(Bytes::from(body)), true).await?;
            return Ok(true);
        }

        // Built-in Real OAuth2 Token Endpoint (POST /oauth/token — grant_type=client_credentials)
        if normalized == "/oauth/token" && ctx.method == "POST" {
            let Some(ref secret_bytes) = self.oauth_hs256_secret else {
                return self
                    .send_problem(
                        session,
                        ctx,
                        503,
                        "oauth-not-configured",
                        "Service Unavailable",
                        "AEGIS_JWT_HS256_SECRET is not configured on gateway",
                        &[],
                    )
                    .await;
            };
            let basic_auth = session
                .req_header()
                .headers
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.strip_prefix("Basic "))
                .map(str::to_string);

            let mut body_bytes = Vec::new();
            while let Ok(Some(chunk)) = session.read_request_body().await {
                if body_bytes.len() + chunk.len() > 16_384 {
                    break;
                }
                body_bytes.extend_from_slice(&chunk);
            }
            let body_str = std::str::from_utf8(&body_bytes).unwrap_or("");
            let mut grant_type = String::new();
            let mut client_id = String::new();
            let mut client_secret = String::new();
            let mut requested_scope = String::new();

            if let Some(b64) = basic_auth {
                if let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(b64.trim()) {
                    if let Ok(pair) = std::str::from_utf8(&decoded) {
                        if let Some((cid, csec)) = pair.split_once(':') {
                            client_id = cid.trim().to_string();
                            client_secret = csec.trim().to_string();
                        }
                    }
                }
            }

            if body_str.trim_start().starts_with('{') {
                if let Ok(json) = serde_json::from_str::<serde_json::Value>(body_str) {
                    if let Some(g) = json.get("grant_type").and_then(|v| v.as_str()) {
                        grant_type = g.to_string();
                    }
                    if client_id.is_empty() {
                        client_id = json.get("client_id").and_then(|v| v.as_str()).unwrap_or("").to_string();
                    }
                    if client_secret.is_empty() {
                        client_secret = json.get("client_secret").and_then(|v| v.as_str()).unwrap_or("").to_string();
                    }
                    requested_scope = json.get("scope").and_then(|v| v.as_str()).unwrap_or("").to_string();
                }
            } else {
                for part in body_str.split('&') {
                    if let Some((k, v)) = part.split_once('=') {
                        let decoded_v = v.replace('+', " ");
                        match k {
                            "grant_type" => grant_type = decoded_v,
                            "client_id" if client_id.is_empty() => client_id = decoded_v,
                            "client_secret" if client_secret.is_empty() => client_secret = decoded_v,
                            "scope" => requested_scope = decoded_v,
                            _ => {}
                        }
                    }
                }
            }

            if grant_type != "client_credentials" {
                return self
                    .send_problem(session, ctx, 400, "unsupported-grant-type", "Bad Request", "Only grant_type=client_credentials is supported", &[])
                    .await;
            }
            if client_id.is_empty() || client_secret.is_empty() {
                return self
                    .send_problem(session, ctx, 401, "invalid-client", "Unauthorized", "Missing client_id or client_secret", &[])
                    .await;
            }

            let Some((tenant_slug, allowed_scopes, _name)) = self
                .datastores
                .verify_oauth_client_credentials(&client_id, &client_secret)
                .await
            else {
                return self
                    .send_problem(session, ctx, 401, "invalid-client", "Unauthorized", "Invalid or revoked OAuth2 client credentials", &[])
                    .await;
            };

            let granted_scopes: Vec<String> = if requested_scope.trim().is_empty() {
                allowed_scopes.clone()
            } else {
                let req_list: Vec<&str> = requested_scope.split_whitespace().collect();
                for s in &req_list {
                    if !allowed_scopes.iter().any(|a| a == *s) {
                        return self
                            .send_problem(session, ctx, 400, "invalid-scope", "Bad Request", "Requested scope exceeds registered client scopes", &[])
                            .await;
                    }
                }
                req_list.into_iter().map(str::to_string).collect()
            };

            let now_ts = Utc::now().timestamp() as usize;
            let expires_in = 3600usize;
            let scope_str = granted_scopes.join(" ");
            let mut claims = serde_json::json!({
                "sub": client_id,
                "jti": Uuid::new_v4().to_string(),
                "tenant_id": tenant_slug,
                "scope": scope_str,
                "iss": self.oauth_issuer,
                "iat": now_ts,
                "exp": now_ts + expires_in,
            });
            if let Some(ref aud) = self.oauth_audience {
                claims["aud"] = serde_json::Value::String(aud.clone());
            }

            let Ok(token) = encode(
                &Header::new(Algorithm::HS256),
                &claims,
                &EncodingKey::from_secret(secret_bytes),
            ) else {
                return self
                    .send_problem(session, ctx, 500, "token-sign-error", "Internal Server Error", "Failed to sign JWT token", &[])
                    .await;
            };

            ctx.response_status = 200;
            let body = serde_json::json!({
                "access_token": token,
                "token_type": "Bearer",
                "expires_in": expires_in,
                "scope": scope_str,
                "tenant_id": tenant_slug,
            })
            .to_string();
            let mut resp = ResponseHeader::build(200, None)?;
            resp.insert_header("Content-Type", "application/json; charset=utf-8")?;
            resp.insert_header("Cache-Control", "no-store")?;
            resp.insert_header("Pragma", "no-cache")?;
            resp.insert_header("X-Request-Id", ctx.trace_id.as_str())?;
            resp.insert_header("Content-Length", body.len().to_string())?;
            session.write_response_header(Box::new(resp), false).await?;
            session.write_response_body(Some(Bytes::from(body)), true).await?;
            return Ok(true);
        }

        // Lockdown internal diagnostic paths on public edge listener
        if matches!(normalized.as_str(), "/metrics" | "/debug" | "/swagger" | "/openapi.json") {
            return self
                .send_problem(
                    session,
                    ctx,
                    404,
                    "not-found",
                    "Not Found",
                    "Requested route does not exist",
                    &[],
                )
                .await;
        }

        let Some(route) = self.match_route(&normalized) else {
            if normalized == "/" && (ctx.method == "GET" || ctx.method == "HEAD") {
                let body = r#"{"service":"aegisgate-proxy","status":"ok","pqc_kex":"X25519MLKEM768"}"#;
                let mut resp = ResponseHeader::build(200, None)?;
                resp.insert_header("Content-Type", "application/json; charset=utf-8")?;
                resp.insert_header("Cache-Control", "no-store")?;
                resp.insert_header("X-Request-Id", ctx.trace_id.as_str())?;
                resp.insert_header("Content-Length", body.len().to_string())?;
                session.write_response_header(Box::new(resp), ctx.method == "HEAD").await?;
                if ctx.method != "HEAD" {
                    session.write_response_body(Some(Bytes::from_static(body.as_bytes())), true).await?;
                }
                return Ok(true);
            }
            return self
                .send_problem(
                    session,
                    ctx,
                    404,
                    "route-not-found",
                    "Route Not Found",
                    "No active API route matched this context path",
                    &[],
                )
                .await;
        };

        // Capture incoming Origin for CORS enforcement & handle OPTIONS preflight directly
        let req_origin = session
            .req_header()
            .headers
            .get("origin")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        ctx.request_origin = req_origin.clone();
        ctx.matched_cors = route.cors_policy.clone();

        if ctx.method == "OPTIONS" {
            if let Some(ref cors) = route.cors_policy {
                if let Some(allow_origin) = evaluate_cors_origin(cors, req_origin.as_deref()) {
                    let mut resp = ResponseHeader::build(204, None)?;
                    resp.insert_header("Access-Control-Allow-Origin", allow_origin)?;
                    resp.insert_header("Vary", "Origin")?;
                    if !cors.allow_methods.is_empty() {
                        resp.insert_header("Access-Control-Allow-Methods", cors.allow_methods.join(", "))?;
                    }
                    if !cors.allow_headers.is_empty() {
                        resp.insert_header("Access-Control-Allow-Headers", cors.allow_headers.join(", "))?;
                    }
                    if cors.allow_credentials {
                        resp.insert_header("Access-Control-Allow-Credentials", "true")?;
                    }
                    if cors.max_age_sec > 0 {
                        resp.insert_header("Access-Control-Max-Age", cors.max_age_sec.to_string())?;
                    }
                    ctx.response_status = 204;
                    session.write_response_header(Box::new(resp), true).await?;
                    return Ok(true);
                }
            }
        }

        // Snapshot request headers into owned values before any mutable session calls (send_problem)
        let (xff_owned, cl_owned, auth_hdr, api_key_hdr, hmac_sig_owned, hmac_ts_owned, idem_key_owned, play_token, play_pkg, ios_assertion, ios_key_id, ios_bundle, ios_challenge, ios_counter, mtls_proxy_secret_hdr, client_cert_verify_hdr, client_cert_dn_hdr, client_cert_fp_hdr) = {
            let h = &session.req_header().headers;
            let get = |k: &str| h.get(k).and_then(|v| v.to_str().ok()).map(str::to_string);
            (
                get("x-forwarded-for"),
                get("content-length").and_then(|s| s.parse::<usize>().ok()),
                get("authorization"),
                get("x-api-key"),
                get("x-signature"),
                get("x-timestamp"),
                get("idempotency-key"),
                get("x-play-integrity-token"),
                get("x-android-package"),
                get("x-apple-app-attest-assertion"),
                get("x-apple-app-attest-key-id"),
                get("x-ios-bundle-id"),
                get("x-apple-app-attest-challenge"),
                get("x-apple-app-attest-counter"),
                get("x-aegis-proxy-secret"),
                get("x-client-cert-verify"),
                get("x-client-cert-dn"),
                get("x-client-cert-fingerprint"),
            )
        };
        let query_owned: String = session
            .req_header()
            .uri
            .query()
            .unwrap_or("")
            .to_string();
        let hmac_body_sha_owned: Option<String> = session
            .req_header()
            .headers
            .get("x-body-sha256")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty());

        // Stage 2b: Client <-> Gateway mTLS Enforcement (verified by Nginx edge TLS terminator)
        // Only enforced when AEGIS_MTLS_PROXY_SECRET is configured so existing routes do not suffer
        // accidental 403 outages before Nginx adds ssl_verify_client + X-Aegis-Proxy-Secret.
        if route.mesh_mtls_spiffe.is_some() {
            if let Some(expected_secret) = self.mtls_proxy_secret.as_deref() {
                let provided_secret = mtls_proxy_secret_hdr.as_deref().unwrap_or("").as_bytes();
                let secret_ok = provided_secret.len() == expected_secret.len()
                    && bool::from(provided_secret.ct_eq(expected_secret));
                let cert_ok = client_cert_verify_hdr
                    .as_deref()
                    .map(|v| v.trim().eq_ignore_ascii_case("SUCCESS"))
                    .unwrap_or(false);
                if !secret_ok || !cert_ok {
                    return self
                        .send_problem(
                            session,
                            ctx,
                            403,
                            "client-mtls-required",
                            "Client Certificate Required",
                            "Valid Client-to-Gateway mTLS certificate verified by edge proxy is required",
                            &[],
                        )
                        .await;
                }
                ctx.verified_client_dn = client_cert_dn_hdr.filter(|s| !s.trim().is_empty());
                ctx.verified_client_fp = client_cert_fp_hdr.filter(|s| !s.trim().is_empty());
                ctx.applied_policies.push("req:client-mtls".to_string());
            } else {
                tracing::debug!(
                    route = %route.path_prefix,
                    "Client mTLS toggle is ON, but AEGIS_MTLS_PROXY_SECRET is not set yet; skipping edge header enforcement"
                );
            }
        }

        // Stage 3: Emergency Kill-Switch / Maintenance Mode
        if route.kill_switch_enabled {
            return self
                .send_problem(
                    session,
                    ctx,
                    503,
                    "maintenance-kill-switch",
                    "Service Temporarily Unavailable",
                    "This API route is currently paused by an emergency kill-switch",
                    &[("Retry-After", route.kill_switch_retry_after_sec.to_string())],
                )
                .await;
        }

        // Stage 4: IP Allowlist/Denylist (honoring X-Forwarded-For only from trusted proxies)
        // H-1: use the real downstream peer address from Pingora instead of a hardcoded loopback
        // address, so X-Forwarded-For is only honored when the actual TCP peer is a trusted proxy.
        let peer_ip = session
            .client_addr()
            .and_then(|a| a.as_inet())
            .map(|sa| sa.ip())
            .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        let client_ip = resolve_client_ip(peer_ip, xff_owned.as_deref(), &self.trusted_proxies);
        ctx.client_ip = Some(client_ip);
        if !is_ip_allowed(client_ip, &route.ip_allowlist_cidrs, &route.ip_denylist_cidrs) {
            return self
                .send_problem(
                    session,
                    ctx,
                    403,
                    "ip-restricted",
                    "Forbidden",
                    "Client IP address is not allowed by gateway policy",
                    &[],
                )
                .await;
        }

        // Stage 5: Max Body Size Guard via Content-Length
        if let Some(cl_val) = cl_owned {
            if cl_val > route.max_body_bytes {
                return self
                    .send_problem(
                        session,
                        ctx,
                        413,
                        "payload-too-large",
                        "Payload Too Large",
                        "Request body exceeds route maximum body size policy",
                        &[],
                    )
                    .await;
            }
        }

        // Stage 6: AuthN (JWT JWKS / API Key / HMAC BI SNAP) + Instant Redis Revocation + Tenant Anti-Spoofing
        if route.oauth_required {

            let mut authenticated = false;

            if let Some(bearer) = auth_hdr.as_deref().and_then(|v| v.strip_prefix("Bearer ")) {
                match self.jwt_verifier.verify_bearer(bearer).await {
                    Ok(claims) => {
                        // H-5: is_token_revoked returns None when Redis failed -> fail closed.
                        match self.datastores.is_token_revoked(claims.jti.as_deref(), &claims.sub).await {
                            Some(true) => {
                                return self
                                    .send_problem(
                                        session,
                                        ctx,
                                        401,
                                        "token-revoked",
                                        "Unauthorized",
                                        "Access token has been revoked",
                                        &[],
                                    )
                                    .await;
                            }
                            None => {
                                return self
                                    .send_problem(
                                        session,
                                        ctx,
                                        503,
                                        "revocation-store-unavailable",
                                        "Service Unavailable",
                                        "Token revocation store unavailable; refusing request (fail-closed)",
                                        &[("Retry-After", "5".to_string())],
                                    )
                                    .await;
                            }
                            Some(false) => {}
                        }
                        if let Err(err) = enforce_tenant_anti_spoofing(
                            &route.tenant_slug,
                            claims.tenant_id.as_deref(),
                            &route.required_scopes,
                            claims.scope.as_deref(),
                        ) {
                            return self
                                .send_problem(session, ctx, 403, "tenant-or-scope-mismatch", "Forbidden", err, &[])
                                .await;
                        }
                        ctx.verified_sub = claims.sub;
                        authenticated = true;
                    }
                    Err(err) => {
                        return self
                            .send_problem(session, ctx, 401, "invalid-jwt", "Unauthorized", err, &[])
                            .await;
                    }
                }
            } else if let Some(raw_key) = api_key_hdr.as_deref() {
                if self.datastores.verify_api_key(raw_key, &route.tenant_slug).await {
                    // M-4: bucket/identity by the full SHA-256 of the key instead of its first
                    // 8 characters (which are identical for every issued ag_key_* credential).
                    ctx.verified_sub = format!("apikey:{}", sha256_hex(raw_key.as_bytes()));
                    authenticated = true;
                }
            }

            if !authenticated {
                return self
                    .send_problem(
                        session,
                        ctx,
                        401,
                        "authentication-required",
                        "Unauthorized",
                        "Valid OAuth2/JWT Bearer token or subscribed X-Api-Key is required",
                        &[],
                    )
                    .await;
            }
        }

        // Optional BI SNAP / Webhook HMAC Signature & Timestamp Window Check
        if route.hmac_snap_enabled {
            let sig = hmac_sig_owned.as_deref();
            let ts = hmac_ts_owned.as_deref();
            let Some(secret) = self.hmac_snap_secret.as_deref() else {
                return self
                    .send_problem(
                        session,
                        ctx,
                        503,
                        "hmac-not-configured",
                        "Service Unavailable",
                        "HMAC verification secret is not configured on gateway",
                        &[],
                    )
                    .await;
            };
            // H-3: sign method, normalized path, query string, SHA-256 of the body and timestamp
            // so query/body tampering invalidates the signature. X-Timestamp is mandatory.
            let string_to_sign = format!(
                "{}\n{}\n{}\n{}\n{}",
                ctx.method,
                normalized,
                query_owned,
                hmac_body_sha_owned.as_deref().unwrap_or(""),
                ts.unwrap_or_default()
            );
            match sig {
                Some(provided) => {
                    if let Err(err) = verify_hmac_snap_signature(
                        secret,
                        &string_to_sign,
                        provided,
                        ts,
                        route.hmac_timestamp_window_sec,
                        true,
                    ) {
                        return self
                            .send_problem(session, ctx, 401, "hmac-verification-failed", "Unauthorized", err, &[])
                            .await;
                    }
                    // H-3: single-use replay guard keyed by the signature + timestamp.
                    let replay_key = sha256_hex(format!("{}:{}", provided, ts.unwrap_or_default()).as_bytes());
                    let replay_ttl = (route.hmac_timestamp_window_sec.max(60) as u64) * 2;
                    match self.datastores.claim_hmac_replay(&replay_key, replay_ttl).await {
                        Some(true) => {}
                        Some(false) => {
                            return self
                                .send_problem(
                                    session,
                                    ctx,
                                    401,
                                    "hmac-replay-detected",
                                    "Unauthorized",
                                    "Duplicate signed request detected (replay)",
                                    &[],
                                )
                                .await;
                        }
                        None if route.redis_fail_mode == "fail_closed" => {
                            return self
                                .send_problem(
                                    session,
                                    ctx,
                                    503,
                                    "hmac-replay-store-unavailable",
                                    "Service Unavailable",
                                    "Replay protection store unavailable under fail-closed policy",
                                    &[("Retry-After", "5".to_string())],
                                )
                                .await;
                        }
                        None => {}
                    }
                    ctx.hmac_body_sha256 = hmac_body_sha_owned.clone();
                }
                None => {
                    return self
                        .send_problem(
                            session,
                            ctx,
                            401,
                            "missing-hmac-signature",
                            "Unauthorized",
                            "X-Signature and X-Timestamp headers are required for this route",
                            &[],
                        )
                        .await;
                }
            }
        }

        // Stage 6b: Mobile App Attestation (Google Play Integrity API & Apple App Attest)
        if route.mobile_attestation_mode != "off" {
            let policy = MobileAttestationPolicy {
                mode: route.mobile_attestation_mode.clone(),
                android_package_names: route.android_package_names.clone(),
                android_cert_sha256_digests: route.android_cert_sha256_digests.clone(),
                android_require_strong_integrity: route.android_require_strong_integrity,
                ios_team_id: route.ios_team_id.clone(),
                ios_bundle_ids: route.ios_bundle_ids.clone(),
                nonce_ttl_sec: route.attestation_nonce_ttl_sec,
            };

            let attest_result = if let (Some(tok), Some(pkg)) = (play_token.as_deref(), play_pkg.as_deref()) {
                self.mobile_attest_verifier
                    .verify_android_play_integrity(tok, pkg, &policy)
                    .await
            } else if let (Some(assertion), Some(kid), Some(bundle), Some(ch)) = (
                ios_assertion.as_deref(),
                ios_key_id.as_deref(),
                ios_bundle.as_deref(),
                ios_challenge.as_deref(),
            ) {
                self.mobile_attest_verifier.verify_ios_app_attest(
                    assertion,
                    kid,
                    bundle,
                    ch,
                    ios_counter.as_deref(),
                    &policy,
                )
            } else {
                Err("Missing Mobile App Attestation headers (X-Play-Integrity-Token or X-Apple-App-Attest-Assertion)".to_string())
            };

            let final_attest: std::result::Result<String, String> = match attest_result {
                Ok(res) => {
                    // Single-use nonce replay check via Host Redis
                    if let Some(false) = self.datastores.consume_attestation_nonce(&res.nonce).await {
                        Err("Attestation challenge nonce expired or already consumed (replay detected)".to_string())
                    } else if let (Some(kid), Some(cnt)) = (res.ios_key_id.as_deref(), res.ios_counter) {
                        if let Some(false) = self.datastores.advance_ios_attest_counter(kid, cnt).await {
                            Err("Apple App Attest assertion counter replay detected".to_string())
                        } else {
                            Ok(format!("{}:{}", res.platform, res.app_id))
                        }
                    } else {
                        Ok(format!("{}:{}", res.platform, res.app_id))
                    }
                }
                Err(reason) => Err(reason),
            };

            match final_attest {
                Ok(attested_tag) => {
                    ctx.attested_platform = Some(attested_tag);
                }
                Err(reason) => {
                    if route.mobile_attestation_mode == "enforce" {
                        return self
                            .send_problem(
                                session,
                                ctx,
                                403,
                                "mobile-attestation-failed",
                                "App Attestation Required",
                                &reason,
                                &[],
                            )
                            .await;
                    }
                    tracing::warn!(
                        trace_id = %ctx.trace_id,
                        route = %route.path_prefix,
                        reason = %reason,
                        "Mobile App Attestation shadow mode violation"
                    );
                }
            }
        }

        // Stage 7: Idempotency-Key Replay Guard (for financial POST / webhooks)
        if route.idempotency_required && ctx.method == "POST" {
            let idem_key = idem_key_owned.as_deref();
            match idem_key {
                Some(key) if !key.trim().is_empty() => {
                    // M-15: scope the idempotency key to the authenticated subject as well so
                    // two different clients cannot collide/consume each other's keys.
                    let scoped_key = format!("{}:{}", ctx.verified_sub, key.trim());
                    match self.datastores.claim_idempotency_key(&route.tenant_slug, &scoped_key, 86400).await {
                        Some(true) => {}
                        Some(false) => {
                            return self
                                .send_problem(
                                    session,
                                    ctx,
                                    409,
                                    "idempotency-replay",
                                    "Conflict",
                                    "Duplicate Idempotency-Key detected; request already processed",
                                    &[],
                                )
                                .await;
                        }
                        None if route.redis_fail_mode == "fail_closed" => {
                            return self
                                .send_problem(
                                    session,
                                    ctx,
                                    503,
                                    "idempotency-store-unavailable",
                                    "Service Unavailable",
                                    "Idempotency store unavailable under fail-closed policy",
                                    &[("Retry-After", "5".to_string())],
                                )
                                .await;
                        }
                        None => {}
                    }
                }
                _ => {
                    return self
                        .send_problem(
                            session,
                            ctx,
                            400,
                            "missing-idempotency-key",
                            "Bad Request",
                            "Idempotency-Key header is required on this endpoint",
                            &[],
                        )
                        .await;
                }
            }
        }

        // Stage 8: NAT-Safe Multi-Strategy Rate Limiter with Fail-Open vs Fail-Closed Policy
        let rl_bucket = match route.rate_limit_key_strategy.as_str() {
            "jwt_sub_tenant" => format!("{}:{}:{}", route.tenant_slug, route.service_slug, ctx.verified_sub),
            "api_key" => format!("{}:key:{}", route.tenant_slug, ctx.verified_sub),
            "client_ip" => format!("{}:ip:{}", route.tenant_slug, client_ip),
            _ => format!("{}:{}", route.tenant_slug, route.service_slug),
        };

        let curr_rate = match self.datastores.check_redis_rate_limit(&rl_bucket).await {
            Some(redis_count) => redis_count,
            None => {
                if route.redis_fail_mode == "fail_closed" {
                    return self
                        .send_problem(
                            session,
                            ctx,
                            503,
                            "rate-limiter-unavailable",
                            "Service Unavailable",
                            "Distributed rate limiter unavailable under fail-closed security policy",
                            &[("Retry-After", "10".to_string())],
                        )
                        .await;
                }
                self.rate_limiter.observe(&rl_bucket, 1)
            }
        };

        if curr_rate > route.rate_limit_rpm {
            self.metrics.inc_rate_limited();
            return self
                .send_problem(
                    session,
                    ctx,
                    429,
                    "rate-limit-exceeded",
                    "Too Many Requests",
                    "Rate limit exceeded for this client identity",
                    &[
                        ("X-RateLimit-Limit", route.rate_limit_rpm.to_string()),
                        ("X-RateLimit-Remaining", "0".to_string()),
                        ("Retry-After", "60".to_string()),
                    ],
                )
                .await;
        }

        // Stage 9: Response cache is intentionally disabled.
        // M-5: the previous lookup used a cache key of only `tenant:path` (no query string, no
        // subject identity) and nothing ever wrote to the cache. Serving such a key would leak
        // one user's response to another, so the lookup was removed until a safe implementation
        // (key = tenant + route + query + verified subject) exists.
        ctx.cache_key = None;

        ctx.remaining_quota = (route.rate_limit_rpm - curr_rate).max(0);
        ctx.matched_route = Some(route);
        Ok(false)
    }

    async fn request_body_filter(
        &self,
        session: &mut Session,
        body: &mut Option<Bytes>,
        end_of_stream: bool,
        ctx: &mut Self::CTX,
    ) -> Result<()> {
        if let Some(route) = &ctx.matched_route {
            let req_policies = collect_matching_policies(
                &route.policy_flows,
                &route.path_prefix,
                &ctx.normalized_path,
                &ctx.method,
                "REQUEST",
            );
            let should_transform = has_body_transform_policy(&req_policies);

            if let Some(chunk) = body.as_ref() {
                if ctx.buffered_req_body.len() + chunk.len() <= route.max_body_bytes {
                    ctx.buffered_req_body.extend_from_slice(chunk);
                    if should_transform {
                        body.take();
                    }
                } else {
                    let _ = session.respond_error(413).await;
                    return Ok(());
                }
            }
            if end_of_stream && !ctx.buffered_req_body.is_empty() {
                if let Err(err) =
                    check_json_threat(&ctx.buffered_req_body, route.max_body_bytes, route.max_json_depth)
                {
                    if route.oas_validation_mode == "enforce" {
                        let _ = session.respond_error(400).await;
                        return Ok(());
                    } else if route.oas_validation_mode == "shadow" {
                        tracing::warn!(
                            trace_id = %ctx.trace_id,
                            reason = err,
                            "OAS/JSON threat policy shadow warning"
                        );
                    }
                }
                if should_transform {
                    let (transformed, _ct, applied) = execute_body_policies(
                        &req_policies,
                        &ctx.buffered_req_body,
                        &route.tenant_slug,
                        &ctx.trace_id,
                    );
                    for name in applied {
                        ctx.applied_policies.push(format!("req:{}", name));
                    }
                    *body = Some(Bytes::from(transformed));
                }
            }

            // H-3: verify the signed body digest once the full request body is buffered.
            if end_of_stream && route.hmac_snap_enabled {
                let declared = ctx.hmac_body_sha256.clone().unwrap_or_default();
                let actual = sha256_hex(&ctx.buffered_req_body);
                let mismatch = if declared.is_empty() {
                    !ctx.buffered_req_body.is_empty()
                } else {
                    declared.len() != actual.len()
                        || !bool::from(declared.as_bytes().ct_eq(actual.as_bytes()))
                };
                if mismatch {
                    let _ = session.respond_error(401).await;
                    return Ok(());
                }
            }
        }
        Ok(())
    }

    async fn upstream_peer(
        &self,
        _session: &mut Session,
        ctx: &mut Self::CTX,
    ) -> Result<Box<HttpPeer>> {
        let route = ctx.matched_route.as_ref().expect("route matched in filter");
        let mut counters = self.rr_counters.lock();
        let idx = counters.entry(route.service_slug.clone()).or_insert(0);

        // Pick first healthy upstream whose circuit breaker is not OPEN
        let mut chosen = route.upstream_pool[*idx % route.upstream_pool.len()].clone();
        for offset in 0..route.upstream_pool.len() {
            let candidate = &route.upstream_pool[(*idx + offset) % route.upstream_pool.len()];
            if !self.circuit_breakers.is_open(candidate) {
                chosen = candidate.clone();
                break;
            }
            self.metrics.inc_circuit_open();
        }
        *idx = idx.wrapping_add(1);

        let (upstream_addr, use_tls, sni_host) =
            resolve_upstream_target(&chosen, &route.upstream_base_url);
        ctx.selected_upstream = upstream_addr.clone();

        let mut peer = Box::new(HttpPeer::new(upstream_addr.as_str(), use_tls, sni_host));
        peer.options.connection_timeout = Some(Duration::from_millis(route.connect_timeout_ms));
        peer.options.read_timeout = Some(Duration::from_millis(route.read_timeout_ms));
        peer.options.write_timeout = Some(Duration::from_millis(route.write_timeout_ms));
        Ok(peer)
    }

    async fn upstream_request_filter(
        &self,
        _session: &mut Session,
        upstream_request: &mut RequestHeader,
        ctx: &mut Self::CTX,
    ) -> Result<()> {
        // Header Sanitization: strip untrusted client-supplied identity & edge mTLS headers before re-injecting verified claims
        for spoofable in [
            "x-tenant-id",
            "x-aegis-tenant",
            "x-verified-sub",
            "x-aegis-internal-sig",
            "x-aegis-app-attested",
            "x-forwarded-user",
            "x-aegis-proxy-secret",
            "x-client-cert-verify",
            "x-client-cert-dn",
            "x-client-cert-fingerprint",
            "x-verified-client-cert-dn",
            "x-verified-client-cert-fingerprint",
        ] {
            upstream_request.remove_header(spoofable);
        }

        // L-3: never forward client-controlled forwarding headers to the upstream.
        upstream_request.remove_header("forwarded");
        upstream_request.remove_header("x-forwarded-for");
        upstream_request.remove_header("x-real-ip");
        if let Some(ip) = ctx.client_ip {
            let _ = upstream_request.insert_header("X-Forwarded-For", ip.to_string());
        }

        if let Some(route) = &ctx.matched_route {
            // Strip gateway context_path prefix so upstream receives its real relative endpoint path
            // M-7: forward the normalized path (never the raw client path) to the upstream.
            let stripped_path = strip_context_prefix(
                &ctx.normalized_path,
                &route.path_prefix,
                &route.upstream_base_url,
            );
            let rewritten_uri_str = match upstream_request.uri.query() {
                Some(q) if !q.is_empty() => format!("{}?{}", stripped_path, q),
                _ => stripped_path,
            };
            if let Ok(rewritten_uri) = rewritten_uri_str.parse::<http::Uri>() {
                upstream_request.set_uri(rewritten_uri);
            }
            if !ctx.selected_upstream.is_empty() {
                let _ = upstream_request.insert_header("Host", ctx.selected_upstream.as_str());
            }

            let internal_sig = sign_internal_identity_context(
                &self.internal_signing_secret,
                &route.tenant_slug,
                &ctx.verified_sub,
                &ctx.trace_id,
            );
            upstream_request.insert_header("X-Request-Id", ctx.trace_id.as_str())?;
            upstream_request.insert_header("X-Tenant-Id", route.tenant_slug.as_str())?;
            upstream_request.insert_header("X-Verified-Sub", ctx.verified_sub.as_str())?;
            upstream_request.insert_header("X-Aegis-Internal-Sig", internal_sig)?;
            upstream_request.insert_header("X-Aegis-PQC-KEX", "X25519MLKEM768")?;
            if let Some(attested) = &ctx.attested_platform {
                upstream_request.insert_header("X-Aegis-App-Attested", attested.as_str())?;
            }
            if let Some(spiffe) = &route.mesh_mtls_spiffe {
                upstream_request.insert_header("X-Forwarded-Client-Cert", spiffe.as_str())?;
            }
            if let Some(dn) = &ctx.verified_client_dn {
                upstream_request.insert_header("X-Verified-Client-Cert-DN", dn.as_str())?;
            }
            if let Some(fp) = &ctx.verified_client_fp {
                upstream_request.insert_header("X-Verified-Client-Cert-Fingerprint", fp.as_str())?;
            }
            // Safe retry hint logged/propagated for downstream diagnostics
            if is_retry_safe(&ctx.method, upstream_request.headers.contains_key("idempotency-key")) {
                upstream_request.insert_header("X-Aegis-Retry-Safe", "true")?;
            }

            // Dynamic Policy Studio REQUEST phase: transform-headers, transform-queryparams, body header prep
            let req_policies = collect_matching_policies(
                &route.policy_flows,
                &route.path_prefix,
                &ctx.normalized_path,
                &ctx.method,
                "REQUEST",
            );
            let now_iso = Utc::now().to_rfc3339();
            let vars = [
                ("{#tenant}", route.tenant_slug.as_str()),
                ("{#traceId}", ctx.trace_id.as_str()),
                ("{#now}", now_iso.as_str()),
                ("{#context.attributes[\"tenant\"]}", route.tenant_slug.as_str()),
            ];
            for pol in &req_policies {
                match pol.plugin_id.as_str() {
                    "transform-headers" => {
                        if let Some(rm_raw) = get_config_str(pol, "removeHeaders") {
                            for name in parse_name_list(rm_raw) {
                                upstream_request.remove_header(name.as_str());
                            }
                        }
                        if let Some(add_raw) = get_config_str(pol, "addHeaders") {
                            for (k, v) in parse_kv_pairs(add_raw, &vars) {
                                let _ = upstream_request.insert_header(k, v);
                            }
                        }
                        ctx.applied_policies.push("req:transform-headers".to_string());
                    }
                    "transform-queryparams" => {
                        let path_part = upstream_request.uri.path().to_string();
                        let next_query = apply_query_param_policy(upstream_request.uri.query(), pol, &vars);
                        let new_uri_str = if next_query.is_empty() {
                            path_part
                        } else {
                            format!("{}?{}", path_part, next_query)
                        };
                        if let Ok(new_uri) = new_uri_str.parse::<http::Uri>() {
                            upstream_request.set_uri(new_uri);
                        }
                        ctx.applied_policies.push("req:transform-queryparams".to_string());
                    }
                    _ => {}
                }
            }
            if has_body_transform_policy(&req_policies) {
                upstream_request.remove_header("Content-Length");
                if req_policies.iter().any(|p| p.plugin_id == "json-to-xml") {
                    let _ = upstream_request.insert_header("Content-Type", "application/xml; charset=utf-8");
                } else if req_policies.iter().any(|p| p.plugin_id == "xml-to-json" || p.plugin_id == "json-to-json") {
                    let _ = upstream_request.insert_header("Content-Type", "application/json; charset=utf-8");
                }
            }
        }
        Ok(())
    }

    async fn response_filter(
        &self,
        _session: &mut Session,
        upstream_response: &mut ResponseHeader,
        ctx: &mut Self::CTX,
    ) -> Result<()> {
        let status = upstream_response.status.as_u16();
        ctx.response_status = status;

        if let Some(route) = &ctx.matched_route {
            if status >= 500 {
                self.circuit_breakers.record_failure(
                    &ctx.selected_upstream,
                    route.cb_failure_threshold,
                    route.cb_open_seconds,
                );
            } else {
                self.circuit_breakers.record_success(&ctx.selected_upstream);
            }
        }

        upstream_response.insert_header("X-Request-Id", ctx.trace_id.as_str())?;
        upstream_response.insert_header("X-Aegis-Upstream", ctx.selected_upstream.as_str())?;
        upstream_response.insert_header("X-RateLimit-Remaining", ctx.remaining_quota.to_string())?;
        upstream_response.insert_header("X-Aegis-Crypto", "TLSv1.3/X25519MLKEM768")?;
        upstream_response.remove_header("Server");
        upstream_response.remove_header("X-Powered-By");

        if let Some(route) = &ctx.matched_route {
            // Apply real CORS headers from route.cors_policy
            if let Some(ref cors) = route.cors_policy {
                if let Some(allow_origin) = evaluate_cors_origin(cors, ctx.request_origin.as_deref()) {
                    upstream_response.insert_header("Access-Control-Allow-Origin", allow_origin)?;
                    upstream_response.insert_header("Vary", "Origin")?;
                    if !cors.expose_headers.is_empty() {
                        upstream_response.insert_header("Access-Control-Expose-Headers", cors.expose_headers.join(", "))?;
                    }
                    if cors.allow_credentials {
                        upstream_response.insert_header("Access-Control-Allow-Credentials", "true")?;
                    }
                }
            }

            // Dynamic Policy Studio RESPONSE phase: transform-headers + body policy header prep
            let resp_policies = collect_matching_policies(
                &route.policy_flows,
                &route.path_prefix,
                &ctx.normalized_path,
                &ctx.method,
                "RESPONSE",
            );
            let now_iso = Utc::now().to_rfc3339();
            let vars = [
                ("{#tenant}", route.tenant_slug.as_str()),
                ("{#traceId}", ctx.trace_id.as_str()),
                ("{#now}", now_iso.as_str()),
            ];
            for pol in &resp_policies {
                if pol.plugin_id == "transform-headers" {
                    if let Some(rm_raw) = get_config_str(pol, "removeHeaders") {
                        for name in parse_name_list(rm_raw) {
                            upstream_response.remove_header(name.as_str());
                        }
                    }
                    if let Some(add_raw) = get_config_str(pol, "addHeaders") {
                        for (k, v) in parse_kv_pairs(add_raw, &vars) {
                            let _ = upstream_response.insert_header(k, v);
                        }
                    }
                    ctx.applied_policies.push("res:transform-headers".to_string());
                }
            }

            let resp_has_body_policy = has_body_transform_policy(&resp_policies);
            if resp_has_body_policy || route.converter_mode == "json_to_xml" {
                upstream_response.remove_header("Content-Length");
                if resp_policies.iter().any(|p| p.plugin_id == "json-to-xml")
                    || route.converter_mode == "json_to_xml"
                {
                    upstream_response.insert_header("Content-Type", "application/xml; charset=utf-8")?;
                } else if resp_policies
                    .iter()
                    .any(|p| p.plugin_id == "xml-to-json" || p.plugin_id == "json-to-json")
                {
                    upstream_response.insert_header("Content-Type", "application/json; charset=utf-8")?;
                }
            }
            if !ctx.applied_policies.is_empty() {
                upstream_response.insert_header("X-Aegis-Policies", ctx.applied_policies.join(","))?;
            }
        }
        Ok(())
    }

    fn response_body_filter(
        &self,
        _session: &mut Session,
        body: &mut Option<Bytes>,
        end_of_stream: bool,
        ctx: &mut Self::CTX,
    ) -> Result<Option<Duration>> {
        if let Some(route) = &ctx.matched_route {
            let resp_policies = collect_matching_policies(
                &route.policy_flows,
                &route.path_prefix,
                &ctx.normalized_path,
                &ctx.method,
                "RESPONSE",
            );
            let run_policy_body = has_body_transform_policy(&resp_policies);
            let run_xml_fallback = route.converter_mode == "json_to_xml";

            if run_policy_body || run_xml_fallback {
                if let Some(chunk) = body.take() {
                    ctx.buffered_resp_body.extend_from_slice(&chunk);
                }
                if end_of_stream {
                    if run_policy_body {
                        let (transformed, _ct, applied) = execute_body_policies(
                            &resp_policies,
                            &ctx.buffered_resp_body,
                            &route.tenant_slug,
                            &ctx.trace_id,
                        );
                        for name in applied {
                            ctx.applied_policies.push(format!("res:{}", name));
                        }
                        *body = Some(Bytes::from(transformed));
                    } else if run_xml_fallback {
                        if let Ok(raw_text) = std::str::from_utf8(&ctx.buffered_resp_body) {
                            if let Some(xml) = crate::policy_engine::json_to_xml_string(raw_text, "ArahintResponse") {
                                *body = Some(Bytes::from(xml));
                            } else {
                                *body = Some(Bytes::from(ctx.buffered_resp_body.clone()));
                            }
                        } else {
                            *body = Some(Bytes::from(ctx.buffered_resp_body.clone()));
                        }
                    }
                }
            }
        }
        Ok(None)
    }

    async fn logging(&self, session: &mut Session, e: Option<&pingora_core::Error>, ctx: &mut Self::CTX) {
        let effective_status = if let Some(resp) = session.response_written() {
            resp.status.as_u16()
        } else if e.is_some() {
            502
        } else {
            ctx.response_status
        };
        ctx.response_status = effective_status;

        let (service_id, tenant, template, scrub) = match &ctx.matched_route {
            Some(r) => (
                r.service_id.clone(),
                r.tenant_slug.clone(),
                r.path_prefix.clone(),
                r.pii_scrubbing_enabled,
            ),
            None => (None, "unknown".to_string(), "/unmatched".to_string(), true),
        };
        let scrubbed_path = scrub_pii(&ctx.normalized_path);
        self.metrics.observe_request(&tenant, &template, effective_status);
        self.audit_logger.enqueue(
            AccessLogRecord {
                trace_id: ctx.trace_id.clone(),
                service_id,
                tenant,
                route_template: template,
                method: ctx.method.clone(),
                path: scrubbed_path.clone(),
                status: effective_status,
                latency_ms: ctx.started_at.elapsed().as_millis() as u64,
                upstream: ctx.selected_upstream.clone(),
                entrypoint: "HTTP Proxy".to_string(),
                pqc_cipher: "X25519MLKEM768".to_string(),
                detail_scrubbed: format!(
                    "sub={} path={} policies={}",
                    ctx.verified_sub,
                    scrubbed_path,
                    if ctx.applied_policies.is_empty() {
                        "none".to_string()
                    } else {
                        ctx.applied_policies.join(",")
                    }
                ),
            },
            scrub,
        );
    }
}
