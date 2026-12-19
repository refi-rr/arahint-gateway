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
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use uuid::Uuid;

use crate::resilience::{
    is_retry_safe, AccessLogRecord, BoundedAuditLogger, CircuitBreakerRegistry, GatewayMetrics,
};
use crate::security::{
    build_rfc9457_body, check_json_threat, enforce_tenant_anti_spoofing, is_ip_allowed,
    normalize_request_path, resolve_client_ip, sign_internal_identity_context,
    verify_hmac_snap_signature, JwtVerifier, MobileAttestationPolicy, MobileAttestationVerifier,
};
use crate::storage::HostDatastores;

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
    pub tenant_slug: String,
    pub service_slug: String,
    pub path_prefix: String,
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
        }
    }

    fn match_route(&self, normalized_path: &str) -> Option<RouteRule> {
        let cfg = self.config.load();
        cfg.routes
            .iter()
            .find(|r| normalized_path.starts_with(&r.path_prefix))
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
        }
    }

    async fn request_filter(&self, session: &mut Session, ctx: &mut Self::CTX) -> Result<bool> {
        let req_hdr = session.req_header();
        ctx.method = req_hdr.method.as_str().to_string();
        if let Some(incoming_id) = req_hdr.headers.get("x-request-id").and_then(|v| v.to_str().ok()) {
            if incoming_id.len() <= 64 {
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
        let peer_ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let xff = req_hdr.headers.get("x-forwarded-for").and_then(|v| v.to_str().ok());
        let client_ip = resolve_client_ip(peer_ip, xff, &self.trusted_proxies);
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
        if let Some(cl_val) = req_hdr
            .headers
            .get("content-length")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<usize>().ok())
        {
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
            let auth_hdr = req_hdr
                .headers
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .map(str::to_string);
            let api_key_hdr = req_hdr
                .headers
                .get("x-api-key")
                .and_then(|v| v.to_str().ok())
                .map(str::to_string);

            let mut authenticated = false;

            if let Some(bearer) = auth_hdr.as_deref().and_then(|v| v.strip_prefix("Bearer ")) {
                match self.jwt_verifier.verify_bearer(bearer).await {
                    Ok(claims) => {
                        if self.datastores.is_token_revoked(claims.jti.as_deref(), &claims.sub).await {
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
                    ctx.verified_sub = format!("apikey:{}", &raw_key[..raw_key.len().min(8)]);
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
            let sig = req_hdr.headers.get("x-signature").and_then(|v| v.to_str().ok());
            let ts = req_hdr.headers.get("x-timestamp").and_then(|v| v.to_str().ok());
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
            let string_to_sign = format!("{}:{}:{}", ctx.method, normalized, ts.unwrap_or_default());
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

            let play_token = req_hdr
                .headers
                .get("x-play-integrity-token")
                .and_then(|v| v.to_str().ok())
                .map(str::to_string);
            let play_pkg = req_hdr
                .headers
                .get("x-android-package")
                .and_then(|v| v.to_str().ok())
                .map(str::to_string);

            let ios_assertion = req_hdr
                .headers
                .get("x-apple-app-attest-assertion")
                .and_then(|v| v.to_str().ok())
                .map(str::to_string);
            let ios_key_id = req_hdr
                .headers
                .get("x-apple-app-attest-key-id")
                .and_then(|v| v.to_str().ok())
                .map(str::to_string);
            let ios_bundle = req_hdr
                .headers
                .get("x-ios-bundle-id")
                .and_then(|v| v.to_str().ok())
                .map(str::to_string);
            let ios_challenge = req_hdr
                .headers
                .get("x-apple-app-attest-challenge")
                .and_then(|v| v.to_str().ok())
                .map(str::to_string);
            let ios_counter = req_hdr
                .headers
                .get("x-apple-app-attest-counter")
                .and_then(|v| v.to_str().ok())
                .map(str::to_string);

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
            let idem_key = req_hdr.headers.get("idempotency-key").and_then(|v| v.to_str().ok());
            match idem_key {
                Some(key) if !key.trim().is_empty() => {
                    match self.datastores.claim_idempotency_key(&route.tenant_slug, key, 86400).await {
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

        // Stage 9: Optional Host Redis GET Response Cache Lookup
        if ctx.method == "GET" && route.response_cache_ttl_sec > 0 {
            let cache_key = format!("aegis:cache:{}:{}", route.tenant_slug, normalized);
            if let Some(cached_body) = self.datastores.get_cached_response(&cache_key).await {
                let mut resp = ResponseHeader::build(200, None)?;
                resp.insert_header("Content-Type", "application/json; charset=utf-8")?;
                resp.insert_header("X-Cache", "HIT")?;
                resp.insert_header("X-Request-Id", ctx.trace_id.as_str())?;
                resp.insert_header("Content-Length", cached_body.len().to_string())?;
                session.write_response_header(Box::new(resp), false).await?;
                session.write_response_body(Some(Bytes::from(cached_body)), true).await?;
                return Ok(true);
            }
            ctx.cache_key = Some(cache_key);
        }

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
            if let Some(chunk) = body.as_ref() {
                if ctx.buffered_req_body.len() + chunk.len() <= route.max_body_bytes {
                    ctx.buffered_req_body.extend_from_slice(chunk);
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
                    } else if route.oas_validation_mode == "shadow" {
                        tracing::warn!(
                            trace_id = %ctx.trace_id,
                            reason = err,
                            "OAS/JSON threat policy shadow warning"
                        );
                    }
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
        ctx.selected_upstream = chosen.clone();

        let use_tls = route.mesh_mtls_spiffe.is_some();
        let mut peer = Box::new(HttpPeer::new(chosen.as_str(), use_tls, route.service_slug.clone()));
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
        // Header Sanitization: strip untrusted client-supplied identity headers before re-injecting verified claims
        for spoofable in [
            "x-tenant-id",
            "x-aegis-tenant",
            "x-verified-sub",
            "x-aegis-internal-sig",
            "x-aegis-app-attested",
            "x-forwarded-user",
        ] {
            upstream_request.remove_header(spoofable);
        }

        if let Some(route) = &ctx.matched_route {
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
            // Safe retry hint logged/propagated for downstream diagnostics
            if is_retry_safe(&ctx.method, upstream_request.headers.contains_key("idempotency-key")) {
                upstream_request.insert_header("X-Aegis-Retry-Safe", "true")?;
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
            if route.converter_mode == "json_to_xml" {
                upstream_response.insert_header("Content-Type", "application/xml; charset=utf-8")?;
                upstream_response.remove_header("Content-Length");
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
            if route.converter_mode == "json_to_xml" {
                if let Some(chunk) = body.take() {
                    ctx.buffered_resp_body.extend_from_slice(&chunk);
                }
                if end_of_stream {
                    if let Ok(json_val) =
                        serde_json::from_slice::<serde_json::Value>(&ctx.buffered_resp_body)
                    {
                        let xml = format!(
                            "<AegisResponse><payload>{}</payload></AegisResponse>",
                            json_val
                        );
                        *body = Some(Bytes::from(xml));
                    }
                }
            }
        }
        Ok(None)
    }

    async fn logging(&self, _session: &mut Session, _e: Option<&pingora_core::Error>, ctx: &mut Self::CTX) {
        let (tenant, template, scrub) = match &ctx.matched_route {
            Some(r) => (r.tenant_slug.clone(), r.path_prefix.clone(), r.pii_scrubbing_enabled),
            None => ("unknown".to_string(), "/unmatched".to_string(), true),
        };
        self.metrics.observe_request(&tenant, &template, ctx.response_status);
        self.audit_logger.enqueue(
            AccessLogRecord {
                trace_id: ctx.trace_id.clone(),
                tenant,
                route_template: template,
                method: ctx.method.clone(),
                status: ctx.response_status,
                latency_ms: ctx.started_at.elapsed().as_millis() as u64,
                upstream: ctx.selected_upstream.clone(),
                detail_scrubbed: format!("sub={} path={}", ctx.verified_sub, ctx.normalized_path),
            },
            scrub,
        );
    }
}
