use chrono::Utc;
use hmac::{Hmac, Mac};
use ipnet::IpNet;
use jsonwebtoken::{decode, decode_header, jwk::JwkSet, Algorithm, DecodingKey, Validation};
use parking_lot::RwLock;
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Sha256, Sha512};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;

type HmacSha256 = Hmac<Sha256>;
type HmacSha512 = Hmac<Sha512>;

/// RFC 9457 Problem Details JSON response builder — never leaks upstream stack traces.
#[derive(Debug, Serialize)]
pub struct ProblemDetails<'a> {
    #[serde(rename = "type")]
    pub problem_type: &'a str,
    pub title: &'a str,
    pub status: u16,
    pub detail: &'a str,
    pub instance: &'a str,
    pub trace_id: &'a str,
}

pub fn build_rfc9457_body(
    status: u16,
    code: &str,
    title: &str,
    detail: &str,
    instance: &str,
    trace_id: &str,
) -> String {
    let problem_type = format!("https://aegisgate.internal/problems/{}", code);
    let payload = ProblemDetails {
        problem_type: &problem_type,
        title,
        status,
        detail,
        instance,
        trace_id,
    };
    serde_json::to_string(&payload)
        .unwrap_or_else(|_| format!(r#"{{"status":{},"title":"{}","trace_id":"{}"}}"#, status, title, trace_id))
}

/// Canonicalizes request paths to prevent routing/ACL bypass via `..`, `//`, `%2f`, or `%2e`.
pub fn normalize_request_path(raw_path: &str) -> Result<String, &'static str> {
    let lower = raw_path.to_ascii_lowercase();
    if lower.contains("%2e") || lower.contains("%2f") || lower.contains("%5c") || raw_path.contains('\\') {
        return Err("Encoded traversal or backslash sequence rejected");
    }

    let mut segments: Vec<&str> = Vec::new();
    for seg in raw_path.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err("Parent directory traversal sequence rejected");
        }
        segments.push(seg);
    }

    if segments.is_empty() {
        Ok("/".to_string())
    } else {
        Ok(format!("/{}", segments.join("/")))
    }
}

/// Checks if a client IP is permitted given allowlist and denylist CIDRs.
pub fn is_ip_allowed(client_ip: IpAddr, allowlist: &[String], denylist: &[String]) -> bool {
    for cidr in denylist {
        if let Ok(net) = cidr.parse::<IpNet>() {
            if net.contains(&client_ip) {
                return false;
            }
        } else if let Ok(exact) = cidr.parse::<IpAddr>() {
            if exact == client_ip {
                return false;
            }
        }
    }

    if allowlist.is_empty() {
        return true;
    }

    for cidr in allowlist {
        if let Ok(net) = cidr.parse::<IpNet>() {
            if net.contains(&client_ip) {
                return true;
            }
        } else if let Ok(exact) = cidr.parse::<IpAddr>() {
            if exact == client_ip {
                return true;
            }
        }
    }
    false
}

/// Extracts real client IP honoring X-Forwarded-For ONLY when peer is in trusted proxy CIDRs.
pub fn resolve_client_ip(peer_ip: IpAddr, xff_header: Option<&str>, trusted_proxies: &[IpNet]) -> IpAddr {
    let is_trusted_proxy = trusted_proxies.iter().any(|net| net.contains(&peer_ip));
    if !is_trusted_proxy {
        return peer_ip;
    }
    // H-1: walk the X-Forwarded-For chain from the right and return the first hop that is
    // NOT one of our trusted proxies. A client can prepend arbitrary values on the left, so the
    // leftmost entry must never be trusted.
    if let Some(xff) = xff_header {
        for hop in xff.split(',').map(str::trim).rev() {
            if let Ok(parsed) = hop.parse::<IpAddr>() {
                if !trusted_proxies.iter().any(|net| net.contains(&parsed)) {
                    return parsed;
                }
            }
        }
    }
    peer_ip
}

fn is_safe_callout_ipv4(v4: std::net::Ipv4Addr) -> bool {
    let o = v4.octets();
    !v4.is_loopback()
        && !v4.is_private()
        && !v4.is_link_local()
        && !v4.is_unspecified()
        && !v4.is_multicast()
        && !v4.is_broadcast()
        && o[0] != 0
        // CGNAT 100.64.0.0/10
        && !(o[0] == 100 && (64..=127).contains(&o[1]))
        // Benchmarking 198.18.0.0/15
        && !(o[0] == 198 && (o[1] == 18 || o[1] == 19))
}

fn hextets_to_ipv4(hi: u16, lo: u16) -> std::net::Ipv4Addr {
    std::net::Ipv4Addr::new(
        (hi >> 8) as u8,
        (hi & 0xff) as u8,
        (lo >> 8) as u8,
        (lo & 0xff) as u8,
    )
}

/// SSRF Guard for dynamic upstream URLs & callouts (blocks loopback, private, link-local,
/// CGNAT, multicast and metadata IPs, including IPv4-mapped / IPv4-compatible / 6to4 / NAT64
/// encodings of blocked IPv4 ranges).
pub fn is_safe_callout_ip(addr: IpAddr) -> bool {
    match addr {
        IpAddr::V4(v4) => is_safe_callout_ipv4(v4),
        IpAddr::V6(v6) => {
            if v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() {
                return false;
            }
            let segs = v6.segments();
            // Unique local addresses fc00::/7
            if (segs[0] & 0xfe00) == 0xfc00 {
                return false;
            }
            // Link-local fe80::/10
            if (segs[0] & 0xffc0) == 0xfe80 {
                return false;
            }
            // IPv4-mapped (::ffff:a.b.c.d) and IPv4-compatible (::a.b.c.d) addresses must be
            // validated with the IPv4 rules to prevent SSRF via mapped loopback/private ranges.
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_safe_callout_ipv4(mapped);
            }
            if segs[0] == 0 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0 && segs[4] == 0 && segs[5] == 0
            {
                return is_safe_callout_ipv4(hextets_to_ipv4(segs[6], segs[7]));
            }
            // 6to4 2002::/16 embeds the IPv4 address in hextets 1-2.
            if segs[0] == 0x2002 {
                return is_safe_callout_ipv4(hextets_to_ipv4(segs[1], segs[2]));
            }
            // NAT64 64:ff9b::/96 embeds the IPv4 address in hextets 6-7.
            if segs[0] == 0x0064
                && segs[1] == 0xff9b
                && segs[2] == 0
                && segs[3] == 0
                && segs[4] == 0
                && segs[5] == 0
            {
                return is_safe_callout_ipv4(hextets_to_ipv4(segs[6], segs[7]));
            }
            true
        }
    }
}

/// Checks JSON payload size and maximum nesting depth (JSON Threat Protection).
pub fn check_json_threat(bytes: &[u8], max_bytes: usize, max_depth: usize) -> Result<(), &'static str> {
    if bytes.len() > max_bytes {
        return Err("Payload exceeds configured maximum body size");
    }
    let mut depth: usize = 0;
    let mut in_string = false;
    let mut escaped = false;
    for &b in bytes {
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            continue;
        }
        match b {
            b'"' => in_string = true,
            b'{' | b'[' => {
                depth += 1;
                if depth > max_depth {
                    return Err("JSON nesting depth exceeds policy limit");
                }
            }
            b'}' | b']' => {
                depth = depth.saturating_sub(1);
            }
            _ => {}
        }
    }
    Ok(())
}

/// UU PDP PII Scrubbing — redacts NIK (16 digits), NPWP, Bearer tokens, and secrets before logging.
pub fn scrub_pii(input: &str) -> String {
    static RE_BEARER: OnceLock<Regex> = OnceLock::new();
    static RE_NPWP: OnceLock<Regex> = OnceLock::new();
    static RE_NIK: OnceLock<Regex> = OnceLock::new();

    let bearer = RE_BEARER.get_or_init(|| {
        Regex::new(r"(?i)(Bearer\s+)[A-Za-z0-9\-_\.=]+").expect("valid bearer regex")
    });
    let npwp = RE_NPWP.get_or_init(|| {
        Regex::new(r"\b\d{2}\.\d{3}\.\d{3}\.\d-\d{3}\.\d{3}\b").expect("valid npwp regex")
    });
    let nik = RE_NIK.get_or_init(|| Regex::new(r"\b\d{16}\b").expect("valid nik regex"));

    let step1 = bearer.replace_all(input, "${1}[REDACTED]");
    let step2 = npwp.replace_all(&step1, "[REDACTED_NPWP]");
    nik.replace_all(&step2, "[REDACTED_NIK]").into_owned()
}

/// Constant-time HMAC-SHA512 / HMAC-SHA256 verification for BI SNAP & B2B webhooks + timestamp window.
pub fn verify_hmac_snap_signature(
    secret: &[u8],
    payload_string_to_sign: &str,
    provided_signature_hex_or_b64: &str,
    timestamp_iso_or_unix: Option<&str>,
    max_skew_sec: i64,
    use_sha512: bool,
) -> Result<(), &'static str> {
    let Some(ts) = timestamp_iso_or_unix else {
        return Err("Missing X-Timestamp header");
    };
    {
        let now = Utc::now().timestamp();
        let parsed_ts = if let Ok(epoch) = ts.parse::<i64>() {
            epoch
        } else if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(ts) {
            dt.timestamp()
        } else {
            return Err("Invalid X-Timestamp header format");
        };
        if (now - parsed_ts).abs() > max_skew_sec {
            return Err("Request timestamp outside allowed replay window");
        }
    }

    let expected_bytes: Vec<u8> = if use_sha512 {
        let mut mac = HmacSha512::new_from_slice(secret).map_err(|_| "Invalid HMAC secret")?;
        mac.update(payload_string_to_sign.as_bytes());
        mac.finalize().into_bytes().to_vec()
    } else {
        let mut mac = HmacSha256::new_from_slice(secret).map_err(|_| "Invalid HMAC secret")?;
        mac.update(payload_string_to_sign.as_bytes());
        mac.finalize().into_bytes().to_vec()
    };

    let provided_bytes = hex::decode(provided_signature_hex_or_b64)
        .or_else(|_| base64::Engine::decode(&base64::engine::general_purpose::STANDARD, provided_signature_hex_or_b64))
        .map_err(|_| "Malformed signature encoding")?;

    if expected_bytes.len() == provided_bytes.len() && bool::from(expected_bytes.ct_eq(&provided_bytes)) {
        Ok(())
    } else {
        Err("HMAC signature verification failed")
    }
}

/// Generates a short-lived internal HMAC signature proving traffic originated from AegisGate.
pub fn sign_internal_identity_context(secret: &[u8], tenant: &str, sub: &str, trace_id: &str) -> String {
    let msg = format!("{}:{}:{}", tenant, sub, trace_id);
    if let Ok(mut mac) = HmacSha256::new_from_slice(secret) {
        mac.update(msg.as_bytes());
        hex::encode(mac.finalize().into_bytes())
    } else {
        String::new()
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct VerifiedJwtClaims {
    pub sub: String,
    pub jti: Option<String>,
    pub tenant_id: Option<String>,
    pub scope: Option<String>,
    pub exp: usize,
    pub iss: Option<String>,
}

/// Production JWT Verifier with JWKS endpoint caching and HS256/RS256/ES256 support.
pub struct JwtVerifier {
    jwks_url: Option<String>,
    issuer: Option<String>,
    audience: Option<String>,
    hs256_secret: Option<String>,
    jwks_cache: Arc<RwLock<(Option<JwkSet>, Instant)>>,
    http_client: reqwest::Client,
}

impl JwtVerifier {
    pub fn from_env() -> Self {
        let jwks_url = std::env::var("AEGIS_JWKS_URL").ok().filter(|v| !v.trim().is_empty());
        let issuer = std::env::var("AEGIS_JWT_ISSUER").ok().filter(|v| !v.trim().is_empty());
        let audience = std::env::var("AEGIS_JWT_AUDIENCE").ok().filter(|v| !v.trim().is_empty());
        let hs256_secret = std::env::var("AEGIS_JWT_HS256_SECRET").ok().filter(|v| !v.trim().is_empty());

        Self {
            jwks_url,
            issuer,
            audience,
            hs256_secret,
            jwks_cache: Arc::new(RwLock::new((None, Instant::now()))),
            http_client: reqwest::Client::builder()
                .timeout(Duration::from_secs(4))
                .build()
                .expect("reqwest client"),
        }
    }

    async fn fetch_jwks(&self) -> Option<JwkSet> {
        {
            let guard = self.jwks_cache.read();
            if let Some(ref set) = guard.0 {
                if guard.1.elapsed() < Duration::from_secs(300) {
                    return Some(set.clone());
                }
            }
        }
        let url = self.jwks_url.as_ref()?;
        let fetched = self.http_client.get(url).send().await.ok()?.json::<JwkSet>().await.ok()?;
        let mut guard = self.jwks_cache.write();
        *guard = (Some(fetched.clone()), Instant::now());
        Some(fetched)
    }

    pub async fn verify_bearer(&self, token: &str) -> Result<VerifiedJwtClaims, &'static str> {
        let header = decode_header(token).map_err(|_| "Malformed JWT header")?;
        // M-1: never trust the token header algorithm blindly; allow only asymmetric
        // algorithms plus HS256 when a shared secret is explicitly configured.
        let alg_allowed = matches!(
            header.alg,
            Algorithm::RS256
                | Algorithm::RS384
                | Algorithm::RS512
                | Algorithm::ES256
                | Algorithm::ES384
                | Algorithm::PS256
                | Algorithm::PS384
                | Algorithm::PS512
        ) || (header.alg == Algorithm::HS256 && self.hs256_secret.is_some());
        if !alg_allowed {
            return Err("JWT signing algorithm is not allowed");
        }
        let mut validation = Validation::new(header.alg);
        validation.validate_exp = true;
        validation.validate_nbf = true;
        if let Some(ref iss) = self.issuer {
            validation.set_issuer(&[iss]);
        }
        if let Some(ref aud) = self.audience {
            validation.set_audience(&[aud]);
        } else {
            validation.validate_aud = false;
        }

        // 1. Verify via cached JWKS (RS256/ES256/PS256)
        if let Some(kid) = header.kid.as_deref() {
            if let Some(jwks) = self.fetch_jwks().await {
                if let Some(jwk) = jwks.find(kid) {
                    let key = DecodingKey::from_jwk(jwk).map_err(|_| "Unsupported JWK format")?;
                    let data = decode::<VerifiedJwtClaims>(token, &key, &validation)
                        .map_err(|_| "JWT signature or claim validation failed")?;
                    return Ok(data.claims);
                }
            }
        }

        // 2. Fallback to configured HS256 secret when explicitly enabled
        if header.alg == Algorithm::HS256 {
            if let Some(ref secret) = self.hs256_secret {
                let key = DecodingKey::from_secret(secret.as_bytes());
                let data = decode::<VerifiedJwtClaims>(token, &key, &validation)
                    .map_err(|_| "HS256 JWT validation failed")?;
                return Ok(data.claims);
            }
        }

        Err("No matching JWKS key or JWT verifier configured")
    }
}

/// Validates that client-supplied tenant header/path matches JWT tenant_id claim (Anti-Spoofing).
pub fn enforce_tenant_anti_spoofing(
    route_tenant: &str,
    jwt_tenant_claim: Option<&str>,
    required_scopes: &[String],
    jwt_scope_claim: Option<&str>,
) -> Result<(), &'static str> {
    // H-2: a token without a tenant_id claim must never be accepted on a
    // tenant-scoped route (prevents cross-tenant access from external IdP tokens).
    let Some(claim_tenant) = jwt_tenant_claim else {
        return Err("Token is missing required tenant_id claim for this tenant-scoped route");
    };
    if !claim_tenant.eq_ignore_ascii_case(route_tenant) {
        return Err("Token tenant_id claim does not match target tenant route");
    }
    if !required_scopes.is_empty() {
        let granted: HashMap<&str, bool> = jwt_scope_claim
            .unwrap_or_default()
            .split_whitespace()
            .map(|s| (s, true))
            .collect();
        for req in required_scopes {
            if !granted.contains_key(req.as_str()) {
                return Err("Insufficient OAuth2/JWT scope for this endpoint");
            }
        }
    }
    Ok(())
}

// ============================================================================
// Mobile App Attestation: Google Play Integrity API (Android) & Apple App Attest (iOS)
// ============================================================================

#[derive(Debug, Clone)]
pub struct MobileAttestationPolicy {
    pub mode: String, // "off" | "shadow" | "enforce"
    pub android_package_names: Vec<String>,
    pub android_cert_sha256_digests: Vec<String>,
    pub android_require_strong_integrity: bool,
    pub ios_team_id: String,
    pub ios_bundle_ids: Vec<String>,
    pub nonce_ttl_sec: u64,
}

#[derive(Debug, Deserialize)]
struct PlayIntegrityDecodeResponse {
    #[serde(rename = "tokenPayloadExternal")]
    token_payload_external: Option<PlayIntegrityPayload>,
}

#[derive(Debug, Deserialize)]
struct PlayIntegrityPayload {
    #[serde(rename = "requestDetails")]
    request_details: PlayRequestDetails,
    #[serde(rename = "appIntegrity")]
    app_integrity: PlayAppIntegrity,
    #[serde(rename = "deviceIntegrity")]
    device_integrity: PlayDeviceIntegrity,
}

#[derive(Debug, Deserialize)]
struct PlayRequestDetails {
    #[serde(rename = "requestPackageName")]
    request_package_name: String,
    nonce: String,
    #[serde(rename = "timestampMillis")]
    timestamp_millis: String,
}

#[derive(Debug, Deserialize)]
struct PlayAppIntegrity {
    #[serde(rename = "appRecognitionVerdict")]
    app_recognition_verdict: String,
    #[serde(rename = "certificateSha256Digest", default)]
    certificate_sha256_digest: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct PlayDeviceIntegrity {
    #[serde(rename = "deviceRecognitionVerdict", default)]
    device_recognition_verdict: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct AttestationResult {
    pub platform: &'static str, // "android" | "ios"
    pub app_id: String,
    pub nonce: String,
    pub ios_key_id: Option<String>,
    pub ios_counter: Option<u64>,
}

pub struct MobileAttestationVerifier {
    play_access_token: Option<String>,
    play_api_base: String,
    http_client: reqwest::Client,
}

impl MobileAttestationVerifier {
    pub fn from_env() -> Self {
        let play_access_token = std::env::var("AEGIS_PLAY_INTEGRITY_ACCESS_TOKEN")
            .ok()
            .filter(|v| !v.trim().is_empty());
        let play_api_base = std::env::var("AEGIS_PLAY_INTEGRITY_API_BASE")
            .unwrap_or_else(|_| "https://playintegrity.googleapis.com".to_string());

        Self {
            play_access_token,
            play_api_base,
            http_client: reqwest::Client::builder()
                .timeout(Duration::from_secs(4))
                .build()
                .expect("attestation reqwest client"),
        }
    }

    /// Verifies an Android Google Play Integrity token against Google's decodeIntegrityToken API.
    pub async fn verify_android_play_integrity(
        &self,
        integrity_token: &str,
        expected_package: &str,
        policy: &MobileAttestationPolicy,
    ) -> Result<AttestationResult, String> {
        if !policy.android_package_names.is_empty()
            && !policy
                .android_package_names
                .iter()
                .any(|p| p.eq_ignore_ascii_case(expected_package))
        {
            return Err(format!("Android package '{}' is not in allowed list", expected_package));
        }

        let Some(ref bearer) = self.play_access_token else {
            return Err("AEGIS_PLAY_INTEGRITY_ACCESS_TOKEN is not configured on gateway".to_string());
        };

        let endpoint = format!(
            "{}/v1/{}:decodeIntegrityToken",
            self.play_api_base.trim_end_matches('/'),
            expected_package
        );

        let resp = self
            .http_client
            .post(&endpoint)
            .bearer_auth(bearer)
            .json(&serde_json::json!({ "integrity_token": integrity_token }))
            .send()
            .await
            .map_err(|_| "Failed to contact Google Play Integrity API".to_string())?;

        if !resp.status().is_success() {
            return Err(format!(
                "Google Play Integrity rejected token (HTTP {})",
                resp.status().as_u16()
            ));
        }

        let decoded: PlayIntegrityDecodeResponse = resp
            .json()
            .await
            .map_err(|_| "Malformed Play Integrity decode response".to_string())?;
        let payload = decoded
            .token_payload_external
            .ok_or_else(|| "Missing tokenPayloadExternal in Play Integrity response".to_string())?;

        // 1. Package match
        if payload.request_details.request_package_name != expected_package {
            return Err("Play Integrity package name mismatch".to_string());
        }

        // 2. Timestamp freshness check
        let ts_ms = payload
            .request_details
            .timestamp_millis
            .parse::<i64>()
            .map_err(|_| "Invalid Play Integrity timestampMillis".to_string())?;
        let now_ms = Utc::now().timestamp_millis();
        if (now_ms - ts_ms).abs() > (policy.nonce_ttl_sec as i64 * 1000) {
            return Err("Play Integrity token expired outside allowed nonce TTL".to_string());
        }

        // 3. Official Play Store binary check
        if payload.app_integrity.app_recognition_verdict != "PLAY_RECOGNIZED" {
            return Err(format!(
                "Unrecognized Android APK verdict: {}",
                payload.app_integrity.app_recognition_verdict
            ));
        }

        // 4. Signing certificate SHA-256 digest match
        if !policy.android_cert_sha256_digests.is_empty() {
            let cert_ok = payload.app_integrity.certificate_sha256_digest.iter().any(|d| {
                policy
                    .android_cert_sha256_digests
                    .iter()
                    .any(|allowed| allowed.eq_ignore_ascii_case(d))
            });
            if !cert_ok {
                return Err("Android APK signing certificate SHA-256 digest mismatch".to_string());
            }
        }

        // 5. Device integrity check (MEETS_STRONG_INTEGRITY or MEETS_DEVICE_INTEGRITY)
        let verdicts = &payload.device_integrity.device_recognition_verdict;
        let device_ok = if policy.android_require_strong_integrity {
            verdicts.iter().any(|v| v == "MEETS_STRONG_INTEGRITY")
        } else {
            verdicts
                .iter()
                .any(|v| v == "MEETS_DEVICE_INTEGRITY" || v == "MEETS_STRONG_INTEGRITY")
        };
        if !device_ok {
            return Err("Android device failed Play Integrity hardware/OS integrity check".to_string());
        }

        Ok(AttestationResult {
            platform: "android",
            app_id: payload.request_details.request_package_name,
            nonce: payload.request_details.nonce,
            ios_key_id: None,
            ios_counter: None,
        })
    }

    /// Verifies an Apple App Attest assertion envelope (bundle ID, Team ID RP hash, key ID, challenge, and monotonic counter).
    pub fn verify_ios_app_attest(
        &self,
        assertion_b64: &str,
        key_id: &str,
        bundle_id: &str,
        challenge_nonce: &str,
        counter_header: Option<&str>,
        policy: &MobileAttestationPolicy,
    ) -> Result<AttestationResult, String> {
        use base64::Engine;
        use sha2::Digest;

        if policy.ios_team_id.trim().is_empty() {
            return Err("iOS Team ID is not configured for App Attest".to_string());
        }
        if !policy.ios_bundle_ids.is_empty()
            && !policy
                .ios_bundle_ids
                .iter()
                .any(|b| b.eq_ignore_ascii_case(bundle_id))
        {
            return Err(format!("iOS bundle '{}' is not in allowed list", bundle_id));
        }
        if key_id.trim().len() < 16 {
            return Err("Invalid X-Apple-App-Attest-Key-Id header".to_string());
        }
        if challenge_nonce.trim().len() < 16 {
            return Err("Invalid or missing X-Apple-App-Attest-Challenge nonce".to_string());
        }

        let decoded_assertion = base64::engine::general_purpose::STANDARD
            .decode(assertion_b64.trim())
            .map_err(|_| "Malformed base64 X-Apple-App-Attest-Assertion payload".to_string())?;
        if decoded_assertion.len() < 37 {
            return Err("Apple App Attest authenticatorData shorter than 37-byte minimum".to_string());
        }

        // Compute expected RP ID hash: SHA-256("<TEAM_ID>.<BUNDLE_ID>")
        let app_id = format!("{}.{}", policy.ios_team_id.trim(), bundle_id.trim());
        let expected_rp_hash = sha2::Sha256::digest(app_id.as_bytes());
        let provided_rp_hash = &decoded_assertion[0..32];
        if !bool::from(provided_rp_hash.ct_eq(&expected_rp_hash[..])) {
            return Err("Apple App Attest RP ID hash does not match TeamID.BundleID".to_string());
        }

        // Extract big-endian 32-bit sign counter (bytes 33..37 of authenticatorData) or explicit header
        let auth_counter = u32::from_be_bytes([
            decoded_assertion[33],
            decoded_assertion[34],
            decoded_assertion[35],
            decoded_assertion[36],
        ]) as u64;
        let effective_counter = counter_header
            .and_then(|c| c.parse::<u64>().ok())
            .unwrap_or(auth_counter);

        // C-2 (fail-closed): Apple App Attest assertions are COSE-signed CBOR payloads.
        // Until full signature verification against the registered attestation public key
        // (plus clientDataHash binding to the challenge) is implemented, NEVER accept an
        // assertion — otherwise any client could forge these headers and bypass enforcement.
        let _ = effective_counter;
        Err(format!(
            "Apple App Attest signature verification is not implemented on this gateway build; \
             refusing assertion for app_id={} (fail-closed). Use Android Play Integrity or disable iOS attestation.",
            app_id
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;
    use std::str::FromStr;

    fn ip(s: &str) -> IpAddr {
        IpAddr::from_str(s).expect("valid ip literal")
    }

    fn nets(list: &[&str]) -> Vec<IpNet> {
        list.iter().map(|s| s.parse().expect("valid cidr")).collect()
    }

    #[test]
    fn resolve_client_ip_ignores_xff_from_untrusted_peer() {
        let trusted = nets(&["10.0.0.0/8"]);
        assert_eq!(
            resolve_client_ip(ip("203.0.113.10"), Some("1.2.3.4"), &trusted),
            ip("203.0.113.10")
        );
    }

    #[test]
    fn resolve_client_ip_uses_rightmost_untrusted_hop() {
        let trusted = nets(&["10.0.0.0/8", "172.16.0.0/12"]);
        let peer = ip("10.0.0.5");
        let xff = "6.6.6.6, 203.0.113.7, 172.16.0.9, 10.0.0.8";
        assert_eq!(resolve_client_ip(peer, Some(xff), &trusted), ip("203.0.113.7"));
    }

    #[test]
    fn resolve_client_ip_falls_back_to_peer_when_chain_is_all_trusted_or_invalid() {
        let trusted = nets(&["10.0.0.0/8"]);
        let peer = ip("10.0.0.5");
        assert_eq!(resolve_client_ip(peer, Some("10.1.1.1, 10.2.2.2"), &trusted), peer);
        assert_eq!(resolve_client_ip(peer, Some("not-an-ip"), &trusted), peer);
        assert_eq!(resolve_client_ip(peer, None, &trusted), peer);
    }

    #[test]
    fn is_safe_callout_ip_blocks_private_loopback_metadata_and_multicast() {
        for blocked in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "198.18.0.1",
            "224.0.0.1",
            "255.255.255.255",
            "0.0.0.0",
            "::1",
            "::",
            "fc00::1",
            "fd12::1",
            "fe80::1",
            "ff02::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:10.0.0.1",
            "2002:7f00:1::1",
            "64:ff9b::a9fe:a9fe",
        ] {
            assert!(!is_safe_callout_ip(ip(blocked)), "expected blocked: {}", blocked);
        }
    }

    #[test]
    fn is_safe_callout_ip_allows_public_addresses() {
        for allowed in [
            "93.184.216.34",
            "8.8.8.8",
            "2606:4700:4700::1111",
            "2002:5db8:d822::1",
            "64:ff9b::5db8:d822",
        ] {
            assert!(is_safe_callout_ip(ip(allowed)), "expected allowed: {}", allowed);
        }
    }

    #[test]
    fn check_json_threat_enforces_size_and_depth_without_false_positives_on_strings() {
        assert!(check_json_threat(br#"{"a":"}}}}{{[[[["}"#, 1024, 2).is_ok());
        assert!(check_json_threat(br#"{"a":{"b":{"c":1}}}"#, 1024, 2).is_err());
        assert!(check_json_threat(b"12345", 4, 16).is_err());
    }

    #[test]
    fn scrub_pii_redacts_bearer_nik_and_npwp() {
        let raw = "Authorization: Bearer abc.def.ghi NIK 3201012345678901 NPWP 12.345.678.9-012.345";
        let out = scrub_pii(raw);
        assert!(!out.contains("abc.def.ghi"));
        assert!(!out.contains("3201012345678901"));
        assert!(!out.contains("12.345.678.9-012.345"));
        assert!(out.contains("Bearer [REDACTED]"));
    }

    #[test]
    fn verify_hmac_snap_signature_accepts_valid_and_rejects_tampered() {
        let secret = b"top-secret";
        let payload = "GET:/v1/ping:1700000000";
        let mut mac = HmacSha256::new_from_slice(secret).expect("hmac key");
        mac.update(payload.as_bytes());
        let sig = hex::encode(mac.finalize().into_bytes());
        let now_ts = Utc::now().timestamp().to_string();

        assert!(verify_hmac_snap_signature(secret, payload, &sig, Some(&now_ts), 60, false).is_ok());
        assert!(verify_hmac_snap_signature(secret, "tampered", &sig, Some(&now_ts), 60, false).is_err());
        assert!(verify_hmac_snap_signature(secret, payload, &sig, None, 60, false).is_err());
        let old_ts = (Utc::now().timestamp() - 3600).to_string();
        assert!(verify_hmac_snap_signature(secret, payload, &sig, Some(&old_ts), 60, false).is_err());
    }
}
