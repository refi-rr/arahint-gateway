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
    if let Some(xff) = xff_header {
        if let Some(first_hop) = xff.split(',').next().map(str::trim) {
            if let Ok(parsed) = first_hop.parse::<IpAddr>() {
                return parsed;
            }
        }
    }
    peer_ip
}

/// SSRF Guard for dynamic upstream URLs & callouts (blocks loopback, private, and metadata IPs).
pub fn is_safe_callout_ip(addr: IpAddr) -> bool {
    match addr {
        IpAddr::V4(v4) => {
            !v4.is_loopback()
                && !v4.is_private()
                && !v4.is_link_local()
                && !v4.is_unspecified()
                && v4.octets() != [169, 254, 169, 254]
        }
        IpAddr::V6(v6) => !v6.is_loopback() && !v6.is_unspecified(),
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
    if let Some(ts) = timestamp_iso_or_unix {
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
            jwks_cache: Arc::new(RwLock::new((None, Instant::now() - Duration::from_secs(600)))),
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
        let mut validation = Validation::new(header.alg);
        validation.validate_exp = true;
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
    if let Some(claim_tenant) = jwt_tenant_claim {
        if !claim_tenant.eq_ignore_ascii_case(route_tenant) {
            return Err("Token tenant_id claim does not match target tenant route");
        }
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
