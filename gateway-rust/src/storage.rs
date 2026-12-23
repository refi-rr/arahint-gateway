use redis::aio::ConnectionManager;
use redis::AsyncCommands;
use sha2::{Digest, Sha256};
use sqlx::postgres::PgPoolOptions;
use sqlx::{PgPool, Row};
use std::time::Duration;
use tracing::{info, warn};

use subtle::ConstantTimeEq;
use uuid::Uuid;

use crate::policy_engine::{extract_required_scopes_from_flows, parse_cors_policy, parse_policy_flows};
use crate::proxy::RouteRule;
use crate::resilience::AccessLogRecord;

/// Connects AegisGate directly to existing PostgreSQL and Redis instances
/// running on the host machine (configured via DATABASE_URL and REDIS_URL).
#[derive(Clone)]
pub struct HostDatastores {
    pub pg_pool: Option<PgPool>,
    pub redis_conn: Option<ConnectionManager>,
    pub redis_key_prefix: String,
}

impl HostDatastores {
    pub async fn connect_from_env() -> Self {
        let redis_key_prefix =
            std::env::var("REDIS_KEY_PREFIX").unwrap_or_else(|_| "aegis:rl".to_string());

        let pg_pool = match std::env::var("DATABASE_URL") {
            Ok(db_url) if !db_url.trim().is_empty() => {
                let max_conns = std::env::var("PG_MAX_CONNECTIONS")
                    .ok()
                    .and_then(|v| v.parse::<u32>().ok())
                    .unwrap_or(20)
                    .clamp(2, 100);

                match PgPoolOptions::new()
                    .max_connections(max_conns)
                    .acquire_timeout(Duration::from_secs(5))
                    .connect(&db_url)
                    .await
                {
                    Ok(pool) => {
                        info!("Connected to Host PostgreSQL (pool max={})", max_conns);
                        Some(pool)
                    }
                    Err(err) => {
                        warn!(
                            "Could not connect to Host PostgreSQL; using LKG snapshot / gateway.yaml: {}",
                            err
                        );
                        None
                    }
                }
            }
            _ => {
                info!("DATABASE_URL not set; loading route config from gateway.yaml");
                None
            }
        };

        let redis_conn = match std::env::var("REDIS_URL") {
            Ok(redis_url) if !redis_url.trim().is_empty() => match redis::Client::open(redis_url) {
                Ok(client) => match ConnectionManager::new(client).await {
                    Ok(mgr) => {
                        info!("Connected to Host Redis (rate limiter, token revocation, idempotency, cache)");
                        Some(mgr)
                    }
                    Err(err) => {
                        warn!(
                            "Host Redis connection failed; per-route fail_open/fail_closed policy applies: {}",
                            err
                        );
                        None
                    }
                },
                Err(err) => {
                    warn!("Invalid REDIS_URL format: {}", err);
                    None
                }
            },
            _ => {
                info!("REDIS_URL not set; local Pingora rate limiter active");
                None
            }
        };

        Self {
            pg_pool,
            redis_conn,
            redis_key_prefix,
        }
    }

    /// Loads active API routes joined with P0/P1 gateway_security_policies via parameterized SQL.
    pub async fn load_active_routes(&self, environment: &str) -> Option<Vec<RouteRule>> {
        let pool = self.pg_pool.as_ref()?;
        let rows = sqlx::query(
            r#"
            SELECT
                s.id::text AS service_id,
                t.slug AS tenant_slug,
                s.slug AS service_slug,
                s.context_path AS path_prefix,
                s.upstream_base_url,
                s.upstream_pool_json,
                s.load_balancer_algo,
                s.rate_limit_rpm,
                s.converter_mode,
                s.oauth_required,
                s.mesh_mtls_spiffe,
                COALESCE(s.policy_flows_json, '[]'::jsonb) AS policy_flows_json,
                COALESCE(s.cors_json, '{}'::jsonb) AS cors_json,
                COALESCE(p.kill_switch_enabled, FALSE) AS kill_switch_enabled,
                COALESCE(p.kill_switch_retry_after_sec, 120) AS kill_switch_retry_after_sec,
                COALESCE(p.rate_limit_key_strategy, 'jwt_sub_tenant') AS rate_limit_key_strategy,
                COALESCE(p.redis_fail_mode, 'fail_open') AS redis_fail_mode,
                COALESCE(p.max_body_bytes, 2097152) AS max_body_bytes,
                COALESCE(p.max_json_depth, 16) AS max_json_depth,
                COALESCE(p.ip_allowlist_cidrs, '{}') AS ip_allowlist_cidrs,
                COALESCE(p.ip_denylist_cidrs, '{}') AS ip_denylist_cidrs,
                COALESCE(p.oas_validation_mode, 'shadow') AS oas_validation_mode,
                COALESCE(p.hmac_snap_enabled, FALSE) AS hmac_snap_enabled,
                COALESCE(p.hmac_timestamp_window_sec, 300) AS hmac_timestamp_window_sec,
                COALESCE(p.idempotency_required, FALSE) AS idempotency_required,
                COALESCE(p.pii_scrubbing_enabled, TRUE) AS pii_scrubbing_enabled,
                COALESCE(p.response_cache_ttl_sec, 0) AS response_cache_ttl_sec,
                COALESCE(p.cb_failure_threshold, 5) AS cb_failure_threshold,
                COALESCE(p.cb_open_seconds, 30) AS cb_open_seconds,
                COALESCE(p.connect_timeout_ms, 1500) AS connect_timeout_ms,
                COALESCE(p.read_timeout_ms, 8000) AS read_timeout_ms,
                COALESCE(p.write_timeout_ms, 5000) AS write_timeout_ms,
                COALESCE(p.safe_retry_max_attempts, 2) AS safe_retry_max_attempts,
                COALESCE(p.mobile_attestation_mode, 'off') AS mobile_attestation_mode,
                COALESCE(p.android_package_names, '{}') AS android_package_names,
                COALESCE(p.android_cert_sha256_digests, '{}') AS android_cert_sha256_digests,
                COALESCE(p.android_require_strong_integrity, FALSE) AS android_require_strong_integrity,
                COALESCE(p.ios_team_id, '') AS ios_team_id,
                COALESCE(p.ios_bundle_ids, '{}') AS ios_bundle_ids,
                COALESCE(p.attestation_nonce_ttl_sec, 180) AS attestation_nonce_ttl_sec
            FROM api_services s
            INNER JOIN tenants t ON t.id = s.tenant_id
            LEFT JOIN gateway_security_policies p ON p.service_id = s.id
            WHERE s.status = 'active'
              AND t.status = 'active'
              AND s.environment = $1
            ORDER BY LENGTH(s.context_path) DESC
            "#,
        )
        .bind(environment)
        .fetch_all(pool)
        .await
        .ok()?;

        let mut routes = Vec::with_capacity(rows.len());
        for row in rows {
            let pool_json: serde_json::Value =
                row.try_get("upstream_pool_json").unwrap_or_default();
            let upstream_pool: Vec<String> = serde_json::from_value(pool_json).unwrap_or_default();
            if upstream_pool.is_empty() {
                continue;
            }
            let policy_flows_val: serde_json::Value =
                row.try_get("policy_flows_json").unwrap_or_default();
            let policy_flows = parse_policy_flows(&policy_flows_val);
            let cors_val: serde_json::Value =
                row.try_get("cors_json").unwrap_or_default();
            let cors_policy = parse_cors_policy(&cors_val);
            let required_scopes = extract_required_scopes_from_flows(&policy_flows);

            routes.push(RouteRule {
                service_id: row.try_get("service_id").ok(),
                tenant_slug: row.try_get("tenant_slug").unwrap_or_default(),
                service_slug: row.try_get("service_slug").unwrap_or_default(),
                path_prefix: row.try_get("path_prefix").unwrap_or_default(),
                upstream_base_url: row.try_get("upstream_base_url").unwrap_or_default(),
                upstream_pool,
                load_balancer: row
                    .try_get("load_balancer_algo")
                    .unwrap_or_else(|_| "least_conn".to_string()),
                rate_limit_rpm: row.try_get::<i32, _>("rate_limit_rpm").unwrap_or(600) as isize,
                converter_mode: row
                    .try_get("converter_mode")
                    .unwrap_or_else(|_| "passthrough".to_string()),
                oauth_required: row.try_get("oauth_required").unwrap_or(true),
                mesh_mtls_spiffe: row
                    .try_get::<Option<String>, _>("mesh_mtls_spiffe")
                    .ok()
                    .flatten()
                    .filter(|s| !s.trim().is_empty()),
                kill_switch_enabled: row.try_get("kill_switch_enabled").unwrap_or(false),
                kill_switch_retry_after_sec: row.try_get::<i32, _>("kill_switch_retry_after_sec").unwrap_or(120) as u32,
                rate_limit_key_strategy: row
                    .try_get("rate_limit_key_strategy")
                    .unwrap_or_else(|_| "jwt_sub_tenant".to_string()),
                redis_fail_mode: row
                    .try_get("redis_fail_mode")
                    .unwrap_or_else(|_| "fail_open".to_string()),
                max_body_bytes: row.try_get::<i64, _>("max_body_bytes").unwrap_or(2_097_152) as usize,
                max_json_depth: row.try_get::<i32, _>("max_json_depth").unwrap_or(16) as usize,
                ip_allowlist_cidrs: row.try_get("ip_allowlist_cidrs").unwrap_or_default(),
                ip_denylist_cidrs: row.try_get("ip_denylist_cidrs").unwrap_or_default(),
                oas_validation_mode: row
                    .try_get("oas_validation_mode")
                    .unwrap_or_else(|_| "shadow".to_string()),
                hmac_snap_enabled: row.try_get("hmac_snap_enabled").unwrap_or(false),
                hmac_timestamp_window_sec: row.try_get::<i32, _>("hmac_timestamp_window_sec").unwrap_or(300) as i64,
                idempotency_required: row.try_get("idempotency_required").unwrap_or(false),
                pii_scrubbing_enabled: row.try_get("pii_scrubbing_enabled").unwrap_or(true),
                response_cache_ttl_sec: row.try_get::<i32, _>("response_cache_ttl_sec").unwrap_or(0) as u64,
                cb_failure_threshold: row.try_get::<i32, _>("cb_failure_threshold").unwrap_or(5) as u32,
                cb_open_seconds: row.try_get::<i32, _>("cb_open_seconds").unwrap_or(30) as u64,
                connect_timeout_ms: row.try_get::<i32, _>("connect_timeout_ms").unwrap_or(1500) as u64,
                read_timeout_ms: row.try_get::<i32, _>("read_timeout_ms").unwrap_or(8000) as u64,
                write_timeout_ms: row.try_get::<i32, _>("write_timeout_ms").unwrap_or(5000) as u64,
                safe_retry_max_attempts: row.try_get::<i32, _>("safe_retry_max_attempts").unwrap_or(2) as u32,
                required_scopes,
                policy_flows,
                cors_policy,
                mobile_attestation_mode: row
                    .try_get("mobile_attestation_mode")
                    .unwrap_or_else(|_| "off".to_string()),
                android_package_names: row.try_get("android_package_names").unwrap_or_default(),
                android_cert_sha256_digests: row.try_get("android_cert_sha256_digests").unwrap_or_default(),
                android_require_strong_integrity: row
                    .try_get("android_require_strong_integrity")
                    .unwrap_or(false),
                ios_team_id: row.try_get("ios_team_id").unwrap_or_default(),
                ios_bundle_ids: row.try_get("ios_bundle_ids").unwrap_or_default(),
                attestation_nonce_ttl_sec: row
                    .try_get::<i32, _>("attestation_nonce_ttl_sec")
                    .unwrap_or(180) as u64,
            });
        }
        Some(routes)
    }

    /// Atomic per-minute counter in Host Redis. Returns None when Redis is unreachable.
    /// M-3: INCR + EXPIRE are executed inside a single Lua script so a failed EXPIRE
    /// can never leave a key without TTL (which would permanently lock out a bucket).
    pub async fn check_redis_rate_limit(&self, bucket_key: &str) -> Option<isize> {
        let mut conn = self.redis_conn.clone()?;
        let redis_key = format!("{}:{}", self.redis_key_prefix, bucket_key);
        const LUA: &str = r#"
            local c = redis.call('INCR', KEYS[1])
            if c == 1 or redis.call('TTL', KEYS[1]) < 0 then
                redis.call('EXPIRE', KEYS[1], tonumber(ARGV[1]))
            end
            return c
        "#;
        let count: i64 = redis::cmd("EVAL")
            .arg(LUA)
            .arg(1)
            .arg(&redis_key)
            .arg(60)
            .query_async(&mut conn)
            .await
            .ok()?;
        Some(count as isize)
    }

    /// Instant Token Revocation check (logout / offboarding) via Host Redis.
    /// H-5: returns `None` when Redis is configured but the lookup failed, so the
    /// caller can fail closed instead of silently accepting a revoked token.
    pub async fn is_token_revoked(&self, jti: Option<&str>, sub: &str) -> Option<bool> {
        let Some(mut conn) = self.redis_conn.clone() else {
            // No Redis configured at all: revocation list is not in use.
            return Some(false);
        };
        if let Some(id) = jti {
            let key = format!("aegis:revoked:jti:{}", id);
            match conn.exists::<_, bool>(&key).await {
                Ok(true) => return Some(true),
                Ok(false) => {}
                Err(_) => return None,
            }
        }
        let sub_key = format!("aegis:revoked:sub:{}", sub);
        match conn.exists::<_, bool>(&sub_key).await {
            Ok(v) => Some(v),
            Err(_) => None,
        }
    }

    /// H-3: Single-use replay guard for HMAC-SNAP signed requests (SET NX EX).
    /// Returns Some(true) when the signature is fresh, Some(false) on replay,
    /// and None when Redis is unavailable.
    pub async fn claim_hmac_replay(&self, replay_key: &str, ttl_secs: u64) -> Option<bool> {
        let mut conn = self.redis_conn.clone()?;
        let key = format!("aegis:hmac:replay:{}", replay_key);
        let claimed: Option<String> = redis::cmd("SET")
            .arg(&key)
            .arg("1")
            .arg("NX")
            .arg("EX")
            .arg(ttl_secs.max(30))
            .query_async(&mut conn)
            .await
            .ok()?;
        Some(claimed.is_some())
    }

    /// Idempotency / Replay Guard via Redis SET NX EX (returns false if duplicate key already processed).
    pub async fn claim_idempotency_key(
        &self,
        tenant_slug: &str,
        idempotency_key: &str,
        ttl_secs: u64,
    ) -> Option<bool> {
        let mut conn = self.redis_conn.clone()?;
        let key = format!("aegis:idem:{}:{}", tenant_slug, idempotency_key);
        let claimed: Option<String> = redis::cmd("SET")
            .arg(&key)
            .arg("1")
            .arg("NX")
            .arg("EX")
            .arg(ttl_secs.max(60))
            .query_async(&mut conn)
            .await
            .ok()?;
        Some(claimed.is_some())
    }

    /// Issues a single-use cryptographic challenge nonce in Host Redis for Play Integrity / App Attest.
    pub async fn issue_attestation_nonce(&self, nonce: &str, ttl_secs: u64) -> bool {
        let Some(mut conn) = self.redis_conn.clone() else {
            return false;
        };
        let key = format!("aegis:attest:nonce:{}", nonce);
        conn.set_ex::<_, _, ()>(&key, "1", ttl_secs.clamp(30, 600))
            .await
            .is_ok()
    }

    /// Atomically consumes a single-use attestation nonce (GETDEL) to block replay attacks.
    pub async fn consume_attestation_nonce(&self, nonce: &str) -> Option<bool> {
        let mut conn = self.redis_conn.clone()?;
        let key = format!("aegis:attest:nonce:{}", nonce);
        let existed: Option<String> = redis::cmd("GETDEL")
            .arg(&key)
            .query_async(&mut conn)
            .await
            .ok()?;
        Some(existed.is_some())
    }

    /// Enforces strictly increasing Apple App Attest sign counter per key_id in Host Redis.
    pub async fn advance_ios_attest_counter(&self, key_id: &str, new_counter: u64) -> Option<bool> {
        let mut conn = self.redis_conn.clone()?;
        let key = format!("aegis:attest:ios:counter:{}", key_id);
        let prev: u64 = conn.get::<_, Option<u64>>(&key).await.ok()?.unwrap_or(0);
        if new_counter <= prev {
            return Some(false);
        }
        let _: Result<(), _> = conn.set_ex(&key, new_counter, 86400 * 30).await;
        Some(true)
    }

    /// Optional GET response cache lookup in Host Redis.
    /// M-5: currently unused — the gateway no longer reads a response cache keyed only by
    /// `tenant:path` (no query string / subject identity) until a safe key scheme is implemented.
    #[allow(dead_code)]
    pub async fn get_cached_response(&self, cache_key: &str) -> Option<String> {
        let mut conn = self.redis_conn.clone()?;
        conn.get::<_, Option<String>>(cache_key).await.ok().flatten()
    }

    /// Stores GET response payload in Host Redis with TTL.
    #[allow(dead_code)]
    pub async fn set_cached_response(&self, cache_key: &str, body: &str, ttl_secs: u64) {
        if ttl_secs == 0 {
            return;
        }
        if let Some(mut conn) = self.redis_conn.clone() {
            let _: Result<(), _> = conn.set_ex(cache_key, body, ttl_secs).await;
        }
    }

    /// Validates an incoming X-Api-Key using SHA-256 digest against Host Redis cache -> Host PostgreSQL.
    pub async fn verify_api_key(&self, raw_api_key: &str, tenant_slug: &str) -> bool {
        let mut hasher = Sha256::new();
        hasher.update(raw_api_key.as_bytes());
        let key_hash = format!("{:x}", hasher.finalize());

        let cache_key = format!("aegis:apikey:{}:{}", tenant_slug, key_hash);
        if let Some(mut conn) = self.redis_conn.clone() {
            if let Ok(Some(cached)) = conn.get::<_, Option<String>>(&cache_key).await {
                return cached == "1";
            }
        }

        let Some(pool) = self.pg_pool.as_ref() else {
            return false;
        };

        let found: Option<(i64,)> = sqlx::query_as(
            r#"
            SELECT 1::BIGINT
            FROM api_subscriptions sub
            INNER JOIN tenants t ON t.id = sub.tenant_id
            WHERE sub.api_key_sha256 = $1
              AND t.slug = $2
              AND sub.status = 'ACTIVE'
              AND (sub.expires_at IS NULL OR sub.expires_at > NOW())
            LIMIT 1
            "#,
        )
        .bind(&key_hash)
        .bind(tenant_slug)
        .fetch_optional(pool)
        .await
        .ok()
        .flatten();

        let valid = found.is_some();
        if let Some(mut conn) = self.redis_conn.clone() {
            let _: Result<(), _> = conn.set_ex(&cache_key, if valid { "1" } else { "0" }, 30).await;
        }
        valid
    }

    /// Health probe used by /readyz admin endpoint.
    pub async fn check_health(&self) -> (bool, bool) {
        let pg_ok = if let Some(pool) = self.pg_pool.as_ref() {
            sqlx::query("SELECT 1").execute(pool).await.is_ok()
        } else {
            true
        };
        let redis_ok = if let Some(mut conn) = self.redis_conn.clone() {
            redis::cmd("PING")
                .query_async::<String>(&mut conn)
                .await
                .is_ok()
        } else {
            true
        };
        (pg_ok, redis_ok)
    }

    /// Verifies OAuth2 client_credentials using constant-time salted SHA-256 against PostgreSQL.
    /// Expected stored hash format: "sha256_salted_v1$<salt_hex>$<sha256_hex(salt_hex + ':' + secret)>"
    pub async fn verify_oauth_client_credentials(
        &self,
        client_id: &str,
        client_secret: &str,
    ) -> Option<(String, Vec<String>, String)> {
        let pool = self.pg_pool.as_ref()?;
        let row = sqlx::query(
            r#"
            SELECT t.slug AS tenant_slug, c.scopes, c.name, c.secret_hash
            FROM control_plane_oauth_clients c
            INNER JOIN tenants t ON t.id = c.tenant_id
            WHERE c.client_id_public = $1
              AND c.status = 'active'
              AND t.status = 'active'
            LIMIT 1
            "#,
        )
        .bind(client_id)
        .fetch_optional(pool)
        .await
        .ok()??;

        let stored_hash: String = row.try_get("secret_hash").unwrap_or_default();
        let mut parts = stored_hash.split('$');
        let scheme = parts.next()?;
        let salt = parts.next()?;
        let expected_hex = parts.next()?;
        if scheme != "sha256_salted_v1" || salt.is_empty() || expected_hex.is_empty() {
            return None;
        }

        let mut hasher = Sha256::new();
        hasher.update(salt.as_bytes());
        hasher.update(b":");
        hasher.update(client_secret.as_bytes());
        let computed_hex = format!("{:x}", hasher.finalize());

        if computed_hex.len() == expected_hex.len()
            && bool::from(computed_hex.as_bytes().ct_eq(expected_hex.as_bytes()))
        {
            let tenant_slug: String = row.try_get("tenant_slug").unwrap_or_default();
            let scopes: Vec<String> = row.try_get("scopes").unwrap_or_default();
            let name: String = row.try_get("name").unwrap_or_default();
            Some((tenant_slug, scopes, name))
        } else {
            None
        }
    }

    /// Persists a scrubbed access log row asynchronously into Host PostgreSQL.
    pub async fn insert_access_log(&self, rec: &AccessLogRecord) {
        let Some(pool) = self.pg_pool.as_ref() else {
            return;
        };
        let service_uuid = rec
            .service_id
            .as_deref()
            .and_then(|s| Uuid::parse_str(s).ok());
        if let Err(err) = sqlx::query(
            r#"
            INSERT INTO gateway_access_logs (
                trace_id, service_id, tenant_slug, route_template, method, path,
                status, latency_ms, upstream, entrypoint, pqc_cipher, detail_scrubbed
            ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
            "#,
        )
        .bind(&rec.trace_id)
        .bind(service_uuid)
        .bind(&rec.tenant)
        .bind(&rec.route_template)
        .bind(&rec.method)
        .bind(&rec.path)
        .bind(rec.status as i32)
        .bind(rec.latency_ms.min(i32::MAX as u64) as i32)
        .bind(&rec.upstream)
        .bind(&rec.entrypoint)
        .bind(&rec.pqc_cipher)
        .bind(&rec.detail_scrubbed)
        .execute(pool)
        .await
        {
            warn!("Failed to persist gateway_access_logs row: {}", err);
        }
    }
}
