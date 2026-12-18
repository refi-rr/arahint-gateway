use redis::aio::ConnectionManager;
use redis::AsyncCommands;
use sha2::{Digest, Sha256};
use sqlx::postgres::PgPoolOptions;
use sqlx::{PgPool, Row};
use std::time::Duration;
use tracing::{info, warn};

use crate::proxy::RouteRule;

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
                            "Could not connect to Host PostgreSQL; falling back to gateway.yaml: {}",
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
                        info!("Connected to Host Redis for distributed rate limiting & key cache");
                        Some(mgr)
                    }
                    Err(err) => {
                        warn!(
                            "Host Redis connection failed; using local in-memory rate limiter: {}",
                            err
                        );
                        None
                    }
                },
                Err(err) => {
                    warn!("Invalid REDIS_URL format; using local rate limiter: {}", err);
                    None
                }
            },
            _ => {
                info!("REDIS_URL not set; using local in-memory Pingora rate limiter");
                None
            }
        };

        Self {
            pg_pool,
            redis_conn,
            redis_key_prefix,
        }
    }

    /// Loads active API routes from Host PostgreSQL using parameterized queries.
    pub async fn load_active_routes(&self, environment: &str) -> Option<Vec<RouteRule>> {
        let pool = self.pg_pool.as_ref()?;
        let rows = sqlx::query(
            r#"
            SELECT
                t.slug AS tenant_slug,
                s.slug AS service_slug,
                s.context_path AS path_prefix,
                s.upstream_pool_json,
                s.load_balancer_algo,
                s.rate_limit_rpm,
                s.converter_mode,
                s.oauth_required,
                s.mesh_mtls_spiffe
            FROM api_services s
            INNER JOIN tenants t ON t.id = s.tenant_id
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
            routes.push(RouteRule {
                tenant_slug: row.try_get("tenant_slug").unwrap_or_default(),
                service_slug: row.try_get("service_slug").unwrap_or_default(),
                path_prefix: row.try_get("path_prefix").unwrap_or_default(),
                upstream_pool,
                load_balancer: row
                    .try_get("load_balancer_algo")
                    .unwrap_or_else(|_| "least_conn".to_string()),
                rate_limit_rpm: row.try_get::<i32, _>("rate_limit_rpm").unwrap_or(600) as isize,
                converter_mode: row
                    .try_get("converter_mode")
                    .unwrap_or_else(|_| "passthrough".to_string()),
                oauth_required: row.try_get("oauth_required").unwrap_or(true),
                mesh_mtls_spiffe: row.try_get("mesh_mtls_spiffe").ok(),
            });
        }
        Some(routes)
    }

    /// Atomic per-minute counter in Host Redis. Returns current request count or None on fallback.
    pub async fn check_redis_rate_limit(&self, bucket_key: &str) -> Option<isize> {
        let mut conn = self.redis_conn.clone()?;
        let redis_key = format!("{}:{}", self.redis_key_prefix, bucket_key);

        let count: i64 = conn.incr(&redis_key, 1).await.ok()?;
        if count == 1 {
            let _: Result<bool, _> = conn.expire(&redis_key, 60).await;
        }
        Some(count as isize)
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
}
