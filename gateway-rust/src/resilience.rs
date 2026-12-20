use hmac::{Hmac, Mac};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;
use tokio::sync::mpsc;
use tracing::{info, warn};

use crate::security::scrub_pii;

type HmacSha256 = Hmac<Sha256>;

/// Per-upstream Circuit Breaker (Closed -> Open -> Half-Open) with outlier ejection.
#[derive(Debug, Clone)]
struct CircuitState {
    consecutive_failures: u32,
    opened_until: Option<Instant>,
}

pub struct CircuitBreakerRegistry {
    states: Mutex<HashMap<String, CircuitState>>,
}

impl CircuitBreakerRegistry {
    pub fn new() -> Self {
        Self {
            states: Mutex::new(HashMap::new()),
        }
    }

    pub fn is_open(&self, upstream_key: &str) -> bool {
        let mut map = self.states.lock();
        if let Some(st) = map.get_mut(upstream_key) {
            if let Some(until) = st.opened_until {
                if Instant::now() < until {
                    return true;
                }
                // Half-open probe allowed
                st.opened_until = None;
                st.consecutive_failures = st.consecutive_failures.saturating_sub(1);
            }
        }
        false
    }

    pub fn record_success(&self, upstream_key: &str) {
        let mut map = self.states.lock();
        map.insert(
            upstream_key.to_string(),
            CircuitState {
                consecutive_failures: 0,
                opened_until: None,
            },
        );
    }

    pub fn record_failure(&self, upstream_key: &str, threshold: u32, open_secs: u64) {
        let mut map = self.states.lock();
        let entry = map.entry(upstream_key.to_string()).or_insert(CircuitState {
            consecutive_failures: 0,
            opened_until: None,
        });
        entry.consecutive_failures = entry.consecutive_failures.saturating_add(1);
        if entry.consecutive_failures >= threshold.max(1) {
            entry.opened_until = Some(Instant::now() + Duration::from_secs(open_secs.max(5)));
            warn!(
                upstream = upstream_key,
                failures = entry.consecutive_failures,
                open_secs,
                "Circuit breaker tripped OPEN"
            );
        }
    }
}

/// Safe retry guard: retries are allowed ONLY for idempotent methods or POST with Idempotency-Key.
pub fn is_retry_safe(method: &str, has_idempotency_key: bool) -> bool {
    matches!(method, "GET" | "HEAD" | "OPTIONS" | "PUT" | "DELETE")
        || (method == "POST" && has_idempotency_key)
}

/// Bounded asynchronous access logger with backpressure drop counter (prevents OOM under log sink stalls).
#[derive(Debug, Clone, Serialize)]
pub struct AccessLogRecord {
    pub trace_id: String,
    pub service_id: Option<String>,
    pub tenant: String,
    pub route_template: String,
    pub method: String,
    pub path: String,
    pub status: u16,
    pub latency_ms: u64,
    pub upstream: String,
    pub entrypoint: String,
    pub pqc_cipher: String,
    pub detail_scrubbed: String,
}

#[derive(Clone)]
pub struct BoundedAuditLogger {
    tx: mpsc::Sender<AccessLogRecord>,
    dropped: Arc<AtomicU64>,
}

impl BoundedAuditLogger {
    pub fn new_channel(capacity: usize) -> (Self, mpsc::Receiver<AccessLogRecord>) {
        let (tx, rx) = mpsc::channel::<AccessLogRecord>(capacity.max(256));
        let dropped = Arc::new(AtomicU64::new(0));
        (Self { tx, dropped }, rx)
    }

    pub async fn drain_loop(
        mut rx: mpsc::Receiver<AccessLogRecord>,
        datastores: Arc<crate::storage::HostDatastores>,
    ) {
        while let Some(rec) = rx.recv().await {
            if let Ok(line) = serde_json::to_string(&rec) {
                info!(target: "aegis_access_log", "{}", line);
            }
            datastores.insert_access_log(&rec).await;
        }
    }

    #[allow(dead_code)]
    pub fn spawn(
        capacity: usize,
        datastores: Arc<crate::storage::HostDatastores>,
    ) -> Self {
        let (logger, rx) = Self::new_channel(capacity);
        tokio::spawn(Self::drain_loop(rx, datastores));
        logger
    }

    pub fn enqueue(&self, mut record: AccessLogRecord, scrub_enabled: bool) {
        if scrub_enabled {
            record.detail_scrubbed = scrub_pii(&record.detail_scrubbed);
        }
        if self.tx.try_send(record).is_err() {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn dropped_count(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }
}

/// Cardinality-controlled Prometheus metrics keyed strictly by route_template (never raw path or user_id).
pub struct GatewayMetrics {
    route_requests: Mutex<HashMap<(String, String, u16), u64>>,
    rate_limited_total: AtomicU64,
    circuit_open_total: AtomicU64,
    config_checksum: Mutex<String>,
}

impl GatewayMetrics {
    pub fn new(initial_checksum: String) -> Self {
        Self {
            route_requests: Mutex::new(HashMap::new()),
            rate_limited_total: AtomicU64::new(0),
            circuit_open_total: AtomicU64::new(0),
            config_checksum: Mutex::new(initial_checksum),
        }
    }

    pub fn observe_request(&self, tenant: &str, route_template: &str, status: u16) {
        let mut map = self.route_requests.lock();
        *map.entry((tenant.to_string(), route_template.to_string(), status))
            .or_insert(0) += 1;
    }

    pub fn inc_rate_limited(&self) {
        self.rate_limited_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_circuit_open(&self) {
        self.circuit_open_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn set_config_checksum(&self, checksum: String) {
        *self.config_checksum.lock() = checksum;
    }

    pub fn config_checksum(&self) -> String {
        self.config_checksum.lock().clone()
    }

    pub fn render_prometheus(&self, dropped_logs: u64) -> String {
        let mut out = String::from(
            "# HELP aegis_requests_total Total gateway HTTP requests by tenant, route_template, and status\n\
             # TYPE aegis_requests_total counter\n",
        );
        let map = self.route_requests.lock();
        for ((tenant, template, status), count) in map.iter() {
            out.push_str(&format!(
                "aegis_requests_total{{tenant=\"{}\",route_template=\"{}\",status=\"{}\"}} {}\n",
                tenant, template, status, count
            ));
        }
        out.push_str(&format!(
            "# HELP aegis_rate_limited_total Total requests rejected with HTTP 429\n\
             # TYPE aegis_rate_limited_total counter\n\
             aegis_rate_limited_total {}\n\
             # HELP aegis_circuit_open_total Total requests short-circuited by open circuit breaker\n\
             # TYPE aegis_circuit_open_total counter\n\
             aegis_circuit_open_total {}\n\
             # HELP aegis_access_log_dropped_total Access log records dropped due to backpressure\n\
             # TYPE aegis_access_log_dropped_total counter\n\
             aegis_access_log_dropped_total {}\n",
            self.rate_limited_total.load(Ordering::Relaxed),
            self.circuit_open_total.load(Ordering::Relaxed),
            dropped_logs
        ));
        out
    }

    pub fn render_json(&self, dropped_logs: u64) -> String {
        let map = self.route_requests.lock();
        let series: Vec<serde_json::Value> = map
            .iter()
            .map(|((tenant, template, status), count)| {
                serde_json::json!({
                    "tenant": tenant,
                    "route_template": template,
                    "status": status,
                    "count": count,
                })
            })
            .collect();
        serde_json::json!({
            "config_checksum": self.config_checksum(),
            "rate_limited_total": self.rate_limited_total.load(Ordering::Relaxed),
            "circuit_open_total": self.circuit_open_total.load(Ordering::Relaxed),
            "access_log_dropped_total": dropped_logs,
            "requests": series,
        })
        .to_string()
    }
}

/// Autonomous Data Plane Survival: HMAC-signed last-known-good snapshot persisted to local disk.
#[derive(Debug, Serialize, Deserialize)]
struct SignedSnapshotEnvelope {
    checksum_sha256: String,
    hmac_sha256: String,
    payload_json: String,
}

pub fn compute_config_checksum(payload_json: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(payload_json.as_bytes());
    hex::encode(hasher.finalize())
}

pub fn save_signed_lkg_snapshot(path: &str, payload_json: &str, signing_key: &[u8]) -> Result<String, String> {
    let checksum = compute_config_checksum(payload_json);
    let mut mac = HmacSha256::new_from_slice(signing_key).map_err(|_| "Invalid snapshot signing key")?;
    mac.update(payload_json.as_bytes());
    let sig = hex::encode(mac.finalize().into_bytes());

    let env = SignedSnapshotEnvelope {
        checksum_sha256: checksum.clone(),
        hmac_sha256: sig,
        payload_json: payload_json.to_string(),
    };
    let serialized = serde_json::to_string_pretty(&env).map_err(|e| e.to_string())?;
    if let Some(parent) = Path::new(path).parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    std::fs::write(path, serialized).map_err(|e| e.to_string())?;
    Ok(checksum)
}

pub fn load_verified_lkg_snapshot(path: &str, signing_key: &[u8]) -> Option<(String, String)> {
    let raw = std::fs::read_to_string(path).ok()?;
    let env: SignedSnapshotEnvelope = serde_json::from_str(&raw).ok()?;
    let mut mac = HmacSha256::new_from_slice(signing_key).ok()?;
    mac.update(env.payload_json.as_bytes());
    let expected = hex::encode(mac.finalize().into_bytes());
    if expected.as_bytes().len() == env.hmac_sha256.as_bytes().len()
        && bool::from(expected.as_bytes().ct_eq(env.hmac_sha256.as_bytes()))
    {
        Some((env.payload_json, env.checksum_sha256))
    } else {
        warn!("Rejected tampered LKG snapshot at {}", path);
        None
    }
}
