mod pqc_tls;
mod proxy;
mod resilience;
mod security;
mod storage;

use arc_swap::ArcSwap;
use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use pingora_core::listeners::tls::TlsSettings;
use pingora_core::server::Server;
use pingora_proxy::http_proxy_service;
use proxy::{AegisGatewayProxy, GatewayRuntimeConfig};
use resilience::{
    compute_config_checksum, load_verified_lkg_snapshot, save_signed_lkg_snapshot,
    BoundedAuditLogger, GatewayMetrics,
};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use storage::HostDatastores;
use tokio::net::TcpListener;
use tracing::{info, warn};

fn spawn_admin_and_hot_reload(
    shared_cfg: Arc<ArcSwap<GatewayRuntimeConfig>>,
    datastores: Arc<HostDatastores>,
    metrics: Arc<GatewayMetrics>,
    audit_logger: BoundedAuditLogger,
    environment: String,
    lkg_path: String,
    snapshot_secret: Vec<u8>,
) {
    std::thread::spawn(move || {
        let rt = tokio::runtime::Runtime::new().expect("admin/hot-reload tokio runtime");
        rt.block_on(async move {
            // Background Task 1: Atomic Hot-Reload Poller from Host PostgreSQL + Signed LKG Snapshot
            let poll_cfg = Arc::clone(&shared_cfg);
            let poll_ds = Arc::clone(&datastores);
            let poll_metrics = Arc::clone(&metrics);
            tokio::spawn(async move {
                let mut ticker = tokio::time::interval(Duration::from_secs(15));
                loop {
                    ticker.tick().await;
                    if let Some(routes) = poll_ds.load_active_routes(&environment).await {
                        if !routes.is_empty() {
                            let next = GatewayRuntimeConfig { routes };
                            if let Ok(json) = serde_json::to_string(&next) {
                                let next_hash = compute_config_checksum(&json);
                                if next_hash != poll_metrics.config_checksum() {
                                    poll_cfg.store(Arc::new(next));
                                    poll_metrics.set_config_checksum(next_hash.clone());
                                    if let Err(err) =
                                        save_signed_lkg_snapshot(&lkg_path, &json, &snapshot_secret)
                                    {
                                        warn!("Failed to persist signed LKG snapshot: {}", err);
                                    } else {
                                        info!(checksum = %next_hash, "Hot-reloaded routes & updated LKG snapshot");
                                    }
                                }
                            }
                        }
                    }
                }
            });

            // Background Task 2: Internal Admin Server on :9090 (/livez, /readyz, /metrics, /config/version)
            let addr: SocketAddr = "0.0.0.0:9090".parse().expect("valid admin socket");
            if let Ok(listener) = TcpListener::bind(addr).await {
                info!("Internal Admin & Observability server listening on :9090 (/livez, /readyz, /metrics)");
                loop {
                    let Ok((stream, _)) = listener.accept().await else { continue };
                    let io = TokioIo::new(stream);
                    let m = Arc::clone(&metrics);
                    let ds = Arc::clone(&datastores);
                    let logger = audit_logger.clone();
                    tokio::spawn(async move {
                        let svc = service_fn(move |req: Request<Incoming>| {
                            let m = Arc::clone(&m);
                            let ds = Arc::clone(&ds);
                            let logger = logger.clone();
                            async move {
                                let path = req.uri().path();
                                let (status, ctype, body) = match path {
                                    "/livez" => (StatusCode::OK, "application/json", r#"{"status":"alive"}"#.to_string()),
                                    "/readyz" => {
                                        let (pg_ok, redis_ok) = ds.check_health().await;
                                        let st = if pg_ok && redis_ok { StatusCode::OK } else { StatusCode::SERVICE_UNAVAILABLE };
                                        (st, "application/json", format!(r#"{{"pg":{},"redis":{}}}"#, pg_ok, redis_ok))
                                    }
                                    "/config/version" => (
                                        StatusCode::OK,
                                        "application/json",
                                        format!(r#"{{"config_checksum":"{}"}}"#, m.config_checksum()),
                                    ),
                                    "/metrics" => (
                                        StatusCode::OK,
                                        "text/plain; version=0.0.4",
                                        m.render_prometheus(logger.dropped_count()),
                                    ),
                                    _ => (StatusCode::NOT_FOUND, "application/json", r#"{"error":"not_found"}"#.to_string()),
                                };
                                let resp = Response::builder()
                                    .status(status)
                                    .header("Content-Type", ctype)
                                    .body(Full::new(Bytes::from(body)))
                                    .unwrap();
                                Ok::<_, hyper::Error>(resp)
                            }
                        });
                        let _ = hyper::server::conn::http1::Builder::new().serve_connection(io, svc).await;
                    });
                }
            }
        });
    });
}

fn main() {
    tracing_subscriber::fmt()
        .json()
        .with_env_filter("info,aegisgate_proxy=debug")
        .init();

    let config_path = std::env::var("AEGIS_CONFIG_PATH")
        .unwrap_or_else(|_| "/etc/aegisgate/gateway.yaml".to_string());
    let lkg_path = std::env::var("AEGIS_LKG_SNAPSHOT_PATH")
        .unwrap_or_else(|_| "/tmp/aegisgate-lkg-snapshot.json".to_string());
    let environment = std::env::var("AEGIS_ENV").unwrap_or_else(|_| "prod".to_string());
    let snapshot_secret = std::env::var("AEGIS_SNAPSHOT_SIGNING_SECRET")
        .unwrap_or_else(|_| uuid::Uuid::new_v4().to_string())
        .into_bytes();

    // Connect to existing Host PostgreSQL & Host Redis
    let bootstrap_rt = tokio::runtime::Runtime::new().expect("Failed to create bootstrap runtime");
    let datastores = Arc::new(bootstrap_rt.block_on(HostDatastores::connect_from_env()));

    // Autonomous Survival Boot Priority: Host PostgreSQL -> Signed LKG Disk Snapshot -> gateway.yaml
    let mut initial_cfg = GatewayRuntimeConfig::load_or_default(&config_path);
    if let Some(db_routes) = bootstrap_rt.block_on(datastores.load_active_routes(&environment)) {
        if !db_routes.is_empty() {
            info!("Loaded {} active routes from Host PostgreSQL", db_routes.len());
            initial_cfg.routes = db_routes;
            if let Ok(json) = serde_json::to_string(&initial_cfg) {
                let _ = save_signed_lkg_snapshot(&lkg_path, &json, &snapshot_secret);
            }
        }
    } else if let Some((lkg_json, checksum)) = load_verified_lkg_snapshot(&lkg_path, &snapshot_secret) {
        if let Ok(restored) = serde_json::from_str::<GatewayRuntimeConfig>(&lkg_json) {
            info!(checksum = %checksum, "Autonomous Survival: booted from verified LKG snapshot");
            initial_cfg = restored;
        }
    }

    let initial_checksum = compute_config_checksum(
        &serde_json::to_string(&initial_cfg).unwrap_or_default(),
    );
    let shared_cfg = Arc::new(ArcSwap::from_pointee(initial_cfg));
    let metrics = Arc::new(GatewayMetrics::new(initial_checksum));
    let audit_logger = bootstrap_rt.block_on(async { BoundedAuditLogger::spawn(4096) });

    spawn_admin_and_hot_reload(
        Arc::clone(&shared_cfg),
        Arc::clone(&datastores),
        Arc::clone(&metrics),
        audit_logger.clone(),
        environment,
        lkg_path,
        snapshot_secret,
    );

    // Install Post-Quantum hybrid X25519MLKEM768 Rustls CryptoProvider (NIST FIPS 203)
    pqc_tls::install_quantum_safe_provider()
        .expect("Failed to install Post-Quantum X25519MLKEM768 crypto provider");

    let mut server = Server::new(None).expect("Failed to bootstrap Pingora server");
    server.bootstrap();

    let proxy_app = AegisGatewayProxy::new(
        Arc::clone(&shared_cfg),
        Arc::clone(&datastores),
        Arc::clone(&metrics),
        audit_logger,
    );
    let mut gateway_service = http_proxy_service(&server.configuration, proxy_app);

    gateway_service.add_tcp("0.0.0.0:8131");

    if let (Ok(cert), Ok(key)) = (
        std::env::var("AEGIS_TLS_CERT"),
        std::env::var("AEGIS_TLS_KEY"),
    ) {
        let mut tls_settings =
            TlsSettings::intermediate(&cert, &key).expect("Invalid PQC TLS certificate paths");
        tls_settings.enable_h2();
        gateway_service.add_tls_with_settings("0.0.0.0:8443", None, tls_settings);
        info!("PQC TLS 1.3 listener enabled on 0.0.0.0:8443 (X25519MLKEM768)");
    }

    info!("AegisGate P0+P1 Data Plane ready on :8131 (HTTP), :8443 (PQC TLS), :9090 (Admin/Metrics)");
    server.add_service(gateway_service);
    server.run_forever();
}
