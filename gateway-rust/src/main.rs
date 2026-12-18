mod pqc_tls;
mod proxy;
mod storage;

use arc_swap::ArcSwap;
use pingora_core::listeners::tls::TlsSettings;
use pingora_core::server::Server;
use pingora_proxy::http_proxy_service;
use proxy::{AegisGatewayProxy, GatewayRuntimeConfig};
use std::sync::Arc;
use storage::HostDatastores;
use tracing::info;

fn main() {
    tracing_subscriber::fmt()
        .json()
        .with_env_filter("info,aegisgate_proxy=debug")
        .init();

    let config_path = std::env::var("AEGIS_CONFIG_PATH")
        .unwrap_or_else(|_| "/etc/aegisgate/gateway.yaml".to_string());
    let environment = std::env::var("AEGIS_ENV").unwrap_or_else(|_| "prod".to_string());

    // Connect to existing Host PostgreSQL (DATABASE_URL) and Host Redis (REDIS_URL)
    let bootstrap_rt = tokio::runtime::Runtime::new().expect("Failed to create bootstrap runtime");
    let datastores = bootstrap_rt.block_on(HostDatastores::connect_from_env());

    let mut initial_cfg = GatewayRuntimeConfig::load_or_default(&config_path);
    if let Some(db_routes) = bootstrap_rt.block_on(datastores.load_active_routes(&environment)) {
        if !db_routes.is_empty() {
            info!(
                "Loaded {} active API routes from Host PostgreSQL (env={})",
                db_routes.len(),
                environment
            );
            initial_cfg.routes = db_routes;
        }
    }

    let shared_cfg = Arc::new(ArcSwap::from_pointee(initial_cfg));

    // Install Post-Quantum hybrid X25519MLKEM768 Rustls CryptoProvider (NIST FIPS 203)
    pqc_tls::install_quantum_safe_provider()
        .expect("Failed to install Post-Quantum X25519MLKEM768 crypto provider");

    let mut server = Server::new(None).expect("Failed to bootstrap Pingora server");
    server.bootstrap();

    let proxy_app = AegisGatewayProxy::new(Arc::clone(&shared_cfg), Arc::new(datastores));
    let mut gateway_service = http_proxy_service(&server.configuration, proxy_app);

    // Plain HTTP edge listener (internal / redirect)
    gateway_service.add_tcp("0.0.0.0:8080");

    // Quantum-Safe TLS 1.3 edge listener (X25519MLKEM768 + ML-DSA-65 cert chain)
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

    info!("AegisGate Pingora Data Plane initialized on :8080 (HTTP) and :8443 (PQC TLS)");
    server.add_service(gateway_service);
    server.run_forever();
}
