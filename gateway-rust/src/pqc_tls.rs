use rustls::crypto::CryptoProvider;

/// Installs Rustls with NIST FIPS 203 Post-Quantum Hybrid Key Exchange (X25519MLKEM768)
/// backed by AWS-LC-RS, ensuring harvest-now-decrypt-later resistance across edge TLS
/// and East-West Service Mesh mTLS tunnels.
pub fn install_quantum_safe_provider() -> Result<(), String> {
    let provider: CryptoProvider = rustls_post_quantum::provider();
    provider
        .install_default()
        .map_err(|_| "CryptoProvider was already installed".to_string())
}
