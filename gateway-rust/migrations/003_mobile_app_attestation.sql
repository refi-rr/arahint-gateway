-- ============================================================================
-- AegisGate Phase P1+ Mobile App Attestation (Android Play Integrity & iOS App Attest)
-- Apply to existing Host PostgreSQL:
--   psql "$DATABASE_URL" -f gateway-rust/migrations/003_mobile_app_attestation.sql
-- ============================================================================

ALTER TABLE gateway_security_policies
    ADD COLUMN IF NOT EXISTS mobile_attestation_mode TEXT NOT NULL DEFAULT 'off'
        CHECK (mobile_attestation_mode IN ('off', 'shadow', 'enforce')),
    ADD COLUMN IF NOT EXISTS android_package_names TEXT[] NOT NULL DEFAULT '{}',
    ADD COLUMN IF NOT EXISTS android_cert_sha256_digests TEXT[] NOT NULL DEFAULT '{}',
    ADD COLUMN IF NOT EXISTS android_require_strong_integrity BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS ios_team_id TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS ios_bundle_ids TEXT[] NOT NULL DEFAULT '{}',
    ADD COLUMN IF NOT EXISTS attestation_nonce_ttl_sec INTEGER NOT NULL DEFAULT 180;

COMMENT ON COLUMN gateway_security_policies.mobile_attestation_mode IS
    'Mobile app attestation enforcement: off, shadow (log only), or enforce (HTTP 403 RFC 9457)';
COMMENT ON COLUMN gateway_security_policies.android_package_names IS
    'Allowed Android applicationId / package names verified against Google Play Integrity API';
COMMENT ON COLUMN gateway_security_policies.android_cert_sha256_digests IS
    'Allowed Android APK signing certificate SHA-256 base64url/hex digests';
COMMENT ON COLUMN gateway_security_policies.ios_team_id IS
    'Apple Developer 10-character Team ID combined with ios_bundle_ids for App Attest RP ID hash';
