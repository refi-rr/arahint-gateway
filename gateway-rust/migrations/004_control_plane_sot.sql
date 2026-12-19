-- ============================================================================
-- AegisGate Single Source of Truth — Control Plane Extension (PostgreSQL 14+)
-- Companion to 001_init_aegisgate.sql, 002_p0_p1_production_baseline.sql,
-- and 003_mobile_app_attestation.sql.
-- Safe & idempotent: automatically executed on Control Plane startup, or run
-- manually via:
--   psql "$DATABASE_URL" -f gateway-rust/migrations/004_control_plane_sot.sql
-- ============================================================================

ALTER TABLE api_services
    ADD COLUMN IF NOT EXISTS description      TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS rate_limit_burst INTEGER NOT NULL DEFAULT 60,
    ADD COLUMN IF NOT EXISTS pqc_cipher_suite TEXT NOT NULL DEFAULT 'TLSv1.3 / X25519MLKEM768 + ML-DSA-65',
    ADD COLUMN IF NOT EXISTS routes_json      JSONB NOT NULL DEFAULT '[]'::jsonb,
    ADD COLUMN IF NOT EXISTS owner_uid        TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS ui_config_json   JSONB NOT NULL DEFAULT '{}'::jsonb;

-- Tracks which password-authenticated Firebase Admin UIDs can mutate the Control Plane.
-- First password-authenticated user initializes this table atomically when empty.
CREATE TABLE IF NOT EXISTS control_plane_admins (
    uid          TEXT PRIMARY KEY,
    email        TEXT NOT NULL,
    display_name TEXT NOT NULL DEFAULT '',
    granted_at   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- OAuth2 client metadata (never plaintext secrets)
CREATE TABLE IF NOT EXISTS control_plane_oauth_clients (
    id               UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id        UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    owner_uid        TEXT NOT NULL DEFAULT '',
    name             TEXT NOT NULL,
    client_id_public TEXT NOT NULL UNIQUE,
    secret_prefix    TEXT NOT NULL,
    grant_types      TEXT[] NOT NULL DEFAULT ARRAY['client_credentials'],
    scopes           TEXT[] NOT NULL DEFAULT ARRAY['api:read'],
    status           TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'revoked')),
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Broadcast notifications published from the Control Plane
CREATE TABLE IF NOT EXISTS control_plane_broadcast_messages (
    id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    title      TEXT NOT NULL,
    channel    TEXT NOT NULL CHECK (channel IN ('PORTAL_NOTIFICATION', 'WEBHOOK', 'EMAIL')),
    audience   TEXT NOT NULL,
    body       TEXT NOT NULL,
    sent_at    TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_cp_oauth_tenant ON control_plane_oauth_clients (tenant_id);
CREATE INDEX IF NOT EXISTS idx_cp_broadcast_created_at ON control_plane_broadcast_messages (created_at DESC);
