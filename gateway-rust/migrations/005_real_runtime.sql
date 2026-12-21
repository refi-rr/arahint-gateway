-- ============================================================================
-- Arahint Gateway — Real Runtime Extension (PostgreSQL 14+)
-- Adds:
--   1. Salted SHA-256 client_secret verification on control_plane_oauth_clients
--   2. Real gateway_access_logs table for Analytics & Logs observability
-- Safe & idempotent: automatically executed on Control Plane startup, or run:
--   psql "$DATABASE_URL" -f gateway-rust/migrations/005_real_runtime.sql
-- ============================================================================

ALTER TABLE control_plane_oauth_clients
    ADD COLUMN IF NOT EXISTS secret_hash TEXT NOT NULL DEFAULT '';

CREATE TABLE IF NOT EXISTS gateway_access_logs (
    id              BIGSERIAL PRIMARY KEY,
    trace_id        TEXT NOT NULL,
    service_id      UUID REFERENCES api_services(id) ON DELETE SET NULL,
    tenant_slug     TEXT NOT NULL,
    route_template  TEXT NOT NULL,
    method          TEXT NOT NULL,
    path            TEXT NOT NULL,
    status          INTEGER NOT NULL,
    latency_ms      INTEGER NOT NULL,
    upstream        TEXT NOT NULL DEFAULT '',
    entrypoint      TEXT NOT NULL DEFAULT 'HTTP Proxy',
    pqc_cipher      TEXT NOT NULL DEFAULT 'X25519MLKEM768',
    detail_scrubbed TEXT NOT NULL DEFAULT '',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

ALTER TABLE gateway_access_logs
    ADD COLUMN IF NOT EXISTS upstream TEXT NOT NULL DEFAULT '';

CREATE INDEX IF NOT EXISTS idx_access_logs_created_at
    ON gateway_access_logs (created_at DESC);

CREATE INDEX IF NOT EXISTS idx_access_logs_service_created
    ON gateway_access_logs (service_id, created_at DESC);
