-- AegisGate Phase P0 + P1 Production Baseline Migration (Host PostgreSQL 14+)
-- Run after 001_init_aegisgate.sql:
--   psql "$DATABASE_URL" -f gateway-rust/migrations/002_p0_p1_production_baseline.sql

CREATE TABLE IF NOT EXISTS gateway_security_policies (
    service_id                  UUID PRIMARY KEY REFERENCES api_services(id) ON DELETE CASCADE,
    kill_switch_enabled         BOOLEAN NOT NULL DEFAULT FALSE,
    kill_switch_retry_after_sec INTEGER NOT NULL DEFAULT 120,
    rate_limit_key_strategy     TEXT NOT NULL DEFAULT 'jwt_sub_tenant'
        CHECK (rate_limit_key_strategy IN ('jwt_sub_tenant', 'api_key', 'tenant_service', 'client_ip')),
    -- L-7: default remains fail_open for backwards compatibility; set fail_closed explicitly
    -- for payment/core routes (recommended) so Redis outages deny instead of degrade.
    redis_fail_mode             TEXT NOT NULL DEFAULT 'fail_open'
        CHECK (redis_fail_mode IN ('fail_open', 'fail_closed')),
    max_body_bytes              BIGINT NOT NULL DEFAULT 2097152,
    max_json_depth              INTEGER NOT NULL DEFAULT 16,
    ip_allowlist_cidrs          TEXT[] NOT NULL DEFAULT '{}',
    ip_denylist_cidrs           TEXT[] NOT NULL DEFAULT '{}',
    oas_validation_mode         TEXT NOT NULL DEFAULT 'shadow'
        CHECK (oas_validation_mode IN ('off', 'shadow', 'enforce')),
    hmac_snap_enabled           BOOLEAN NOT NULL DEFAULT FALSE,
    hmac_timestamp_window_sec   INTEGER NOT NULL DEFAULT 300,
    idempotency_required        BOOLEAN NOT NULL DEFAULT FALSE,
    pii_scrubbing_enabled       BOOLEAN NOT NULL DEFAULT TRUE,
    response_cache_ttl_sec      INTEGER NOT NULL DEFAULT 0,
    cb_failure_threshold        INTEGER NOT NULL DEFAULT 5,
    cb_open_seconds             INTEGER NOT NULL DEFAULT 30,
    connect_timeout_ms          INTEGER NOT NULL DEFAULT 1500,
    read_timeout_ms             INTEGER NOT NULL DEFAULT 8000,
    write_timeout_ms            INTEGER NOT NULL DEFAULT 5000,
    safe_retry_max_attempts     INTEGER NOT NULL DEFAULT 2,
    updated_at                  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Immutable configuration revisions with Maker-Checker (Four-Eyes) approval & N-1 rollback
CREATE TABLE IF NOT EXISTS config_revisions (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    service_id          UUID NOT NULL REFERENCES api_services(id) ON DELETE CASCADE,
    revision_number     INTEGER NOT NULL,
    environment         TEXT NOT NULL DEFAULT 'prod',
    config_checksum     TEXT NOT NULL,
    snapshot_json       JSONB NOT NULL,
    diff_summary        TEXT NOT NULL,
    created_by          TEXT NOT NULL,
    approved_by         TEXT,
    approval_status     TEXT NOT NULL DEFAULT 'PENDING_APPROVAL'
        CHECK (approval_status IN ('PENDING_APPROVAL', 'APPROVED', 'REJECTED', 'ROLLED_BACK')),
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    approved_at         TIMESTAMPTZ,
    UNIQUE (service_id, revision_number)
);

-- Durable token revocation table (mirrored to Host Redis for O(1) hot-path rejection)
CREATE TABLE IF NOT EXISTS token_revocations (
    id                  BIGSERIAL PRIMARY KEY,
    tenant_id           UUID REFERENCES tenants(id) ON DELETE CASCADE,
    jti                 TEXT,
    subject_id          TEXT,
    reason              TEXT NOT NULL,
    revoked_by          TEXT NOT NULL,
    expires_at          TIMESTAMPTZ NOT NULL,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Idempotent hourly usage metering for SLA reporting and tenant chargeback
CREATE TABLE IF NOT EXISTS usage_metering_buckets (
    bucket_start        TIMESTAMPTZ NOT NULL,
    tenant_slug         TEXT NOT NULL,
    service_slug        TEXT NOT NULL,
    route_template      TEXT NOT NULL,
    request_count       BIGINT NOT NULL DEFAULT 0,
    error_5xx_count     BIGINT NOT NULL DEFAULT 0,
    rate_limited_count  BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY (bucket_start, tenant_slug, service_slug, route_template)
);

CREATE INDEX IF NOT EXISTS idx_config_revisions_approved
    ON config_revisions (service_id, approval_status, revision_number DESC);
CREATE INDEX IF NOT EXISTS idx_token_revocations_jti
    ON token_revocations (jti) WHERE jti IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_token_revocations_sub
    ON token_revocations (subject_id) WHERE subject_id IS NOT NULL;
