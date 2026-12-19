import 'dotenv/config';
import express, { NextFunction, Request, Response } from 'express';
import fs from 'node:fs';
import path from 'node:path';
import { getApp, getApps, initializeApp } from 'firebase-admin/app';
import { DecodedIdToken, getAuth } from 'firebase-admin/auth';
import Redis from 'ioredis';
import { Pool } from 'pg';
import {
  classifyPgError,
  deriveUpstreamPoolEntry,
  isValidUuid,
  normalizeContextPath,
  normalizePqcProfile,
  normalizeSlug,
  pqcCipherLabelForProfile,
  resolveServerRole,
  sanitizeServicePatch,
  stripOuterQuotes,
  validateTenantInput,
} from './src/utils/controlPlanePayload';

interface FirebaseAppletConfig {
  projectId?: string;
}

function loadFirebaseProjectId(): string {
  if (process.env.FIREBASE_PROJECT_ID && process.env.FIREBASE_PROJECT_ID.trim()) {
    return process.env.FIREBASE_PROJECT_ID.trim();
  }
  try {
    const cfgPath = path.resolve(process.cwd(), 'firebase-applet-config.json');
    const raw = fs.readFileSync(cfgPath, 'utf8');
    const parsed = JSON.parse(raw) as FirebaseAppletConfig;
    return parsed.projectId || '';
  } catch {
    return '';
  }
}

const firebaseProjectId = loadFirebaseProjectId();
const adminApp = getApps().length
  ? getApp()
  : initializeApp(firebaseProjectId ? { projectId: firebaseProjectId } : undefined);
const adminAuth = getAuth(adminApp);

const databaseUrl = stripOuterQuotes(process.env.DATABASE_URL || '');
const redisUrl = stripOuterQuotes(process.env.REDIS_URL || '');
const rawEnv = stripOuterQuotes(process.env.AEGIS_ENV || 'prod').toLowerCase();
const defaultEnv: 'prod' | 'staging' | 'dev' =
  rawEnv === 'staging' || rawEnv === 'dev' ? rawEnv : 'prod';
const rawGatewayPublicUrl = stripOuterQuotes(
  process.env.GATEWAY_PUBLIC_URL || 'https://api-gateway.arahint.id'
).replace(/\/+$/, '');
const gatewayPublicUrl = /^https?:\/\//i.test(rawGatewayPublicUrl)
  ? rawGatewayPublicUrl
  : 'https://api-gateway.arahint.id';

const hasPostgresConfig = databaseUrl.length > 0 && /^postgres(ql)?:\/\//i.test(databaseUrl);
let pgPool: Pool | null = null;
let pgReady = false;
let pgSchemaReady = false;
let schemaInitPromise: Promise<void> | null = null;
let lastPgError: { code: string; hint: string } | null = null;
let redisClient: Redis | null = null;
let redisReady = false;

const BOOTSTRAP_SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS tenants (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    slug            TEXT NOT NULL UNIQUE,
    name            TEXT NOT NULL,
    tier            TEXT NOT NULL DEFAULT 'enterprise',
    pqc_profile     TEXT NOT NULL DEFAULT 'hybrid_x25519_mlkem768',
    rate_limit_rpm  INTEGER NOT NULL DEFAULT 1200,
    status          TEXT NOT NULL DEFAULT 'active',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS api_services (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id           UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    slug                TEXT NOT NULL,
    name                TEXT NOT NULL,
    version             TEXT NOT NULL DEFAULT '1.0.0',
    environment         TEXT NOT NULL DEFAULT 'prod',
    context_path        TEXT NOT NULL,
    upstream_base_url   TEXT NOT NULL,
    load_balancer_algo  TEXT NOT NULL DEFAULT 'least_conn',
    rate_limit_rpm      INTEGER NOT NULL DEFAULT 600,
    converter_mode      TEXT NOT NULL DEFAULT 'passthrough',
    oauth_required      BOOLEAN NOT NULL DEFAULT TRUE,
    mesh_mtls_spiffe    TEXT,
    policy_flows_json   JSONB NOT NULL DEFAULT '[]'::jsonb,
    upstream_pool_json  JSONB NOT NULL DEFAULT '[]'::jsonb,
    cors_json           JSONB NOT NULL DEFAULT '{}'::jsonb,
    status              TEXT NOT NULL DEFAULT 'active',
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (tenant_id, slug, environment)
);

ALTER TABLE api_services
    ADD COLUMN IF NOT EXISTS description      TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS rate_limit_burst INTEGER NOT NULL DEFAULT 60,
    ADD COLUMN IF NOT EXISTS pqc_cipher_suite TEXT NOT NULL DEFAULT 'TLSv1.3 / X25519MLKEM768 + ML-DSA-65',
    ADD COLUMN IF NOT EXISTS routes_json      JSONB NOT NULL DEFAULT '[]'::jsonb,
    ADD COLUMN IF NOT EXISTS owner_uid        TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS ui_config_json   JSONB NOT NULL DEFAULT '{}'::jsonb;

CREATE TABLE IF NOT EXISTS gateway_security_policies (
    service_id                  UUID PRIMARY KEY REFERENCES api_services(id) ON DELETE CASCADE,
    kill_switch_enabled         BOOLEAN NOT NULL DEFAULT FALSE,
    kill_switch_retry_after_sec INTEGER NOT NULL DEFAULT 120,
    rate_limit_key_strategy     TEXT NOT NULL DEFAULT 'jwt_sub_tenant',
    redis_fail_mode             TEXT NOT NULL DEFAULT 'fail_open',
    max_body_bytes              BIGINT NOT NULL DEFAULT 2097152,
    max_json_depth              INTEGER NOT NULL DEFAULT 16,
    ip_allowlist_cidrs          TEXT[] NOT NULL DEFAULT '{}',
    ip_denylist_cidrs           TEXT[] NOT NULL DEFAULT '{}',
    oas_validation_mode         TEXT NOT NULL DEFAULT 'shadow',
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
    mobile_attestation_mode     TEXT NOT NULL DEFAULT 'off',
    android_package_names       TEXT[] NOT NULL DEFAULT '{}',
    android_cert_sha256_digests TEXT[] NOT NULL DEFAULT '{}',
    android_require_strong_integrity BOOLEAN NOT NULL DEFAULT FALSE,
    ios_team_id                 TEXT NOT NULL DEFAULT '',
    ios_bundle_ids              TEXT[] NOT NULL DEFAULT '{}',
    attestation_nonce_ttl_sec   INTEGER NOT NULL DEFAULT 180,
    updated_at                  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS gateway_audit_events (
    id              BIGSERIAL PRIMARY KEY,
    tenant_id       UUID REFERENCES tenants(id) ON DELETE SET NULL,
    service_id      UUID REFERENCES api_services(id) ON DELETE SET NULL,
    actor           TEXT NOT NULL,
    event_type      TEXT NOT NULL,
    category        TEXT NOT NULL,
    detail          TEXT NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS control_plane_admins (
    uid          TEXT PRIMARY KEY,
    email        TEXT NOT NULL,
    display_name TEXT NOT NULL DEFAULT '',
    granted_at   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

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

CREATE TABLE IF NOT EXISTS control_plane_broadcast_messages (
    id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    title      TEXT NOT NULL,
    channel    TEXT NOT NULL CHECK (channel IN ('PORTAL_NOTIFICATION', 'WEBHOOK', 'EMAIL')),
    audience   TEXT NOT NULL,
    body       TEXT NOT NULL,
    sent_at    TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
`;

async function ensureSchemaReady(): Promise<boolean> {
  if (!pgPool) return false;
  if (pgSchemaReady) return true;
  if (schemaInitPromise) {
    await schemaInitPromise;
    return pgSchemaReady;
  }
  schemaInitPromise = (async () => {
    try {
      const existing = await pgPool!.query<{ missing: boolean }>(
        `SELECT (
           to_regclass('public.tenants') IS NULL OR
           to_regclass('public.api_services') IS NULL OR
           to_regclass('public.gateway_security_policies') IS NULL OR
           to_regclass('public.gateway_audit_events') IS NULL OR
           to_regclass('public.control_plane_admins') IS NULL OR
           to_regclass('public.control_plane_oauth_clients') IS NULL OR
           to_regclass('public.control_plane_broadcast_messages') IS NULL
         ) AS missing`
      );
      const colCheck = await pgPool!.query<{ cnt: string }>(
        `SELECT COUNT(*)::text AS cnt
         FROM information_schema.columns
         WHERE table_schema = 'public'
           AND table_name = 'api_services'
           AND column_name IN ('description', 'rate_limit_burst', 'pqc_cipher_suite', 'routes_json', 'owner_uid', 'ui_config_json')`
      );
      if (!existing.rows[0]?.missing && Number(colCheck.rows[0]?.cnt || '0') === 6) {
        pgSchemaReady = true;
        lastPgError = null;
        console.log('[aegisgate-cp] PostgreSQL schema already present (Single Source of Truth active)');
        return;
      }

      // Optional extension (PostgreSQL 13+ already provides gen_random_uuid() natively)
      await pgPool!.query('CREATE EXTENSION IF NOT EXISTS pgcrypto').catch(() => undefined);
      await pgPool!.query(BOOTSTRAP_SCHEMA_SQL);
      pgSchemaReady = true;
      lastPgError = null;
      console.log('[aegisgate-cp] PostgreSQL schema verified (Single Source of Truth active)');
    } catch (err) {
      const diag = classifyPgError(err);
      lastPgError = diag;
      pgSchemaReady = false;
      console.error(
        `[aegisgate-cp] PostgreSQL schema bootstrap error [${diag.code}]: ${diag.hint}`
      );
    } finally {
      schemaInitPromise = null;
    }
  })();
  await schemaInitPromise;
  return pgSchemaReady;
}

async function probePostgres(): Promise<boolean> {
  if (!pgPool) {
    pgReady = false;
    return false;
  }
  try {
    await pgPool.query('SELECT 1');
    pgReady = true;
    if (!pgSchemaReady) {
      await ensureSchemaReady();
    } else {
      lastPgError = null;
    }
    return pgSchemaReady;
  } catch (err) {
    pgReady = false;
    const diag = classifyPgError(err);
    lastPgError = diag;
    console.error(`[aegisgate-cp] PostgreSQL probe failed [${diag.code}]: ${diag.hint}`);
    return false;
  }
}

async function initDatastores() {
  if (hasPostgresConfig) {
    const rawMax = Number(process.env.PG_MAX_CONNECTIONS || 10);
    const max = Number.isFinite(rawMax) ? Math.max(2, Math.min(50, Math.round(rawMax))) : 10;
    try {
      const parsed = new URL(databaseUrl);
      console.log(
        `[aegisgate-cp] Connecting to PostgreSQL target host=${parsed.hostname} port=${parsed.port || '5432'} db=${parsed.pathname.replace(/^\//, '') || 'postgres'}`
      );
    } catch {
      lastPgError = {
        code: 'INVALID_URL',
        hint: 'DATABASE_URL format is invalid. URL-encode special characters in the password and avoid extra quotes.',
      };
      console.error(`[aegisgate-cp] ${lastPgError.hint}`);
    }
    pgPool = new Pool({
      connectionString: databaseUrl,
      max,
      connectionTimeoutMillis: 5000,
      idleTimeoutMillis: 30_000,
    });
    const ok = await probePostgres();
    if (ok) {
      console.log('[aegisgate-cp] Connected to PostgreSQL (Single Source of Truth active)');
    }
  } else {
    if (databaseUrl.length > 0) {
      lastPgError = {
        code: 'INVALID_URL',
        hint: 'DATABASE_URL must start with postgres:// or postgresql:// (check for stray quotes or prefix).',
      };
      console.error(`[aegisgate-cp] ${lastPgError.hint}`);
    } else {
      console.log('[aegisgate-cp] DATABASE_URL not configured — running in Firestore fallback mode');
    }
  }

  if (redisUrl && /^rediss?:\/\//i.test(redisUrl)) {
    try {
      redisClient = new Redis(redisUrl, {
        lazyConnect: true,
        maxRetriesPerRequest: 2,
        enableOfflineQueue: false,
      });
      redisClient.on('ready', () => {
        redisReady = true;
      });
      redisClient.on('end', () => {
        redisReady = false;
      });
      redisClient.on('error', () => {
        redisReady = false;
      });
      await redisClient.connect();
      redisReady = true;
      console.log('[aegisgate-cp] Connected to Redis');
    } catch (err) {
      redisReady = false;
      console.warn(
        '[aegisgate-cp] Redis connection skipped:',
        err instanceof Error ? err.message : 'unavailable'
      );
    }
  }
}

async function notifyGatewayConfigChanged(reason: string): Promise<void> {
  if (!redisClient || !redisReady) return;
  try {
    await redisClient.incr('aegis:config:version');
    await redisClient.publish('aegis:config:reload', JSON.stringify({ reason, at: Date.now() }));
  } catch {
    // Non-fatal: Rust Pingora gateway also polls PostgreSQL every 15s
  }
}

async function appendPgAudit(params: {
  tenantId?: string | null;
  serviceId?: string | null;
  actor: string;
  eventType: string;
  category: string;
  detail: string;
}) {
  if (!pgPool || !pgReady) return;
  try {
    await pgPool.query(
      `INSERT INTO gateway_audit_events (tenant_id, service_id, actor, event_type, category, detail)
       VALUES ($1, $2, $3, $4, $5, $6)`,
      [
        params.tenantId && isValidUuid(params.tenantId) ? params.tenantId : null,
        params.serviceId && isValidUuid(params.serviceId) ? params.serviceId : null,
        params.actor.slice(0, 200),
        params.eventType.slice(0, 80),
        params.category.slice(0, 32),
        params.detail.slice(0, 500),
      ]
    );
  } catch {
    // Non-fatal audit insert
  }
}

interface AuthedRequest extends Request {
  decodedToken?: DecodedIdToken;
  userRole?: 'admin' | 'readonly';
  userProvider?: 'password' | 'google';
  canMutate?: boolean;
}

async function requireAuth(req: AuthedRequest, res: Response, next: NextFunction) {
  const header = req.headers.authorization || '';
  if (!header.startsWith('Bearer ')) {
    res.status(401).json({ error: 'Missing Authorization Bearer token.' });
    return;
  }
  const token = header.slice('Bearer '.length).trim();
  if (!token) {
    res.status(401).json({ error: 'Empty bearer token.' });
    return;
  }

  let decoded: DecodedIdToken;
  try {
    decoded = await adminAuth.verifyIdToken(token);
  } catch {
    res.status(401).json({ error: 'Invalid or expired authentication token.' });
    return;
  }

  const signInProvider = decoded.firebase?.sign_in_provider || '';
  let isRegisteredAdmin = false;

  if (pgPool && pgReady && signInProvider === 'password') {
    const client = await pgPool.connect();
    try {
      await client.query('BEGIN');
      await client.query('SELECT pg_advisory_xact_lock(81301)');
      const countRes = await client.query<{ cnt: string }>('SELECT COUNT(*)::text AS cnt FROM control_plane_admins');
      const count = Number(countRes.rows[0]?.cnt || '0');
      if (count === 0) {
        // Atomically bind the first password-authenticated Firebase Admin UID
        await client.query(
          `INSERT INTO control_plane_admins (uid, email, display_name)
           VALUES ($1, $2, $3)
           ON CONFLICT (uid) DO NOTHING`,
          [
            decoded.uid,
            (decoded.email || 'admin@local').slice(0, 200),
            (typeof decoded.name === 'string' ? decoded.name : '').slice(0, 100),
          ]
        );
        isRegisteredAdmin = true;
      } else {
        const existsRes = await client.query('SELECT 1 FROM control_plane_admins WHERE uid = $1 LIMIT 1', [
          decoded.uid,
        ]);
        isRegisteredAdmin = existsRes.rowCount !== null && existsRes.rowCount > 0;
      }
      await client.query('COMMIT');
    } catch {
      await client.query('ROLLBACK').catch(() => undefined);
      isRegisteredAdmin = false;
    } finally {
      client.release();
    }
  }

  const resolved = resolveServerRole({
    signInProvider,
    emailVerified: Boolean(decoded.email_verified),
    isRegisteredAdmin,
  });

  req.decodedToken = decoded;
  req.userRole = resolved.role;
  req.userProvider = resolved.provider;
  req.canMutate = resolved.canMutate;
  next();
}

function requirePostgres(_req: Request, res: Response, next: NextFunction) {
  if (!pgPool || !pgReady) {
    res.status(503).json({
      error: 'PostgreSQL Single Source of Truth is not connected. Check DATABASE_URL in .env.',
    });
    return;
  }
  next();
}

function requireAdmin(req: AuthedRequest, res: Response, next: NextFunction) {
  if (!req.canMutate || req.userRole !== 'admin') {
    res.status(403).json({
      error: 'Read-only access. Only the Email/Password Administrator can perform changes.',
    });
    return;
  }
  next();
}

function mapTenantRow(r: Record<string, unknown>) {
  return {
    id: String(r.id),
    name: String(r.name),
    slug: String(r.slug),
    ownerUid: 'postgres',
    plan: (r.tier as 'starter' | 'growth' | 'enterprise') || 'enterprise',
    status: (r.status as 'active' | 'suspended') || 'active',
    pqcProfile: normalizePqcProfile(r.pqc_profile),
    rateLimitRpm: Number(r.rate_limit_rpm || 600),
    createdAtIso: r.created_at instanceof Date ? r.created_at.toISOString() : String(r.created_at || new Date().toISOString()),
  };
}

const SERVICE_SELECT_SQL = `
  SELECT s.*, t.slug AS tenant_slug,
         gp.service_id AS gp_service_id,
         gp.kill_switch_enabled AS gp_kill_switch_enabled,
         gp.kill_switch_retry_after_sec AS gp_kill_switch_retry_after_sec,
         gp.rate_limit_key_strategy AS gp_rate_limit_key_strategy,
         gp.redis_fail_mode AS gp_redis_fail_mode,
         gp.max_body_bytes AS gp_max_body_bytes,
         gp.max_json_depth AS gp_max_json_depth,
         gp.ip_allowlist_cidrs AS gp_ip_allowlist_cidrs,
         gp.ip_denylist_cidrs AS gp_ip_denylist_cidrs,
         gp.oas_validation_mode AS gp_oas_validation_mode,
         gp.hmac_snap_enabled AS gp_hmac_snap_enabled,
         gp.hmac_timestamp_window_sec AS gp_hmac_timestamp_window_sec,
         gp.idempotency_required AS gp_idempotency_required,
         gp.pii_scrubbing_enabled AS gp_pii_scrubbing_enabled,
         gp.response_cache_ttl_sec AS gp_response_cache_ttl_sec,
         gp.cb_failure_threshold AS gp_cb_failure_threshold,
         gp.cb_open_seconds AS gp_cb_open_seconds,
         gp.connect_timeout_ms AS gp_connect_timeout_ms,
         gp.read_timeout_ms AS gp_read_timeout_ms,
         gp.write_timeout_ms AS gp_write_timeout_ms,
         gp.safe_retry_max_attempts AS gp_safe_retry_max_attempts,
         gp.mobile_attestation_mode AS gp_mobile_attestation_mode,
         gp.android_package_names AS gp_android_package_names,
         gp.android_cert_sha256_digests AS gp_android_cert_sha256_digests,
         gp.android_require_strong_integrity AS gp_android_require_strong_integrity,
         gp.ios_team_id AS gp_ios_team_id,
         gp.ios_bundle_ids AS gp_ios_bundle_ids,
         gp.attestation_nonce_ttl_sec AS gp_attestation_nonce_ttl_sec
  FROM api_services s
  INNER JOIN tenants t ON t.id = s.tenant_id
  LEFT JOIN gateway_security_policies gp ON gp.service_id = s.id`;

function mapProductionPolicyFromRow(r: Record<string, unknown>) {
  if (!r.gp_service_id) return undefined;
  return {
    killSwitchEnabled: Boolean(r.gp_kill_switch_enabled),
    killSwitchRetryAfterSec: Number(r.gp_kill_switch_retry_after_sec ?? 120),
    rateLimitKeyStrategy: String(r.gp_rate_limit_key_strategy || 'jwt_sub_tenant'),
    redisFailMode: String(r.gp_redis_fail_mode || 'fail_open'),
    maxBodyBytes: Number(r.gp_max_body_bytes ?? 2_097_152),
    maxJsonDepth: Number(r.gp_max_json_depth ?? 16),
    ipAllowlistCidrs: Array.isArray(r.gp_ip_allowlist_cidrs) ? r.gp_ip_allowlist_cidrs.map(String) : [],
    ipDenylistCidrs: Array.isArray(r.gp_ip_denylist_cidrs) ? r.gp_ip_denylist_cidrs.map(String) : [],
    oasValidationMode: String(r.gp_oas_validation_mode || 'shadow'),
    hmacSnapEnabled: Boolean(r.gp_hmac_snap_enabled),
    hmacTimestampWindowSec: Number(r.gp_hmac_timestamp_window_sec ?? 300),
    idempotencyRequired: Boolean(r.gp_idempotency_required),
    piiScrubbingEnabled: r.gp_pii_scrubbing_enabled === undefined ? true : Boolean(r.gp_pii_scrubbing_enabled),
    responseCacheTtlSec: Number(r.gp_response_cache_ttl_sec ?? 0),
    cbFailureThreshold: Number(r.gp_cb_failure_threshold ?? 5),
    cbOpenSeconds: Number(r.gp_cb_open_seconds ?? 30),
    connectTimeoutMs: Number(r.gp_connect_timeout_ms ?? 1500),
    readTimeoutMs: Number(r.gp_read_timeout_ms ?? 8000),
    writeTimeoutMs: Number(r.gp_write_timeout_ms ?? 5000),
    safeRetryMaxAttempts: Number(r.gp_safe_retry_max_attempts ?? 2),
    mobileAttestationMode: String(r.gp_mobile_attestation_mode || 'off'),
    androidPackageNames: Array.isArray(r.gp_android_package_names) ? r.gp_android_package_names.map(String) : [],
    androidCertSha256Digests: Array.isArray(r.gp_android_cert_sha256_digests) ? r.gp_android_cert_sha256_digests.map(String) : [],
    androidRequireStrongIntegrity: Boolean(r.gp_android_require_strong_integrity),
    iosTeamId: String(r.gp_ios_team_id || ''),
    iosBundleIds: Array.isArray(r.gp_ios_bundle_ids) ? r.gp_ios_bundle_ids.map(String) : [],
    attestationNonceTtlSec: Number(r.gp_attestation_nonce_ttl_sec ?? 180),
  };
}

function mapServiceRow(r: Record<string, unknown>) {
  const tenantSlug = String(r.tenant_slug || 'tenant');
  const serviceSlug = String(r.slug || 'service');
  const upstreamBaseUrl = String(r.upstream_base_url || 'http://localhost:8080');
  const poolArr = Array.isArray(r.upstream_pool_json)
    ? (r.upstream_pool_json as string[])
    : [];
  const derivedPeer = poolArr[0] || deriveUpstreamPoolEntry(upstreamBaseUrl) || 'localhost:8080';
  const lastColon = derivedPeer.lastIndexOf(':');
  const host = lastColon > 0 ? derivedPeer.slice(0, lastColon) : derivedPeer;
  const port = lastColon > 0 ? Number(derivedPeer.slice(lastColon + 1)) || 80 : 80;
  const routes = Array.isArray(r.routes_json) ? r.routes_json : [];
  const corsRaw =
    r.cors_json && typeof r.cors_json === 'object' && !Array.isArray(r.cors_json)
      ? (r.cors_json as Record<string, unknown>)
      : {};
  const uiConfigRaw =
    r.ui_config_json && typeof r.ui_config_json === 'object' && !Array.isArray(r.ui_config_json)
      ? (r.ui_config_json as Record<string, unknown>)
      : {};
  const productionPolicy = mapProductionPolicyFromRow(r);

  return {
    id: String(r.id),
    tenantId: String(r.tenant_id),
    ownerUid: String(r.owner_uid || 'postgres'),
    environment: String(r.environment || defaultEnv),
    name: String(r.name),
    slug: serviceSlug,
    version: String(r.version || '1.0.0'),
    description: String(r.description || ''),
    contextPath: String(r.context_path || `/t/${tenantSlug}/${serviceSlug}`),
    upstreamBaseUrl,
    status: (r.status as 'active' | 'paused' | 'deprecated') || 'active',
    loadBalancerAlgo: String(r.load_balancer_algo || 'round_robin'),
    rateLimitRpm: Number(r.rate_limit_rpm || 300),
    rateLimitBurst: Number(r.rate_limit_burst || 60),
    converterMode: String(r.converter_mode || 'passthrough'),
    meshMtlsEnabled: Boolean(r.mesh_mtls_spiffe),
    oauthRequired: Boolean(r.oauth_required),
    pqcCipherSuite: String(r.pqc_cipher_suite || 'TLSv1.3 / X25519MLKEM768 + ML-DSA-65'),
    policyFlows: Array.isArray(r.policy_flows_json) ? r.policy_flows_json : [],
    ...(Object.keys(corsRaw).length > 0 ? { cors: corsRaw } : {}),
    ...(Object.keys(uiConfigRaw).length > 0 ? { uiConfig: uiConfigRaw } : {}),
    ...(productionPolicy ? { productionPolicy } : {}),
    upstreamNodes: [
      {
        id: `${String(r.id)}_node_1`,
        host,
        port,
        weight: 1,
        activeConnections: 0,
        healthy: true,
        region: 'primary',
        spiffeId: String(r.mesh_mtls_spiffe || `spiffe://aegisgate.mesh/ns/${tenantSlug}/sa/${serviceSlug}`),
      },
    ],
    routes,
    createdAtIso: r.created_at instanceof Date ? r.created_at.toISOString() : String(r.created_at || new Date().toISOString()),
  };
}

async function startServer() {
  await initDatastores();

  const app = express();
  app.disable('x-powered-by');
  app.use(express.json({ limit: '2mb' }));

  app.use((_req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    next();
  });

  // Public runtime capability discovery (zero secrets exposed)
  app.get('/api/system/mode', async (_req, res) => {
    const pgLive = await probePostgres();
    res.json({
      mode: pgLive ? 'postgres' : 'firestore',
      postgresConfigured: hasPostgresConfig,
      postgresConnected: pgLive,
      postgresErrorCode: !pgLive && hasPostgresConfig ? lastPgError?.code || 'UNREACHABLE' : undefined,
      postgresHint: !pgLive && hasPostgresConfig ? lastPgError?.hint : undefined,
      redisConnected: redisReady,
      environment: defaultEnv,
      gatewayPublicUrl,
    });
  });

  app.get('/api/health', async (_req, res) => {
    const pgLive = await probePostgres();
    res.json({
      ok: true,
      mode: pgLive ? 'postgres' : 'firestore',
      pg: pgLive,
      redis: redisReady,
    });
  });

  // Protected PostgreSQL Single Source of Truth API routes (auth checked before DB availability)
  app.get('/api/workspace', requireAuth, requirePostgres, async (req: AuthedRequest, res) => {
    const pool = pgPool!;
    try {
      const [tenantsRes, servicesRes, oauthRes, auditRes, msgRes] = await Promise.all([
        pool.query('SELECT * FROM tenants ORDER BY created_at ASC LIMIT 100'),
        pool.query(
          `${SERVICE_SELECT_SQL}
           ORDER BY s.created_at DESC
           LIMIT 200`
        ),
        pool.query('SELECT * FROM control_plane_oauth_clients ORDER BY created_at DESC LIMIT 100'),
        pool.query(
          `SELECT a.*, s.name AS api_name
           FROM gateway_audit_events a
           LEFT JOIN api_services s ON s.id = a.service_id
           ORDER BY a.created_at DESC
           LIMIT 100`
        ),
        pool.query('SELECT * FROM control_plane_broadcast_messages ORDER BY created_at DESC LIMIT 50'),
      ]);

      res.json({
        role: req.userRole,
        provider: req.userProvider,
        canMutate: req.canMutate,
        tenants: tenantsRes.rows.map(mapTenantRow),
        services: servicesRes.rows.map(mapServiceRow),
        oauthClients: oauthRes.rows.map((r) => ({
          id: String(r.id),
          tenantId: String(r.tenant_id),
          ownerUid: String(r.owner_uid || 'postgres'),
          name: String(r.name),
          clientIdPublic: String(r.client_id_public),
          secretPrefix: String(r.secret_prefix),
          grantTypes: Array.isArray(r.grant_types) ? r.grant_types : ['client_credentials'],
          scopes: Array.isArray(r.scopes) ? r.scopes : ['api:read'],
          status: r.status === 'revoked' ? 'revoked' : 'active',
          createdAtIso: r.created_at instanceof Date ? r.created_at.toISOString() : String(r.created_at),
        })),
        auditEvents: auditRes.rows.map((r) => ({
          id: `aud_${String(r.id)}`,
          apiId: r.service_id ? String(r.service_id) : undefined,
          apiName: r.api_name ? String(r.api_name) : undefined,
          actor: String(r.actor),
          event: String(r.event_type),
          category: String(r.category),
          environment: defaultEnv,
          timestamp: r.created_at instanceof Date ? r.created_at.toLocaleTimeString() : String(r.created_at),
          detail: String(r.detail),
        })),
        broadcastMessages: msgRes.rows.map((r) => ({
          id: String(r.id),
          title: String(r.title),
          channel: String(r.channel),
          audience: String(r.audience),
          body: String(r.body),
          sentAt: String(r.sent_at),
        })),
      });
    } catch (err) {
      console.error('[aegisgate-cp] workspace load error:', err instanceof Error ? err.message : 'unknown');
      res.status(500).json({ error: 'Failed to load workspace from PostgreSQL.' });
    }
  });

  app.post('/api/tenants', requireAuth, requireAdmin, requirePostgres, async (req: AuthedRequest, res) => {
    const check = validateTenantInput((req.body || {}) as Record<string, unknown>);
    if (!check.ok) {
      res.status(400).json({ error: check.error });
      return;
    }
    const { name, slug, plan, status, pqcProfile, rateLimitRpm } = check.data;
    const pool = pgPool!;
    try {
      const insertRes = await pool.query(
        `INSERT INTO tenants (slug, name, tier, pqc_profile, rate_limit_rpm, status)
         VALUES ($1, $2, $3, $4, $5, $6)
         RETURNING *`,
        [slug, name, plan, pqcProfile, rateLimitRpm, status]
      );
      const tenant = mapTenantRow(insertRes.rows[0]);
      await appendPgAudit({
        tenantId: tenant.id,
        actor: req.decodedToken?.email || 'admin',
        eventType: 'TENANT_CREATED',
        category: 'PORTAL',
        detail: `Provisioned tenant "${tenant.name}" (/t/${tenant.slug}) in PostgreSQL.`,
      });
      await notifyGatewayConfigChanged('tenant_created');
      res.status(201).json(tenant);
    } catch (err: unknown) {
      const pgErr = err as { code?: string };
      if (pgErr?.code === '23505') {
        res.status(409).json({ error: `A tenant with slug "${slug}" already exists.` });
        return;
      }
      res.status(500).json({ error: 'Failed to create tenant in PostgreSQL.' });
    }
  });

  app.patch('/api/tenants/:id', requireAuth, requireAdmin, requirePostgres, async (req: AuthedRequest, res) => {
    const { id } = req.params;
    if (!isValidUuid(id)) {
      res.status(400).json({ error: 'Invalid tenant ID.' });
      return;
    }
    const body = (req.body || {}) as Record<string, unknown>;
    const updates: string[] = [];
    const values: unknown[] = [];

    if (body.pqcProfile !== undefined) {
      const pqc = normalizePqcProfile(body.pqcProfile);
      values.push(pqc);
      updates.push(`pqc_profile = $${values.length}`);
    }
    if (body.status === 'active' || body.status === 'suspended') {
      values.push(body.status);
      updates.push(`status = $${values.length}`);
    }
    if (updates.length === 0) {
      res.status(400).json({ error: 'No valid tenant fields provided to update.' });
      return;
    }

    values.push(id);
    const pool = pgPool!;
    try {
      const updateRes = await pool.query(
        `UPDATE tenants SET ${updates.join(', ')}, updated_at = NOW()
         WHERE id = $${values.length}
         RETURNING *`,
        values
      );
      if (updateRes.rowCount === 0) {
        res.status(404).json({ error: 'Tenant not found.' });
        return;
      }
      if (body.pqcProfile !== undefined) {
        const cipherLabel = pqcCipherLabelForProfile(normalizePqcProfile(body.pqcProfile));
        await pool.query(
          `UPDATE api_services SET pqc_cipher_suite = $1, updated_at = NOW() WHERE tenant_id = $2`,
          [cipherLabel, id]
        );
      }
      await appendPgAudit({
        tenantId: id,
        actor: req.decodedToken?.email || 'admin',
        eventType: body.pqcProfile !== undefined ? 'PQC_TLS_UPDATED' : 'TENANT_STATUS_UPDATED',
        category: body.pqcProfile !== undefined ? 'SECURITY' : 'PORTAL',
        detail: `Updated tenant ${id} settings in PostgreSQL.`,
      });
      await notifyGatewayConfigChanged('tenant_updated');
      res.json(mapTenantRow(updateRes.rows[0]));
    } catch {
      res.status(500).json({ error: 'Failed to update tenant in PostgreSQL.' });
    }
  });

  app.delete('/api/tenants/:id', requireAuth, requireAdmin, requirePostgres, async (req: AuthedRequest, res) => {
    const { id } = req.params;
    if (!isValidUuid(id)) {
      res.status(400).json({ error: 'Invalid tenant ID.' });
      return;
    }
    try {
      const delRes = await pgPool!.query('DELETE FROM tenants WHERE id = $1 RETURNING name', [id]);
      if (delRes.rowCount === 0) {
        res.status(404).json({ error: 'Tenant not found.' });
        return;
      }
      await appendPgAudit({
        actor: req.decodedToken?.email || 'admin',
        eventType: 'TENANT_DELETED',
        category: 'PORTAL',
        detail: `Deleted tenant "${String(delRes.rows[0].name)}" from PostgreSQL.`,
      });
      await notifyGatewayConfigChanged('tenant_deleted');
      res.json({ ok: true });
    } catch {
      res.status(500).json({ error: 'Failed to delete tenant.' });
    }
  });

  app.post('/api/services', requireAuth, requireAdmin, requirePostgres, async (req: AuthedRequest, res) => {
    const body = (req.body || {}) as Record<string, unknown>;
    const tenantId = typeof body.tenantId === 'string' ? body.tenantId.trim() : '';
    if (!isValidUuid(tenantId)) {
      res.status(400).json({ error: 'Valid tenantId UUID is required.' });
      return;
    }

    const name = typeof body.name === 'string' ? body.name.trim().slice(0, 120) : '';
    if (!name) {
      res.status(400).json({ error: 'Service name is required.' });
      return;
    }
    const slug = normalizeSlug(typeof body.slug === 'string' && body.slug ? body.slug : name, 'service');
    const version = typeof body.version === 'string' && body.version.trim() ? body.version.trim().slice(0, 32) : '1.0.0';
    const description = typeof body.description === 'string' ? body.description.trim().slice(0, 600) : '';
    const environment = typeof body.environment === 'string' && ['prod', 'staging', 'dev'].includes(body.environment)
      ? body.environment
      : defaultEnv;
    const upstreamBaseUrl = typeof body.upstreamBaseUrl === 'string' ? body.upstreamBaseUrl.trim().replace(/\/+$/, '').slice(0, 300) : '';
    const upstreamPeer = deriveUpstreamPoolEntry(upstreamBaseUrl);
    if (!upstreamPeer) {
      res.status(400).json({ error: 'A valid http:// or https:// upstreamBaseUrl is required.' });
      return;
    }

    const patch = sanitizeServicePatch(body);
    const routes = Array.isArray(body.routes) ? body.routes.slice(0, 40) : [];
    const policyFlows = Array.isArray(body.policyFlows) ? body.policyFlows.slice(0, 30) : [];

    const client = await pgPool!.connect();
    try {
      await client.query('BEGIN');
      const tenantRes = await client.query<{ slug: string }>('SELECT slug FROM tenants WHERE id = $1', [tenantId]);
      if (tenantRes.rowCount === 0) {
        await client.query('ROLLBACK');
        res.status(404).json({ error: 'Target tenant not found in PostgreSQL.' });
        return;
      }
      const tenantSlug = tenantRes.rows[0].slug;
      const contextPath = normalizeContextPath(
        tenantSlug,
        slug,
        typeof body.contextPath === 'string' ? body.contextPath : undefined
      );
      const spiffe = patch.meshMtlsEnabled
        ? `spiffe://aegisgate.mesh/ns/${tenantSlug}/sa/${slug}`
        : null;

      const insertRes = await client.query(
        `INSERT INTO api_services (
            tenant_id, slug, name, version, environment, context_path, upstream_base_url,
            load_balancer_algo, rate_limit_rpm, rate_limit_burst, converter_mode,
            oauth_required, mesh_mtls_spiffe, pqc_cipher_suite, policy_flows_json,
            upstream_pool_json, routes_json, description, owner_uid, status
         ) VALUES (
            $1, $2, $3, $4, $5, $6, $7,
            $8, $9, $10, $11,
            $12, $13, $14, $15::jsonb,
            $16::jsonb, $17::jsonb, $18, $19, $20
         )
         ON CONFLICT (tenant_id, slug, environment) DO UPDATE SET
            name = EXCLUDED.name,
            version = EXCLUDED.version,
            context_path = EXCLUDED.context_path,
            upstream_base_url = EXCLUDED.upstream_base_url,
            load_balancer_algo = EXCLUDED.load_balancer_algo,
            rate_limit_rpm = EXCLUDED.rate_limit_rpm,
            rate_limit_burst = EXCLUDED.rate_limit_burst,
            converter_mode = EXCLUDED.converter_mode,
            oauth_required = EXCLUDED.oauth_required,
            mesh_mtls_spiffe = EXCLUDED.mesh_mtls_spiffe,
            pqc_cipher_suite = EXCLUDED.pqc_cipher_suite,
            policy_flows_json = EXCLUDED.policy_flows_json,
            upstream_pool_json = EXCLUDED.upstream_pool_json,
            routes_json = EXCLUDED.routes_json,
            description = EXCLUDED.description,
            status = EXCLUDED.status,
            updated_at = NOW()
         RETURNING *`,
        [
          tenantId,
          slug,
          name,
          version,
          environment,
          contextPath,
          upstreamBaseUrl,
          patch.loadBalancerAlgo || 'round_robin',
          patch.rateLimitRpm || 300,
          patch.rateLimitBurst || 60,
          patch.converterMode || 'passthrough',
          patch.oauthRequired ?? false,
          spiffe,
          patch.pqcCipherSuite || 'TLSv1.3 / X25519MLKEM768 + ML-DSA-65',
          JSON.stringify(policyFlows),
          JSON.stringify([upstreamPeer]),
          JSON.stringify(routes),
          description,
          req.decodedToken?.uid || '',
          patch.status || 'active',
        ]
      );

      const savedRow = insertRes.rows[0];
      await client.query(
        `INSERT INTO gateway_security_policies (service_id)
         VALUES ($1)
         ON CONFLICT (service_id) DO NOTHING`,
        [savedRow.id]
      );
      await client.query('COMMIT');

      await appendPgAudit({
        tenantId,
        serviceId: String(savedRow.id),
        actor: req.decodedToken?.email || 'admin',
        eventType: 'OPENAPI_IMPORTED',
        category: 'DEPLOYMENT',
        detail: `Synced "${name}" (${routes.length} routes, ${contextPath} -> ${upstreamPeer}) to PostgreSQL.`,
      });
      await notifyGatewayConfigChanged('service_upserted');

      res.status(201).json(mapServiceRow({ ...savedRow, tenant_slug: tenantSlug }));
    } catch {
      await client.query('ROLLBACK').catch(() => undefined);
      res.status(500).json({ error: 'Failed to save service to PostgreSQL.' });
    } finally {
      client.release();
    }
  });

  app.patch('/api/services/:id', requireAuth, requireAdmin, requirePostgres, async (req: AuthedRequest, res) => {
    const { id } = req.params;
    if (!isValidUuid(id)) {
      res.status(400).json({ error: 'Invalid service ID.' });
      return;
    }
    const patch = sanitizeServicePatch((req.body || {}) as Record<string, unknown>);
    const sets: string[] = [];
    const vals: unknown[] = [];

    const add = (col: string, val: unknown, cast = '') => {
      vals.push(val);
      sets.push(`${col} = $${vals.length}${cast}`);
    };

    if (patch.name !== undefined) add('name', patch.name);
    if (patch.version !== undefined) add('version', patch.version);
    if (patch.description !== undefined) add('description', patch.description);
    if (patch.contextPath !== undefined) add('context_path', patch.contextPath);
    if (patch.status !== undefined) add('status', patch.status);
    if (patch.upstreamBaseUrl !== undefined) add('upstream_base_url', patch.upstreamBaseUrl);
    if (patch.upstreamPool !== undefined) add('upstream_pool_json', JSON.stringify(patch.upstreamPool), '::jsonb');
    if (patch.loadBalancerAlgo !== undefined) add('load_balancer_algo', patch.loadBalancerAlgo);
    if (patch.rateLimitRpm !== undefined) add('rate_limit_rpm', patch.rateLimitRpm);
    if (patch.rateLimitBurst !== undefined) add('rate_limit_burst', patch.rateLimitBurst);
    if (patch.converterMode !== undefined) add('converter_mode', patch.converterMode);
    if (patch.oauthRequired !== undefined) add('oauth_required', patch.oauthRequired);
    if (patch.pqcCipherSuite !== undefined) add('pqc_cipher_suite', patch.pqcCipherSuite);
    if (patch.meshMtlsEnabled !== undefined) {
      add('mesh_mtls_spiffe', patch.meshMtlsEnabled ? `spiffe://aegisgate.mesh/sa/${id}` : null);
    }
    if (patch.policyFlows !== undefined) {
      add('policy_flows_json', JSON.stringify(patch.policyFlows), '::jsonb');
    }
    if (patch.cors !== undefined) {
      add('cors_json', JSON.stringify(patch.cors), '::jsonb');
    }
    if (patch.routes !== undefined) {
      add('routes_json', JSON.stringify(patch.routes), '::jsonb');
    }
    if (patch.uiConfig !== undefined) {
      add('ui_config_json', JSON.stringify(patch.uiConfig), '::jsonb');
    }

    if (sets.length === 0 && !patch.productionPolicy) {
      res.status(400).json({ error: 'No valid service fields provided to update.' });
      return;
    }

    const client = await pgPool!.connect();
    try {
      await client.query('BEGIN');

      if (sets.length > 0) {
        vals.push(id);
        const updateRes = await client.query(
          `UPDATE api_services s SET ${sets.join(', ')}, updated_at = NOW()
           WHERE s.id = $${vals.length}
           RETURNING s.id`,
          vals
        );
        if (updateRes.rowCount === 0) {
          await client.query('ROLLBACK');
          res.status(404).json({ error: 'Service not found.' });
          return;
        }
      } else {
        const existsRes = await client.query('SELECT id FROM api_services WHERE id = $1', [id]);
        if (existsRes.rowCount === 0) {
          await client.query('ROLLBACK');
          res.status(404).json({ error: 'Service not found.' });
          return;
        }
      }

      if (patch.productionPolicy) {
        const p = patch.productionPolicy;
        await client.query(
          `INSERT INTO gateway_security_policies (
             service_id, kill_switch_enabled, kill_switch_retry_after_sec,
             rate_limit_key_strategy, redis_fail_mode, max_body_bytes, max_json_depth,
             ip_allowlist_cidrs, ip_denylist_cidrs, oas_validation_mode,
             hmac_snap_enabled, hmac_timestamp_window_sec, idempotency_required,
             pii_scrubbing_enabled, response_cache_ttl_sec,
             cb_failure_threshold, cb_open_seconds,
             connect_timeout_ms, read_timeout_ms, write_timeout_ms,
             safe_retry_max_attempts, mobile_attestation_mode,
             android_package_names, android_cert_sha256_digests, android_require_strong_integrity,
             ios_team_id, ios_bundle_ids, attestation_nonce_ttl_sec, updated_at
           ) VALUES (
             $1, $2, $3, $4, $5, $6, $7, $8, $9, $10,
             $11, $12, $13, $14, $15, $16, $17, $18, $19, $20,
             $21, $22, $23, $24, $25, $26, $27, $28, NOW()
           )
           ON CONFLICT (service_id) DO UPDATE SET
             kill_switch_enabled = EXCLUDED.kill_switch_enabled,
             kill_switch_retry_after_sec = EXCLUDED.kill_switch_retry_after_sec,
             rate_limit_key_strategy = EXCLUDED.rate_limit_key_strategy,
             redis_fail_mode = EXCLUDED.redis_fail_mode,
             max_body_bytes = EXCLUDED.max_body_bytes,
             max_json_depth = EXCLUDED.max_json_depth,
             ip_allowlist_cidrs = EXCLUDED.ip_allowlist_cidrs,
             ip_denylist_cidrs = EXCLUDED.ip_denylist_cidrs,
             oas_validation_mode = EXCLUDED.oas_validation_mode,
             hmac_snap_enabled = EXCLUDED.hmac_snap_enabled,
             hmac_timestamp_window_sec = EXCLUDED.hmac_timestamp_window_sec,
             idempotency_required = EXCLUDED.idempotency_required,
             pii_scrubbing_enabled = EXCLUDED.pii_scrubbing_enabled,
             response_cache_ttl_sec = EXCLUDED.response_cache_ttl_sec,
             cb_failure_threshold = EXCLUDED.cb_failure_threshold,
             cb_open_seconds = EXCLUDED.cb_open_seconds,
             connect_timeout_ms = EXCLUDED.connect_timeout_ms,
             read_timeout_ms = EXCLUDED.read_timeout_ms,
             write_timeout_ms = EXCLUDED.write_timeout_ms,
             safe_retry_max_attempts = EXCLUDED.safe_retry_max_attempts,
             mobile_attestation_mode = EXCLUDED.mobile_attestation_mode,
             android_package_names = EXCLUDED.android_package_names,
             android_cert_sha256_digests = EXCLUDED.android_cert_sha256_digests,
             android_require_strong_integrity = EXCLUDED.android_require_strong_integrity,
             ios_team_id = EXCLUDED.ios_team_id,
             ios_bundle_ids = EXCLUDED.ios_bundle_ids,
             attestation_nonce_ttl_sec = EXCLUDED.attestation_nonce_ttl_sec,
             updated_at = NOW()`,
          [
            id,
            p.killSwitchEnabled,
            p.killSwitchRetryAfterSec,
            p.rateLimitKeyStrategy,
            p.redisFailMode,
            p.maxBodyBytes,
            p.maxJsonDepth,
            p.ipAllowlistCidrs,
            p.ipDenylistCidrs,
            p.oasValidationMode,
            p.hmacSnapEnabled,
            p.hmacTimestampWindowSec,
            p.idempotencyRequired,
            p.piiScrubbingEnabled,
            p.responseCacheTtlSec,
            p.cbFailureThreshold,
            p.cbOpenSeconds,
            p.connectTimeoutMs,
            p.readTimeoutMs,
            p.writeTimeoutMs,
            p.safeRetryMaxAttempts,
            p.mobileAttestationMode,
            p.androidPackageNames,
            p.androidCertSha256Digests,
            p.androidRequireStrongIntegrity,
            p.iosTeamId,
            p.iosBundleIds,
            p.attestationNonceTtlSec,
          ]
        );
      }

      const freshRes = await client.query(`${SERVICE_SELECT_SQL} WHERE s.id = $1`, [id]);
      await client.query('COMMIT');
      await notifyGatewayConfigChanged('service_updated');
      res.json(mapServiceRow(freshRes.rows[0]));
    } catch {
      await client.query('ROLLBACK').catch(() => undefined);
      res.status(500).json({ error: 'Failed to update service in PostgreSQL.' });
    } finally {
      client.release();
    }
  });

  app.delete('/api/services/:id', requireAuth, requireAdmin, requirePostgres, async (req: AuthedRequest, res) => {
    const { id } = req.params;
    if (!isValidUuid(id)) {
      res.status(400).json({ error: 'Invalid service ID.' });
      return;
    }
    try {
      const delRes = await pgPool!.query('DELETE FROM api_services WHERE id = $1 RETURNING name', [id]);
      if (delRes.rowCount === 0) {
        res.status(404).json({ error: 'Service not found.' });
        return;
      }
      await appendPgAudit({
        actor: req.decodedToken?.email || 'admin',
        eventType: 'API_DELETED',
        category: 'DEPLOYMENT',
        detail: `Removed service "${String(delRes.rows[0].name)}" from PostgreSQL.`,
      });
      await notifyGatewayConfigChanged('service_deleted');
      res.json({ ok: true });
    } catch {
      res.status(500).json({ error: 'Failed to delete service.' });
    }
  });

  app.post('/api/oauth-clients', requireAuth, requireAdmin, requirePostgres, async (req: AuthedRequest, res) => {
    const body = (req.body || {}) as Record<string, unknown>;
    const tenantId = typeof body.tenantId === 'string' ? body.tenantId.trim() : '';
    const name = typeof body.name === 'string' ? body.name.trim().slice(0, 100) : '';
    const clientIdPublic = typeof body.clientIdPublic === 'string' ? body.clientIdPublic.trim().slice(0, 80) : '';
    const secretPrefix = typeof body.secretPrefix === 'string' ? body.secretPrefix.trim().slice(0, 24) : '';
    if (!isValidUuid(tenantId) || !name || !clientIdPublic || !secretPrefix) {
      res.status(400).json({ error: 'Valid tenantId, name, clientIdPublic, and secretPrefix are required.' });
      return;
    }
    const grantTypes = Array.isArray(body.grantTypes)
      ? body.grantTypes.filter((g): g is string => typeof g === 'string').slice(0, 4)
      : ['client_credentials'];
    const scopes = Array.isArray(body.scopes)
      ? body.scopes.filter((s): s is string => typeof s === 'string').slice(0, 12)
      : ['api:read'];

    try {
      const insertRes = await pgPool!.query(
        `INSERT INTO control_plane_oauth_clients (tenant_id, owner_uid, name, client_id_public, secret_prefix, grant_types, scopes, status)
         VALUES ($1, $2, $3, $4, $5, $6, $7, 'active')
         RETURNING *`,
        [tenantId, req.decodedToken?.uid || '', name, clientIdPublic, secretPrefix, grantTypes, scopes]
      );
      const r = insertRes.rows[0];
      await appendPgAudit({
        tenantId,
        actor: req.decodedToken?.email || 'admin',
        eventType: 'OAUTH2_CLIENT_CREATED',
        category: 'SECURITY',
        detail: `Issued OAuth2 client "${name}".`,
      });
      res.status(201).json({
        id: String(r.id),
        tenantId: String(r.tenant_id),
        ownerUid: String(r.owner_uid),
        name: String(r.name),
        clientIdPublic: String(r.client_id_public),
        secretPrefix: String(r.secret_prefix),
        grantTypes: r.grant_types,
        scopes: r.scopes,
        status: r.status,
        createdAtIso: r.created_at instanceof Date ? r.created_at.toISOString() : String(r.created_at),
      });
    } catch {
      res.status(500).json({ error: 'Failed to create OAuth2 client in PostgreSQL.' });
    }
  });

  app.patch('/api/oauth-clients/:id/revoke', requireAuth, requireAdmin, requirePostgres, async (req: AuthedRequest, res) => {
    const { id } = req.params;
    if (!isValidUuid(id)) {
      res.status(400).json({ error: 'Invalid client ID.' });
      return;
    }
    try {
      const upd = await pgPool!.query(
        `UPDATE control_plane_oauth_clients SET status = 'revoked', updated_at = NOW() WHERE id = $1 RETURNING id`,
        [id]
      );
      if (upd.rowCount === 0) {
        res.status(404).json({ error: 'OAuth2 client not found.' });
        return;
      }
      await appendPgAudit({
        actor: req.decodedToken?.email || 'admin',
        eventType: 'OAUTH2_CLIENT_REVOKED',
        category: 'SECURITY',
        detail: `Revoked OAuth2 client ${id}.`,
      });
      res.json({ ok: true });
    } catch {
      res.status(500).json({ error: 'Failed to revoke OAuth2 client.' });
    }
  });

  app.post('/api/broadcast-messages', requireAuth, requireAdmin, requirePostgres, async (req: AuthedRequest, res) => {
    const body = (req.body || {}) as Record<string, unknown>;
    const title = typeof body.title === 'string' ? body.title.trim().slice(0, 160) : '';
    const audience = typeof body.audience === 'string' ? body.audience.trim().slice(0, 120) : '';
    const content = typeof body.body === 'string' ? body.body.trim().slice(0, 2000) : '';
    const channel = body.channel === 'WEBHOOK' || body.channel === 'EMAIL' ? body.channel : 'PORTAL_NOTIFICATION';
    if (!title || !audience || !content) {
      res.status(400).json({ error: 'Title, audience, and message body are required.' });
      return;
    }
    const sentAt = new Date().toLocaleTimeString();
    try {
      const ins = await pgPool!.query(
        `INSERT INTO control_plane_broadcast_messages (title, channel, audience, body, sent_at)
         VALUES ($1, $2, $3, $4, $5)
         RETURNING *`,
        [title, channel, audience, content, sentAt]
      );
      const r = ins.rows[0];
      await appendPgAudit({
        actor: req.decodedToken?.email || 'admin',
        eventType: 'BROADCAST_SENT',
        category: 'PORTAL',
        detail: `Broadcast "${title}" to ${audience}.`,
      });
      res.status(201).json({
        id: String(r.id),
        title: String(r.title),
        channel: String(r.channel),
        audience: String(r.audience),
        body: String(r.body),
        sentAt: String(r.sent_at),
      });
    } catch {
      res.status(500).json({ error: 'Failed to send broadcast message.' });
    }
  });

  app.post('/api/audit-events', requireAuth, requireAdmin, requirePostgres, async (req: AuthedRequest, res) => {
    const body = (req.body || {}) as Record<string, unknown>;
    await appendPgAudit({
      tenantId: typeof body.tenantId === 'string' ? body.tenantId : null,
      serviceId: typeof body.apiId === 'string' ? body.apiId : null,
      actor: req.decodedToken?.email || 'admin',
      eventType: typeof body.event === 'string' ? body.event : 'EVENT',
      category: typeof body.category === 'string' ? body.category : 'PROXY',
      detail: typeof body.detail === 'string' ? body.detail : '',
    });
    res.status(201).json({ ok: true });
  });

  // Mount Vite dev middleware in development, or serve static dist/ in production
  const isProd = process.env.NODE_ENV === 'production';
  if (!isProd) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(
      express.static(distDir, {
        index: 'index.html',
        setHeaders: (res, filePath) => {
          if (filePath.endsWith('.html')) {
            res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate');
          }
        },
      })
    );
    app.get(/^(?!\/api(?:\/|$)).*/, (_req, res) => {
      res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate');
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  const port = Number(process.env.PORT) || (isProd ? 8130 : 3000);
  app.listen(port, '0.0.0.0', () => {
    console.log(
      `[aegisgate-cp] Control Plane listening on :${port} (mode=${pgReady ? 'postgres' : 'firestore'}, redis=${redisReady ? 'connected' : 'off'})`
    );
  });
}

void startServer();
