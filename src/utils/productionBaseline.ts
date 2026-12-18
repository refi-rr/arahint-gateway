import {
  GatewayService,
  MakerCheckerRevision,
  ProductionBaselinePolicy,
  RateLimitKeyStrategy,
} from '../types/gateway';

export const DEFAULT_PRODUCTION_POLICY: ProductionBaselinePolicy = {
  killSwitchEnabled: false,
  killSwitchRetryAfterSec: 120,
  rateLimitKeyStrategy: 'jwt_sub_tenant',
  redisFailMode: 'fail_open',
  maxBodyBytes: 2 * 1024 * 1024, // 2 MiB
  maxJsonDepth: 16,
  ipAllowlistCidrs: [],
  ipDenylistCidrs: [],
  oasValidationMode: 'shadow',
  hmacSnapEnabled: false,
  hmacTimestampWindowSec: 300,
  idempotencyRequired: false,
  piiScrubbingEnabled: true,
  responseCacheTtlSec: 0,
  cbFailureThreshold: 5,
  cbOpenSeconds: 30,
  connectTimeoutMs: 1500,
  readTimeoutMs: 8000,
  writeTimeoutMs: 5000,
  safeRetryMaxAttempts: 2,
};

export function resolveProductionPolicy(api: GatewayService): ProductionBaselinePolicy {
  return {
    ...DEFAULT_PRODUCTION_POLICY,
    ...(api.productionPolicy || {}),
  };
}

/**
 * Canonicalizes request paths to prevent routing/ACL bypass via `..`, `//`, `%2f`, or `%2e`.
 */
export function normalizeGatewayPath(
  rawPath: string
): { ok: true; path: string } | { ok: false; error: string } {
  const lower = rawPath.toLowerCase();
  if (lower.includes('%2e') || lower.includes('%2f') || lower.includes('%5c') || rawPath.includes('\\')) {
    return { ok: false, error: 'Encoded path traversal or backslash rejected' };
  }
  const parts = rawPath.split('/');
  const clean: string[] = [];
  for (const part of parts) {
    if (!part || part === '.') continue;
    if (part === '..') {
      return { ok: false, error: 'Parent directory traversal (..) rejected' };
    }
    clean.push(part);
  }
  return { ok: true, path: clean.length === 0 ? '/' : `/${clean.join('/')}` };
}

/**
 * UU PDP PII Scrubbing: masks Bearer tokens, API keys, Indonesian 16-digit NIK, and NPWP numbers.
 */
export function scrubPiiText(input: string): string {
  return input
    .replace(/(Bearer\s+)[A-Za-z0-9\-_.=]+/gi, '$1[REDACTED]')
    .replace(/(X-Api-Key\s*[:=]\s*)[A-Za-z0-9\-_]+/gi, '$1[REDACTED]')
    .replace(/\b\d{2}\.\d{3}\.\d{3}\.\d-\d{3}\.\d{3}\b/g, '[REDACTED_NPWP]')
    .replace(/\b\d{16}\b/g, '[REDACTED_NIK]');
}

/**
 * Uniform RFC 9457 Problem Details JSON error response — prevents stack trace leakage.
 */
export interface Rfc9457Problem {
  type: string;
  title: string;
  status: number;
  detail: string;
  instance: string;
  trace_id: string;
}

export function buildRfc9457Problem(
  status: number,
  code: string,
  title: string,
  detail: string,
  instance: string,
  traceId: string
): Rfc9457Problem {
  return {
    type: `https://aegisgate.internal/problems/${code}`,
    title,
    status,
    detail,
    instance,
    trace_id: traceId,
  };
}

/**
 * Builds NAT-safe rate limit bucket key so office/factory users behind one NAT IP do not block each other.
 */
export function buildRateLimitBucketKey(
  strategy: RateLimitKeyStrategy,
  ctx: { tenantSlug: string; serviceSlug: string; jwtSub?: string; apiKeyPrefix?: string; clientIp?: string }
): string {
  if (strategy === 'jwt_sub_tenant') {
    return `${ctx.tenantSlug}:${ctx.serviceSlug}:${ctx.jwtSub || 'anonymous'}`;
  }
  if (strategy === 'api_key') {
    return `${ctx.tenantSlug}:key:${ctx.apiKeyPrefix || 'anonymous'}`;
  }
  if (strategy === 'client_ip') {
    return `${ctx.tenantSlug}:ip:${ctx.clientIp || '0.0.0.0'}`;
  }
  return `${ctx.tenantSlug}:${ctx.serviceSlug}`;
}

/**
 * Evaluates gateway behavior when Host Redis is temporarily unreachable:
 * - fail_open: falls back to local node rate limiter (ideal for read/high-volume routes)
 * - fail_closed: rejects with HTTP 503 RFC 9457 (ideal for login, OTP, or financial transfers)
 */
export function evaluateRedisOutageDecision(
  policy: ProductionBaselinePolicy,
  instancePath: string,
  traceId: string
): { action: 'LOCAL_FALLBACK' } | { action: 'REJECT_503'; problem: Rfc9457Problem } {
  if (policy.redisFailMode === 'fail_closed') {
    return {
      action: 'REJECT_503',
      problem: buildRfc9457Problem(
        503,
        'rate-limiter-unavailable',
        'Service Unavailable',
        'Distributed rate limiter unavailable under fail-closed security policy',
        instancePath,
        traceId
      ),
    };
  }
  return { action: 'LOCAL_FALLBACK' };
}

/**
 * Safe retry guard: only idempotent HTTP methods or POST carrying an Idempotency-Key may be retried.
 */
export function isMethodRetrySafe(method: string, hasIdempotencyKey: boolean): boolean {
  const upper = method.toUpperCase();
  if (['GET', 'HEAD', 'OPTIONS', 'PUT', 'DELETE'].includes(upper)) return true;
  return upper === 'POST' && hasIdempotencyKey;
}

/**
 * Generates human-readable Dry-Run Diff lines comparing current vs proposed P0/P1 production policies.
 */
export function computePolicyDryRunDiff(
  current: ProductionBaselinePolicy,
  proposed: ProductionBaselinePolicy
): string[] {
  const diffs: string[] = [];
  const keys = Object.keys(DEFAULT_PRODUCTION_POLICY) as (keyof ProductionBaselinePolicy)[];
  for (const key of keys) {
    const prev = JSON.stringify(current[key]);
    const next = JSON.stringify(proposed[key]);
    if (prev !== next) {
      diffs.push(`${key}: ${prev} → ${next}`);
    }
  }
  return diffs;
}

/**
 * Maker-Checker (Four-Eyes) validation: prevents the creator of a revision from approving their own change.
 */
export function canApproveRevision(
  revision: MakerCheckerRevision,
  approverEmail: string
): { allowed: boolean; reason?: string } {
  if (revision.status !== 'PENDING_APPROVAL') {
    return { allowed: false, reason: `Revision is already ${revision.status}.` };
  }
  if (revision.createdBy.trim().toLowerCase() === approverEmail.trim().toLowerCase()) {
    return {
      allowed: false,
      reason: 'Maker-Checker (Four-Eyes) rule requires a different operator to approve this change.',
    };
  }
  return { allowed: true };
}

export function computeSimpleChecksum(input: string): string {
  let hash = 2166136261;
  for (let i = 0; i < input.length; i += 1) {
    hash ^= input.charCodeAt(i);
    hash = Math.imul(hash, 16777619);
  }
  return `sha256-${(hash >>> 0).toString(16).padStart(8, '0')}`;
}
