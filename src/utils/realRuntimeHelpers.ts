import crypto from 'node:crypto';

export interface OAuthSecretHash {
  scheme: 'sha256_salted_v1';
  saltHex: string;
  digestHex: string;
  formatted: string;
}

/**
 * Generates a salted SHA-256 hash using the exact format verified by Rust Pingora:
 * "sha256_salted_v1$<salt_hex>$<sha256_hex(salt_hex + ':' + secret)>"
 *
 * L-4: single-round salted SHA-256 is acceptable for 160-bit random client secrets (no brute
 * force feasibility), but it is not a password KDF. If human-chosen secrets are ever accepted,
 * switch to Argon2id / scrypt (and keep the Rust verifier in sync).
 */
export function hashOAuthSecret(secret: string, saltHex?: string): OAuthSecretHash {
  const salt = saltHex && /^[a-f0-9]+$/i.test(saltHex)
    ? saltHex.toLowerCase()
    : crypto.randomBytes(16).toString('hex');
  const digestHex = crypto
    .createHash('sha256')
    .update(`${salt}:${secret}`, 'utf8')
    .digest('hex');
  return {
    scheme: 'sha256_salted_v1',
    saltHex: salt,
    digestHex,
    formatted: `sha256_salted_v1$${salt}$${digestHex}`,
  };
}

/**
 * Constant-time verification matching Rust's subtle::ConstantTimeEq check.
 */
export function verifyOAuthSecret(secret: string, storedHash: string): boolean {
  if (!secret || !storedHash) return false;
  const parts = storedHash.split('$');
  if (parts.length !== 3) return false;
  const [scheme, salt, expectedHex] = parts;
  if (scheme !== 'sha256_salted_v1' || !salt || !expectedHex) return false;

  const computedHex = crypto
    .createHash('sha256')
    .update(`${salt}:${secret}`, 'utf8')
    .digest('hex');

  const a = Buffer.from(computedHex, 'utf8');
  const b = Buffer.from(expectedHex.toLowerCase(), 'utf8');
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

/**
 * Hashes a raw API key using SHA-256 hex matching Rust's api_subscriptions lookup.
 */
export function hashApiKeySha256(rawKey: string): string {
  return crypto.createHash('sha256').update(rawKey, 'utf8').digest('hex');
}

function base64UrlEncode(input: Buffer | string): string {
  return Buffer.from(input)
    .toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/g, '');
}

/**
 * Zero-dependency HS256 JWT signer using Node's native crypto module.
 * Compatible with Rust jsonwebtoken::Algorithm::HS256 verification.
 */
export function signJwtHs256(
  payload: Record<string, unknown>,
  secretBytes: Buffer | string
): string {
  const headerB64 = base64UrlEncode(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const payloadB64 = base64UrlEncode(JSON.stringify(payload));
  const signingInput = `${headerB64}.${payloadB64}`;
  const sig = crypto
    .createHmac('sha256', secretBytes)
    .update(signingInput, 'utf8')
    .digest();
  return `${signingInput}.${base64UrlEncode(sig)}`;
}

export interface PrometheusRequestSeries {
  tenant: string;
  routeTemplate: string;
  status: number;
  count: number;
}

export interface ParsedPrometheusMetrics {
  requests: PrometheusRequestSeries[];
  totalRequests: number;
  rateLimitedTotal: number;
  circuitOpenTotal: number;
  droppedLogsTotal: number;
}

/**
 * Parses Prometheus text exposition emitted by Rust Pingora admin endpoint (:9090 / :8132).
 */
export function parsePrometheusMetrics(text: string): ParsedPrometheusMetrics {
  const requests: PrometheusRequestSeries[] = [];
  let totalRequests = 0;
  let rateLimitedTotal = 0;
  let circuitOpenTotal = 0;
  let droppedLogsTotal = 0;

  const lines = text.split(/\r?\n/);
  // Prometheus escapes `"`, `\` and newlines inside label values; accept `\\.` escape sequences.
  const reqRe =
    /^aegis_requests_total\{tenant="((?:[^"\\]|\\.)*)",route_template="((?:[^"\\]|\\.)*)",status="(\d+)"\}\s+(\d+(?:\.\d+)?)$/;
  const unescapeLabel = (raw: string): string =>
    raw.replace(/\\(.)/g, (_m, ch: string) => {
      if (ch === 'n') return '\n';
      if (ch === 't') return '\t';
      return ch;
    });

  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;

    const reqMatch = line.match(reqRe);
    if (reqMatch) {
      const count = Math.round(Number(reqMatch[4]));
      if (Number.isFinite(count)) {
        requests.push({
          tenant: unescapeLabel(reqMatch[1]),
          routeTemplate: unescapeLabel(reqMatch[2]),
          status: Number(reqMatch[3]),
          count,
        });
        totalRequests += count;
      }
      continue;
    }

    const parts = line.split(/\s+/);
    if (parts.length !== 2) continue;
    const metricVal = Math.round(Number(parts[1]));
    if (!Number.isFinite(metricVal)) continue;

    if (parts[0] === 'aegis_rate_limited_total') rateLimitedTotal = metricVal;
    else if (parts[0] === 'aegis_circuit_open_total') circuitOpenTotal = metricVal;
    else if (parts[0] === 'aegis_access_log_dropped_total') droppedLogsTotal = metricVal;
  }

  return {
    requests,
    totalRequests,
    rateLimitedTotal,
    circuitOpenTotal,
    droppedLogsTotal,
  };
}

/**
 * Safely joins a configured gateway base URL, a service context path from PostgreSQL,
 * and a caller-supplied relative endpoint path + optional query string.
 * Rejects scheme overrides, userinfo, CRLF injection, path traversal, and cross-origin escapes.
 */
export function buildSafeGatewayTargetUrl(
  baseUrl: string,
  contextPath: string,
  relativePath: string
): string {
  const baseParsed = new URL(baseUrl);
  if (baseParsed.protocol !== 'http:' && baseParsed.protocol !== 'https:') {
    throw new Error('Configured gateway base URL must use http or https.');
  }

  const rawRel = (relativePath || '/').trim();
  if (/[\r\n]/.test(rawRel) || /[\r\n]/.test(contextPath)) {
    throw new Error('Invalid control characters in request path.');
  }
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(rawRel) || rawRel.startsWith('//')) {
    throw new Error('Absolute URLs and scheme overrides are not allowed.');
  }
  if (rawRel.includes('..') || /%2e%2e/i.test(rawRel)) {
    throw new Error('Path traversal sequences are not allowed.');
  }
  if (rawRel.includes('\\')) {
    throw new Error('Backslashes are not allowed in request paths.');
  }
  // contextPath normally comes from validated DB rows, but never let it escape its prefix.
  const trimmedCtx = contextPath.replace(/^\/+|\/+$/g, '');
  if (trimmedCtx.split('/').some((seg) => seg === '..' || seg === '.')) {
    throw new Error('Path traversal sequences are not allowed in context path.');
  }

  const cleanCtx = `/${trimmedCtx}`;
  const queryDelimiter = rawRel.indexOf('?');
  const pathOnly = queryDelimiter === -1 ? rawRel : rawRel.slice(0, queryDelimiter);
  // Preserve the whole query string (including any additional `?` characters).
  const queryPart = queryDelimiter === -1 ? undefined : rawRel.slice(queryDelimiter + 1);
  const cleanSub = pathOnly.replace(/^\/+/, '');
  const fullPath = cleanSub ? `${cleanCtx}/${cleanSub}` : cleanCtx;

  const resolved = new URL(fullPath, baseParsed.origin);
  if (resolved.origin !== baseParsed.origin) {
    throw new Error('Resolved target escaped the configured gateway origin.');
  }
  if (queryPart !== undefined && queryPart.length > 0) {
    resolved.search = queryPart;
  }
  return resolved.toString();
}
