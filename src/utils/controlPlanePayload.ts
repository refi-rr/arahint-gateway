import { ConverterMode, LoadBalancerAlgo, PqcProfile, Tenant } from '../types/gateway';

const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const SLUG_PATTERN = /^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$/;

const VALID_PLANS = new Set<Tenant['plan']>(['starter', 'growth', 'enterprise']);
const VALID_STATUSES = new Set<Tenant['status']>(['active', 'suspended']);
const VALID_PQC = new Set<PqcProfile>([
  'hybrid_x25519_mlkem768',
  'strict_mlkem1024',
  'classical_fallback',
]);
const VALID_LB = new Set<LoadBalancerAlgo>([
  'round_robin',
  'least_conn',
  'weighted',
  'ketama_hash',
]);
const VALID_CONVERTER = new Set<ConverterMode>([
  'passthrough',
  'json_to_xml',
  'xml_to_json',
  'grpc_transcode',
  'envelope_wrap',
]);

export function isValidUuid(value: unknown): value is string {
  return typeof value === 'string' && UUID_PATTERN.test(value.trim());
}

export function normalizeSlug(raw: string, fallback = 'item'): string {
  const cleaned = raw
    .toLowerCase()
    .trim()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 64);
  if (!cleaned || !SLUG_PATTERN.test(cleaned)) {
    return fallback;
  }
  return cleaned;
}

export function normalizePqcProfile(raw: unknown): PqcProfile {
  const val = typeof raw === 'string' ? raw.trim() : '';
  if (val === 'hybrid_mlkem768') return 'hybrid_x25519_mlkem768';
  if (VALID_PQC.has(val as PqcProfile)) return val as PqcProfile;
  return 'hybrid_x25519_mlkem768';
}

export function pqcCipherLabelForProfile(profile: PqcProfile): string {
  if (profile === 'strict_mlkem1024') {
    return 'TLSv1.3 / ML-KEM-1024 + ML-DSA-87';
  }
  if (profile === 'classical_fallback') {
    return 'TLSv1.3 / X25519';
  }
  return 'TLSv1.3 / X25519MLKEM768 + ML-DSA-65';
}

/**
 * Extracts a Pingora-ready "host:port" upstream peer string from a full URL
 * or host:port input (never including scheme or path).
 */
export function deriveUpstreamPoolEntry(upstreamBaseUrl: string): string | null {
  const raw = upstreamBaseUrl.trim();
  if (!raw) return null;

  try {
    const withScheme = /^https?:\/\//i.test(raw) ? raw : `http://${raw}`;
    const parsed = new URL(withScheme);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return null;
    }
    const hostname = parsed.hostname.trim();
    if (!hostname) return null;
    const defaultPort = parsed.protocol === 'https:' ? '443' : '80';
    const port = parsed.port || defaultPort;
    const hostFormatted = hostname.includes(':') && !hostname.startsWith('[')
      ? `[${hostname}]`
      : hostname;
    return `${hostFormatted}:${port}`;
  } catch {
    return null;
  }
}

export function normalizeContextPath(tenantSlug: string, serviceSlug: string, custom?: string): string {
  if (custom && custom.trim().startsWith('/')) {
    const clean = custom.trim().replace(/\/+/g, '/').replace(/\/+$/, '');
    if (clean.length > 0 && clean.length <= 160 && /^\/[a-zA-Z0-9/_-]+$/.test(clean)) {
      return clean;
    }
  }
  return `/t/${normalizeSlug(tenantSlug, 'tenant')}/${normalizeSlug(serviceSlug, 'service')}`;
}

export interface SanitizedTenantInput {
  name: string;
  slug: string;
  plan: Tenant['plan'];
  status: Tenant['status'];
  pqcProfile: PqcProfile;
  rateLimitRpm: number;
}

export function validateTenantInput(
  body: Record<string, unknown>
): { ok: true; data: SanitizedTenantInput } | { ok: false; error: string } {
  const name = typeof body.name === 'string' ? body.name.trim().slice(0, 100) : '';
  if (name.length < 1) {
    return { ok: false, error: 'Tenant organization name is required.' };
  }
  const slugSource = typeof body.slug === 'string' && body.slug.trim() ? body.slug : name;
  const slug = normalizeSlug(slugSource, 'tenant');

  const rawPlan = typeof body.plan === 'string' ? body.plan.trim() : 'growth';
  const plan: Tenant['plan'] = VALID_PLANS.has(rawPlan as Tenant['plan'])
    ? (rawPlan as Tenant['plan'])
    : 'growth';

  const rawStatus = typeof body.status === 'string' ? body.status.trim() : 'active';
  const status: Tenant['status'] = VALID_STATUSES.has(rawStatus as Tenant['status'])
    ? (rawStatus as Tenant['status'])
    : 'active';

  const pqcProfile = normalizePqcProfile(body.pqcProfile);
  const rawRpm = Number(body.rateLimitRpm);
  const rateLimitRpm = Number.isFinite(rawRpm)
    ? Math.max(10, Math.min(1_000_000, Math.round(rawRpm)))
    : 600;

  return {
    ok: true,
    data: { name, slug, plan, status, pqcProfile, rateLimitRpm },
  };
}

export interface SanitizedServicePatch {
  name?: string;
  version?: string;
  description?: string;
  status?: 'active' | 'paused' | 'deprecated';
  upstreamBaseUrl?: string;
  upstreamPool?: string[];
  loadBalancerAlgo?: LoadBalancerAlgo;
  rateLimitRpm?: number;
  rateLimitBurst?: number;
  converterMode?: ConverterMode;
  meshMtlsEnabled?: boolean;
  oauthRequired?: boolean;
  pqcCipherSuite?: string;
}

export function sanitizeServicePatch(body: Record<string, unknown>): SanitizedServicePatch {
  const patch: SanitizedServicePatch = {};
  if (typeof body.name === 'string' && body.name.trim()) {
    patch.name = body.name.trim().slice(0, 120);
  }
  if (typeof body.version === 'string' && body.version.trim()) {
    patch.version = body.version.trim().slice(0, 32);
  }
  if (typeof body.description === 'string') {
    patch.description = body.description.trim().slice(0, 600);
  }
  if (body.status === 'active' || body.status === 'paused' || body.status === 'deprecated') {
    patch.status = body.status;
  }
  if (typeof body.upstreamBaseUrl === 'string' && body.upstreamBaseUrl.trim()) {
    const entry = deriveUpstreamPoolEntry(body.upstreamBaseUrl);
    if (entry) {
      patch.upstreamBaseUrl = body.upstreamBaseUrl.trim().replace(/\/+$/, '').slice(0, 300);
      patch.upstreamPool = [entry];
    }
  }
  if (typeof body.loadBalancerAlgo === 'string' && VALID_LB.has(body.loadBalancerAlgo as LoadBalancerAlgo)) {
    patch.loadBalancerAlgo = body.loadBalancerAlgo as LoadBalancerAlgo;
  }
  if (body.rateLimitRpm !== undefined) {
    const n = Number(body.rateLimitRpm);
    if (Number.isFinite(n)) patch.rateLimitRpm = Math.max(1, Math.min(1_000_000, Math.round(n)));
  }
  if (body.rateLimitBurst !== undefined) {
    const n = Number(body.rateLimitBurst);
    if (Number.isFinite(n)) patch.rateLimitBurst = Math.max(1, Math.min(100_000, Math.round(n)));
  }
  if (typeof body.converterMode === 'string' && VALID_CONVERTER.has(body.converterMode as ConverterMode)) {
    patch.converterMode = body.converterMode as ConverterMode;
  }
  if (typeof body.meshMtlsEnabled === 'boolean') {
    patch.meshMtlsEnabled = body.meshMtlsEnabled;
  }
  if (typeof body.oauthRequired === 'boolean') {
    patch.oauthRequired = body.oauthRequired;
  }
  if (typeof body.pqcCipherSuite === 'string' && body.pqcCipherSuite.trim()) {
    patch.pqcCipherSuite = body.pqcCipherSuite.trim().slice(0, 64);
  }
  return patch;
}

export function resolveServerRole(input: {
  signInProvider?: string;
  emailVerified?: boolean;
  isRegisteredAdmin: boolean;
}): { role: 'admin' | 'readonly'; provider: 'password' | 'google'; canMutate: boolean } {
  if (input.signInProvider === 'google.com') {
    return { role: 'readonly', provider: 'google', canMutate: false };
  }
  if (input.signInProvider === 'password' && input.isRegisteredAdmin) {
    return { role: 'admin', provider: 'password', canMutate: true };
  }
  return { role: 'readonly', provider: 'password', canMutate: false };
}
