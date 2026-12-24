import {
  ConverterMode,
  CorsConfig,
  GatewayService,
  HostInfraConfig,
  LoadBalancerAlgo,
  MappedRoute,
  ResponseTemplateConfig,
  Tenant,
  UpstreamNode,
} from '../types/gateway';
import { resolveProductionPolicy } from './productionBaseline';

export const DEFAULT_HOST_INFRA_CONFIG: HostInfraConfig = {
  pgHost: 'host.docker.internal',
  pgPort: 5432,
  pgDatabase: 'aegisgate',
  pgSslMode: 'prefer',
  pgMaxConnections: 20,
  redisHost: 'host.docker.internal',
  redisPort: 6379,
  redisDb: 0,
  redisKeyPrefix: 'aegis:rl',
};

export interface ConversionResult {
  ok: boolean;
  output: string;
  contentType: string;
  error?: string;
}

function escapeXml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

function sanitizeXmlTag(tag: string): string {
  const cleaned = tag.replace(/[^a-zA-Z0-9_-]/g, '_');
  return /^[a-zA-Z_]/.test(cleaned) ? cleaned : `n_${cleaned}`;
}

function jsonValueToXml(value: unknown, tagName: string, indent = 0): string {
  const pad = '  '.repeat(indent);
  const safeTag = sanitizeXmlTag(tagName);

  if (value === null || value === undefined) {
    return `${pad}<${safeTag} />`;
  }
  if (Array.isArray(value)) {
    if (value.length === 0) return `${pad}<${safeTag} />`;
    return value.map((item) => jsonValueToXml(item, safeTag, indent)).join('\n');
  }
  if (typeof value === 'object') {
    const entries = Object.entries(value as Record<string, unknown>);
    if (entries.length === 0) return `${pad}<${safeTag} />`;
    const inner = entries.map(([k, v]) => jsonValueToXml(v, k, indent + 1)).join('\n');
    return `${pad}<${safeTag}>\n${inner}\n${pad}</${safeTag}>`;
  }
  return `${pad}<${safeTag}>${escapeXml(String(value))}</${safeTag}>`;
}

function simpleXmlToJson(xml: string): Record<string, unknown> {
  const cleaned = xml.replace(/<\?xml[\s\S]*?\?>/g, '').trim();
  const rootMatch = cleaned.match(/^<([a-zA-Z0-9_:-]+)>([\s\S]*)<\/\1>$/);
  if (!rootMatch) {
    throw new Error('Expected a single well-formed XML root element, e.g. <Envelope>...</Envelope>.');
  }

  const parseInner = (body: string): unknown => {
    const trimmed = body.trim();
    if (!trimmed.includes('<')) {
      if (trimmed === 'true') return true;
      if (trimmed === 'false') return false;
      if (trimmed !== '' && !Number.isNaN(Number(trimmed))) return Number(trimmed);
      return trimmed;
    }

    const result: Record<string, unknown> = {};
    const tagRegex = /<([a-zA-Z0-9_:-]+)>([\s\S]*?)<\/\1>/g;
    let match: RegExpExecArray | null = tagRegex.exec(trimmed);
    let matchedAny = false;

    while (match !== null) {
      matchedAny = true;
      const [, key, innerContent] = match;
      // Never let an XML tag named __proto__/constructor/prototype mutate object prototypes.
      if (key === '__proto__' || key === 'constructor' || key === 'prototype') {
        match = tagRegex.exec(trimmed);
        continue;
      }
      const parsedVal = parseInner(innerContent);
      if (key in result) {
        const existingVal = result[key];
        result[key] = Array.isArray(existingVal) ? [...existingVal, parsedVal] : [existingVal, parsedVal];
      } else {
        result[key] = parsedVal;
      }
      match = tagRegex.exec(trimmed);
    }

    if (!matchedAny) {
      return trimmed;
    }
    return result;
  };

  return { [rootMatch[1]]: parseInner(rootMatch[2]) };
}

export function convertPayload(input: string, mode: ConverterMode): ConversionResult {
  const trimmed = input.trim();
  if (!trimmed) {
    return { ok: false, output: '', contentType: 'text/plain', error: 'Input payload is empty.' };
  }

  if (mode === 'passthrough') {
    return { ok: true, output: trimmed, contentType: 'application/json' };
  }

  if (mode === 'xml_to_json') {
    try {
      const parsed = simpleXmlToJson(trimmed);
      return {
        ok: true,
        output: JSON.stringify(parsed, null, 2),
        contentType: 'application/json',
      };
    } catch (err) {
      return {
        ok: false,
        output: '',
        contentType: 'application/json',
        error: err instanceof Error ? err.message : 'Invalid XML payload.',
      };
    }
  }

  let parsedJson: unknown;
  try {
    parsedJson = JSON.parse(trimmed);
  } catch (err) {
    return {
      ok: false,
      output: '',
      contentType: 'application/json',
      error: `Invalid JSON input: ${err instanceof Error ? err.message : 'parse error'}`,
    };
  }

  if (mode === 'json_to_xml') {
    const xmlBody = `<?xml version="1.0" encoding="UTF-8"?>\n${jsonValueToXml(parsedJson, 'AegisEnvelope', 0)}`;
    return {
      ok: true,
      output: xmlBody,
      contentType: 'application/xml; charset=utf-8',
    };
  }

  if (mode === 'grpc_transcode') {
    const transcoded = {
      grpcMethod: '/aegis.gateway.v1.UpstreamBridge/Invoke',
      wireEncoding: 'protobuf-json-transcode',
      metadata: {
        'x-pqc-kex': 'X25519MLKEM768',
        'grpc-timeout': '1500m',
      },
      message: parsedJson,
    };
    return {
      ok: true,
      output: JSON.stringify(transcoded, null, 2),
      contentType: 'application/grpc+json',
    };
  }

  // envelope_wrap
  const wrapped = {
    meta: {
      gateway: 'Arahint-Gateway-Pingora',
      pqcCipher: 'TLSv1.3/X25519MLKEM768',
      transformedAt: new Date().toISOString(),
    },
    data: parsedJson,
  };
  return {
    ok: true,
    output: JSON.stringify(wrapped, null, 2),
    contentType: 'application/json',
  };
}

export function selectUpstreamNode(
  nodes: UpstreamNode[],
  algo: LoadBalancerAlgo,
  counter: number,
  requestKey = 'default'
): UpstreamNode | null {
  const healthyNodes = nodes.filter((n) => n.healthy);
  if (healthyNodes.length === 0) return null;

  if (algo === 'least_conn') {
    return healthyNodes.reduce((best, curr) =>
      curr.activeConnections < best.activeConnections ? curr : best
    );
  }

  if (algo === 'weighted') {
    const expanded: UpstreamNode[] = [];
    for (const node of healthyNodes) {
      const weight = Math.max(1, Math.min(10, Math.round(node.weight)));
      for (let i = 0; i < weight; i += 1) {
        expanded.push(node);
      }
    }
    return expanded[Math.abs(counter) % expanded.length];
  }

  if (algo === 'ketama_hash') {
    let hash = 2166136261;
    for (let i = 0; i < requestKey.length; i += 1) {
      hash ^= requestKey.charCodeAt(i);
      hash = Math.imul(hash, 16777619);
    }
    return healthyNodes[Math.abs(hash) % healthyNodes.length];
  }

  return healthyNodes[Math.abs(counter) % healthyNodes.length];
}

export interface RateLimitEvaluation {
  allowed: boolean;
  remaining: number;
  retryAfterSec: number;
  nextState: Record<string, number[]>;
}

export function evaluateRateLimit(
  state: Record<string, number[]>,
  key: string,
  rpmLimit: number,
  nowMs: number
): RateLimitEvaluation {
  const windowMs = 60_000;
  const effectiveLimit = Math.max(1, Math.floor(rpmLimit));
  const recent = (state[key] || []).filter((ts) => nowMs - ts < windowMs);

  if (recent.length >= effectiveLimit) {
    const oldest = recent[0] ?? nowMs;
    const retryAfterSec = Math.max(1, Math.ceil((windowMs - (nowMs - oldest)) / 1000));
    return {
      allowed: false,
      remaining: 0,
      retryAfterSec,
      nextState: { ...state, [key]: recent },
    };
  }

  const updated = [...recent, nowMs];
  return {
    allowed: true,
    remaining: Math.max(0, effectiveLimit - updated.length),
    retryAfterSec: 0,
    nextState: { ...state, [key]: updated },
  };
}

export function evaluateCorsHeaders(
  cors: CorsConfig,
  requestOrigin: string
): Record<string, string> {
  if (!cors.enabled) return {};
  const allowedList = cors.allowOrigin
    .split(',')
    .map((o) => o.trim())
    .filter(Boolean);
  const matchedOrigin =
    allowedList.includes('*') && !cors.allowCredentials
      ? '*'
      : allowedList.includes(requestOrigin)
        ? requestOrigin
        : '';

  if (!matchedOrigin) return {};
  const headers: Record<string, string> = {
    'Access-Control-Allow-Origin': matchedOrigin,
    'Access-Control-Allow-Methods': cors.allowMethods.join(', '),
    'Access-Control-Allow-Headers': cors.allowHeaders,
    'Access-Control-Max-Age': String(cors.maxAgeSeconds),
  };
  if (cors.allowCredentials && matchedOrigin !== '*') {
    headers['Access-Control-Allow-Credentials'] = 'true';
  }
  return headers;
}

export function computeDlqBackoffMs(baseBackoffMs: number, attempt: number): number {
  const clampedBase = Math.max(100, baseBackoffMs);
  const clampedAttempt = Math.max(1, Math.min(8, Math.floor(attempt)));
  return clampedBase * Math.pow(2, clampedAttempt - 1);
}

export function resolveResponseTemplate(
  templates: ResponseTemplateConfig[],
  key: string,
  fallbackStatus: number,
  fallbackBody: string
): { statusCode: number; contentType: string; body: string } {
  const match = templates.find((t) => t.key === key);
  if (match) {
    return {
      statusCode: match.statusCode,
      contentType: match.contentType,
      body: match.body,
    };
  }
  return {
    statusCode: fallbackStatus,
    contentType: 'application/json',
    body: fallbackBody,
  };
}

export function generateHostDockerComposeYaml(
  infra: HostInfraConfig = DEFAULT_HOST_INFRA_CONFIG
): string {
  const safePgHost = infra.pgHost.trim() || 'host.docker.internal';
  const safePgDb = infra.pgDatabase.trim() || 'aegisgate';
  const safeRedisHost = infra.redisHost.trim() || 'host.docker.internal';
  const safePrefix = infra.redisKeyPrefix.trim() || 'aegis:rl';

  return [
    '# Arahint Gateway — docker-compose.yml (FE Port 8130 & BE Port 8131 ONLY)',
    '# PostgreSQL and Redis remain on the host machine (excluded from compose).',
    '# Start with: docker compose pull && docker compose up -d',
    '',
    'services:',
    '  aegisgate-gateway:',
    '    image: ${AEGIS_BE_IMAGE:-ghcr.io/<YOUR_GITHUB_ORG>/aegisgate-gateway:latest}',
    '    container_name: aegisgate-gateway',
    '    restart: unless-stopped',
    '    extra_hosts:',
    '      - "host.docker.internal:host-gateway"',
    '    env_file:',
    '      - ${AEGIS_ENV_FILE:-.env}',
    '    environment:',
    `      DATABASE_URL: "\${DATABASE_URL:-postgres://<DB_USER>:<DB_PASSWORD>@${safePgHost}:${infra.pgPort}/${safePgDb}?sslmode=${infra.pgSslMode}}"`,
    `      PG_MAX_CONNECTIONS: "\${PG_MAX_CONNECTIONS:-${infra.pgMaxConnections}}"`,
    `      REDIS_URL: "\${REDIS_URL:-redis://:<REDIS_PASSWORD>@${safeRedisHost}:${infra.redisPort}/${infra.redisDb}}"`,
    `      REDIS_KEY_PREFIX: "\${REDIS_KEY_PREFIX:-${safePrefix}}"`,
    '    ports:',
    '      - "8131:8131"',
    '      - "8443:8443"',
    '      - "127.0.0.1:9090:9090"',
    '    volumes:',
    '      - aegisgate-lkg:/var/lib/aegisgate',
    '    networks:',
    '      - aegisgate-net',
    '',
    '  aegisgate-fe:',
    '    image: ${AEGIS_FE_IMAGE:-ghcr.io/<YOUR_GITHUB_ORG>/aegisgate-fe:latest}',
    '    container_name: aegisgate-fe',
    '    restart: unless-stopped',
    '    depends_on:',
    '      - aegisgate-gateway',
    '    ports:',
    '      - "8130:8130"',
    '    networks:',
    '      - aegisgate-net',
    '',
    'volumes:',
    '  aegisgate-lkg:',
    '',
    'networks:',
    '  aegisgate-net:',
    '    driver: bridge',
  ].join('\n');
}

export function generateHostDockerRunScript(
  infra: HostInfraConfig = DEFAULT_HOST_INFRA_CONFIG
): string {
  const safePgHost = infra.pgHost.trim() || 'host.docker.internal';
  const safePgDb = infra.pgDatabase.trim() || 'aegisgate';
  const safeRedisHost = infra.redisHost.trim() || 'host.docker.internal';
  const safePrefix = infra.redisKeyPrefix.trim() || 'aegis:rl';

  return [
    '#!/usr/bin/env bash',
    '# Alternative Standalone Docker Run Commands — Connects directly to Existing Host PostgreSQL & Host Redis',
    '# (Or use docker-compose.yml for FE :8130 + BE :8131 without Postgres/Redis containers)',
    'set -euo pipefail',
    '',
    '# 1. Apply PostgreSQL schemas once to your existing host database:',
    `# psql "postgres://<DB_USER>:<DB_PASSWORD>@localhost:${infra.pgPort}/${safePgDb}?sslmode=${infra.pgSslMode}" \\`,
    '#   -f gateway-rust/migrations/001_init_aegisgate.sql',
    `# psql "postgres://<DB_USER>:<DB_PASSWORD>@localhost:${infra.pgPort}/${safePgDb}?sslmode=${infra.pgSslMode}" \\`,
    '#   -f gateway-rust/migrations/002_p0_p1_production_baseline.sql',
    `# psql "postgres://<DB_USER>:<DB_PASSWORD>@localhost:${infra.pgPort}/${safePgDb}?sslmode=${infra.pgSslMode}" \\`,
    '#   -f gateway-rust/migrations/003_mobile_app_attestation.sql',
    '',
    '# 2. Run Rust Gateway Container (BE Port 8131, connects to Host PostgreSQL & Host Redis via host.docker.internal):',
    'docker run -d \\',
    '  --name aegisgate-gateway \\',
    '  --restart unless-stopped \\',
    '  --add-host=host.docker.internal:host-gateway \\',
    '  -p 8131:8131 \\',
    '  -p 8443:8443 \\',
    '  -p 127.0.0.1:9090:9090 \\',
    `  -e DATABASE_URL="postgres://<DB_USER>:<DB_PASSWORD>@${safePgHost}:${infra.pgPort}/${safePgDb}?sslmode=${infra.pgSslMode}" \\`,
    `  -e PG_MAX_CONNECTIONS="${infra.pgMaxConnections}" \\`,
    `  -e REDIS_URL="redis://:<REDIS_PASSWORD>@${safeRedisHost}:${infra.redisPort}/${infra.redisDb}" \\`,
    `  -e REDIS_KEY_PREFIX="${safePrefix}" \\`,
    '  -e AEGIS_JWKS_URL="https://<YOUR_IDP>/.well-known/jwks.json" \\',
    '  -e AEGIS_SNAPSHOT_SIGNING_SECRET="<32_BYTE_RANDOM_HEX>" \\',
    '  -e AEGIS_INTERNAL_IDENTITY_SECRET="<32_BYTE_RANDOM_HEX>" \\',
    '  -e AEGIS_CONFIG_PATH="/etc/aegisgate/gateway.yaml" \\',
    '  -e RUST_LOG="info" \\',
    '  -v "$(pwd)/gateway.yaml:/etc/aegisgate/gateway.yaml:ro" \\',
    '  ghcr.io/<YOUR_GITHUB_ORG>/aegisgate-gateway:latest',
    '',
    '# 3. Run Frontend Dashboard Container separately on Port 8130:',
    'docker run -d \\',
    '  --name aegisgate-fe \\',
    '  --restart unless-stopped \\',
    '  -p 8130:8130 \\',
    '  ghcr.io/<YOUR_GITHUB_ORG>/aegisgate-fe:latest',
    '',
    '# Host Firewall / Bind Checklist (Linux Host):',
    `# - PostgreSQL (postgresql.conf): listen_addresses = 'localhost,172.17.0.1' (or '*')`,
    '# - PostgreSQL (pg_hba.conf):    host  all  all  172.17.0.0/16  scram-sha-256',
    `# - Redis (redis.conf):            bind 127.0.0.1 172.17.0.1 (port ${infra.redisPort}, requirepass enabled)`,
  ].join('\n');
}

export function generatePingoraYaml(
  tenants: Tenant[],
  services: GatewayService[],
  infra: HostInfraConfig = DEFAULT_HOST_INFRA_CONFIG
): string {
  const tenantMap = new Map(tenants.map((t) => [t.id, t]));
  const lines: string[] = [
    '# Auto-generated Arahint Gateway Configuration',
    '# Connects directly to existing Host PostgreSQL & Host Redis via environment variables',
    'storage:',
    '  postgresql:',
    '    mode: "external_host"',
    `    host: "${infra.pgHost || 'host.docker.internal'}"`,
    `    port: ${infra.pgPort}`,
    `    database: "${infra.pgDatabase || 'aegisgate'}"`,
    `    ssl_mode: "${infra.pgSslMode}"`,
    `    pool_max_connections: ${infra.pgMaxConnections}`,
    '    url_env: "DATABASE_URL"',
    '  redis:',
    '    mode: "external_host"',
    `    host: "${infra.redisHost || 'host.docker.internal'}"`,
    `    port: ${infra.redisPort}`,
    `    db: ${infra.redisDb}`,
    `    key_prefix: "${infra.redisKeyPrefix || 'aegis:rl'}"`,
    '    url_env: "REDIS_URL"',
    'tls:',
    '  min_version: "1.3"',
    '  key_exchange: ["X25519MLKEM768", "X25519"]',
    '  signature_algorithms: ["ML-DSA-65", "ECDSA_P384_SHA384"]',
    '  ciphers: ["TLS13_AES_256_GCM_SHA384", "TLS13_CHACHA20_POLY1305_SHA256"]',
    'apis:',
  ];

  for (const svc of services) {
    if (svc.status !== 'active') continue;
    const tenant = tenantMap.get(svc.tenantId);
    const tenantSlug = tenant?.slug ?? 'default';
    const upstreamTargets =
      svc.upstreamNodes.length > 0
        ? svc.upstreamNodes.filter((n) => n.healthy).map((n) => `${n.host}:${n.port}`)
        : [svc.upstreamBaseUrl.replace(/^https?:\/\//, '')];

    const activeEntrypoints = svc.entrypoints
      .filter((e) => e.enabled)
      .map((e) => `${e.name.toLowerCase().replace(/\s+/g, '_')}:${e.mode}`);
    const activeWebhooks = svc.subscriptionEntrypoints
      .filter((s) => s.enabled)
      .map((s) => s.type.toLowerCase().replace(/\s+/g, '_'));

    lines.push(`  - tenant_slug: "${tenantSlug}"`);
    lines.push(`    service_slug: "${svc.slug}"`);
    lines.push(`    environment: "${svc.environment}"`);
    lines.push(`    context_path: "${svc.contextPath}"`);
    lines.push(`    virtual_host_mode: ${svc.virtualHostMode}`);
    lines.push(`    entrypoints: [${activeEntrypoints.map((v) => `"${v}"`).join(', ')}]`);
    lines.push(`    subscription_entrypoints: [${activeWebhooks.map((v) => `"${v}"`).join(', ')}]`);
    lines.push(`    dead_letter_enabled: ${svc.deadLetter.enabled}`);
    if (svc.deadLetter.enabled) {
      lines.push(`    dead_letter_target: "${svc.deadLetter.targetEndpoint}"`);
    }
    lines.push(`    cors_enabled: ${svc.cors.enabled}`);
    lines.push(`    sharding_tags: [${svc.shardingTags.map((t) => `"${t}"`).join(', ')}]`);
    lines.push(`    flow_execution_mode: "${svc.flowExecutionMode || 'DEFAULT'}"`);
    const p0 = resolveProductionPolicy(svc);
    lines.push(`    load_balancer: "${svc.loadBalancerAlgo}"`);
    lines.push(`    rate_limit_rpm: ${svc.rateLimitRpm}`);
    lines.push(`    rate_limit_key_strategy: "${p0.rateLimitKeyStrategy}"`);
    lines.push(`    redis_fail_mode: "${p0.redisFailMode}"`);
    lines.push(`    kill_switch_enabled: ${p0.killSwitchEnabled}`);
    lines.push(`    max_body_bytes: ${p0.maxBodyBytes}`);
    lines.push(`    max_json_depth: ${p0.maxJsonDepth}`);
    lines.push(`    oas_validation_mode: "${p0.oasValidationMode}"`);
    lines.push(`    hmac_snap_enabled: ${p0.hmacSnapEnabled}`);
    lines.push(`    idempotency_required: ${p0.idempotencyRequired}`);
    lines.push(`    pii_scrubbing_enabled: ${p0.piiScrubbingEnabled}`);
    lines.push(`    response_cache_ttl_sec: ${p0.responseCacheTtlSec}`);
    lines.push(`    circuit_breaker: { failure_threshold: ${p0.cbFailureThreshold}, open_seconds: ${p0.cbOpenSeconds} }`);
    lines.push(`    timeouts_ms: { connect: ${p0.connectTimeoutMs}, read: ${p0.readTimeoutMs}, write: ${p0.writeTimeoutMs} }`);
    lines.push(`    safe_retry_max_attempts: ${p0.safeRetryMaxAttempts}`);
    lines.push(`    converter_mode: "${svc.converterMode}"`);
    lines.push(`    oauth_required: ${svc.oauthRequired}`);
    lines.push(
      `    mesh_mtls_spiffe: ${svc.meshMtlsEnabled ? `"spiffe://aegisgate.mesh/ns/${tenantSlug}/sa/${svc.slug}"` : 'null'}`
    );
    if (svc.policyFlows && svc.policyFlows.length > 0) {
      lines.push('    policy_flows:');
      for (const flow of svc.policyFlows) {
        if (!flow.enabled) continue;
        const activePlugins = flow.policies
          .filter((p) => p.enabled)
          .map((p) => `${p.phase.toLowerCase()}:${p.pluginId}`);
        lines.push(`      - name: "${flow.name}"`);
        lines.push(`        scope: "${flow.scope}"`);
        lines.push(`        path: "${flow.path}"`);
        lines.push(`        plugins: [${activePlugins.map((p) => `"${p}"`).join(', ')}]`);
      }
    }
    lines.push('    upstream_pool:');
    for (const target of upstreamTargets) {
      lines.push(`      - "${target}"`);
    }
  }

  return lines.join('\n');
}

const UNSAFE_OBJECT_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

function setNestedPath(target: Record<string, unknown>, dottedPath: string, value: unknown): void {
  const parts = dottedPath.split('.').filter(Boolean);
  if (parts.length === 0) return;
  // Prototype-pollution guard: reject JOLT destinations that reach Object.prototype.
  if (parts.some((p) => UNSAFE_OBJECT_KEYS.has(p))) return;
  let cursor: Record<string, unknown> = target;
  for (let i = 0; i < parts.length - 1; i += 1) {
    const key = parts[i];
    if (typeof cursor[key] !== 'object' || cursor[key] === null || Array.isArray(cursor[key])) {
      cursor[key] = {};
    }
    cursor = cursor[key] as Record<string, unknown>;
  }
  cursor[parts[parts.length - 1]] = value;
}

export function executePolicyTransformation(
  pluginId: string,
  inputPayload: string,
  config: Record<string, string | number | boolean>
): ConversionResult {
  const trimmed = inputPayload.trim();
  if (!trimmed) {
    return { ok: false, contentType: 'text/plain', output: '', error: 'Input payload is empty.' };
  }

  if (pluginId === 'json-to-xml') {
    const rootElement =
      String(config.rootElement || 'AegisPayload').replace(/[^a-zA-Z0-9_-]/g, '') || 'AegisPayload';
    const encoding = String(config.encoding || 'UTF-8');
    try {
      const parsed = JSON.parse(trimmed);
      const xmlBody = `<?xml version="1.0" encoding="${encoding}"?>\n${jsonValueToXml(parsed, rootElement, 0)}`;
      return { ok: true, contentType: 'application/xml', output: xmlBody };
    } catch {
      return {
        ok: false,
        contentType: 'application/xml',
        output: '',
        error: 'Invalid JSON input for JSON to XML policy.',
      };
    }
  }

  if (pluginId === 'xml-to-json') {
    return convertPayload(trimmed, 'xml_to_json');
  }

  if (pluginId === 'json-to-json') {
    try {
      const source = JSON.parse(trimmed) as Record<string, unknown>;
      const specRaw = String(config.joltSpec || '[]');
      const operations = JSON.parse(specRaw) as Array<{
        operation: string;
        spec: Record<string, unknown>;
      }>;
      let current: Record<string, unknown> = { ...source };

      for (const op of operations) {
        if (op.operation === 'shift' && op.spec) {
          const shifted: Record<string, unknown> = {};
          for (const [srcKey, destPath] of Object.entries(op.spec)) {
            if (UNSAFE_OBJECT_KEYS.has(srcKey) || !Object.prototype.hasOwnProperty.call(current, srcKey)) {
              continue;
            }
            if (typeof destPath === 'string') {
              setNestedPath(shifted, destPath, current[srcKey]);
            }
          }
          current = shifted;
        } else if (op.operation === 'default' && op.spec) {
          for (const [key, val] of Object.entries(op.spec)) {
            if (UNSAFE_OBJECT_KEYS.has(key)) continue;
            if (!Object.prototype.hasOwnProperty.call(current, key)) {
              current[key] = val;
            }
          }
        } else if (op.operation === 'remove' && op.spec) {
          for (const key of Object.keys(op.spec)) {
            delete current[key];
          }
        }
      }

      return {
        ok: true,
        contentType: 'application/json',
        output: JSON.stringify(current, null, 2),
      };
    } catch (err) {
      return {
        ok: false,
        contentType: 'application/json',
        output: '',
        error: `JOLT transformation error: ${err instanceof Error ? err.message : 'invalid JSON or JOLT spec'}`,
      };
    }
  }

  if (pluginId === 'policy-assign-content') {
    const template = String(config.template || '{#content}');
    const contentType = String(config.contentType || 'application/json');
    const rendered = template
      .replaceAll('{#content}', trimmed)
      .replaceAll('{#request.content}', trimmed)
      .replaceAll('{#now}', new Date().toISOString());
    return { ok: true, contentType, output: rendered };
  }

  if (pluginId === 'transform-headers') {
    try {
      const headers = JSON.parse(trimmed) as Record<string, string>;
      const next: Record<string, string> = { ...headers };
      const removeList = String(config.removeHeaders || '')
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
      for (const key of removeList) {
        delete next[key];
      }
      const addPairs = String(config.addHeaders || '')
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
      for (const pair of addPairs) {
        const [k, ...rest] = pair.split('=');
        if (k && rest.length > 0) {
          next[k.trim()] = rest.join('=').trim();
        }
      }
      return { ok: true, contentType: 'application/json', output: JSON.stringify(next, null, 2) };
    } catch {
      return {
        ok: false,
        contentType: 'application/json',
        output: '',
        error: 'Provide headers as a JSON object.',
      };
    }
  }

  if (pluginId === 'avro-to-json') {
    try {
      const parsed = JSON.parse(trimmed) as Record<string, unknown>;
      const decoded = parsed.payload ?? parsed;
      return {
        ok: true,
        contentType: 'application/json',
        output: JSON.stringify(
          {
            schemaSubject: String(config.subject || 'events-value'),
            registry: String(config.schemaRegistryResource || 'confluent-schema-registry'),
            decodedRecord: decoded,
          },
          null,
          2
        ),
      };
    } catch {
      return {
        ok: false,
        contentType: 'application/json',
        output: '',
        error: 'Invalid Avro frame JSON representation.',
      };
    }
  }

  if (pluginId === 'json-to-avro') {
    try {
      const parsed = JSON.parse(trimmed);
      const rawJson = JSON.stringify(parsed);
      const hexPreview = Array.from(rawJson.slice(0, 28))
        .map((ch) => ch.charCodeAt(0).toString(16).padStart(2, '0'))
        .join(' ');
      return {
        ok: true,
        contentType: 'application/avro+binary',
        output: `Magic: 0x00 | Schema Subject: ${String(config.subject || 'events-value')}\nBinary Frame (${rawJson.length + 5} bytes): 00 00 00 00 2a ${hexPreview} ...`,
      };
    } catch {
      return {
        ok: false,
        contentType: 'application/avro+binary',
        output: '',
        error: 'Invalid JSON input for JSON to AVRO.',
      };
    }
  }

  if (pluginId === 'protobuf-to-json') {
    try {
      const parsed = JSON.parse(trimmed) as Record<string, unknown>;
      const fields = (parsed.fields as Record<string, unknown>) || parsed;
      return {
        ok: true,
        contentType: 'application/json',
        output: JSON.stringify(
          {
            '@type': `${String(config.protoPackage || 'aegis.v2')}.${String(config.messageType || 'Message')}`,
            ...fields,
          },
          null,
          2
        ),
      };
    } catch {
      return {
        ok: false,
        contentType: 'application/json',
        output: '',
        error: 'Invalid Protobuf descriptor input.',
      };
    }
  }

  if (pluginId === 'xslt') {
    const stylesheet = String(config.stylesheetName || 'transform.xsl');
    return {
      ok: true,
      contentType: 'application/xml',
      output: `<?xml version="1.0" encoding="UTF-8"?>\n<!-- Transformed via XSLT: ${stylesheet} -->\n<TransformedMessage>\n  ${trimmed}\n</TransformedMessage>`,
    };
  }

  return { ok: true, contentType: 'application/json', output: trimmed };
}

export function generateCodeSnippet(
  lang: 'curl' | 'typescript' | 'rust',
  gatewayBaseUrl: string,
  route: MappedRoute,
  token: string,
  bodyJson?: string
): string {
  const fullUrl = `${gatewayBaseUrl.replace(/\/+$/, '')}${route.gatewayPath}`;
  const hasBody = Boolean(bodyJson && ['POST', 'PUT', 'PATCH'].includes(route.method));
  const safeToken = token.trim() || 'ag_live_demo_oauth2_token';

  if (lang === 'curl') {
    const authLine = route.requiresAuth ? ` \\\n  -H "Authorization: Bearer ${safeToken}"` : '';
    const bodyLine = hasBody
      ? ` \\\n  -H "Content-Type: application/json" \\\n  -d '${bodyJson?.replace(/\n/g, ' ').replace(/\s+/g, ' ')}'`
      : '';
    return `curl --tlsv1.3 -X ${route.method} "${fullUrl}"${authLine}${bodyLine}`;
  }

  if (lang === 'typescript') {
    const headers: string[] = [];
    if (route.requiresAuth) headers.push(`    Authorization: 'Bearer ${safeToken}',`);
    if (hasBody) headers.push(`    'Content-Type': 'application/json',`);
    return `const response = await fetch('${fullUrl}', {\n  method: '${route.method}',\n  headers: {\n${headers.join('\n')}\n  },${
      hasBody ? `\n  body: JSON.stringify(${bodyJson}),` : ''
    }\n});\nconst data = await response.json();`;
  }

  return `let client = reqwest::Client::builder()\n    .use_rustls_tls()\n    .min_tls_version(reqwest::tls::Version::TLS_1_3)\n    .build()?;\n\nlet res = client\n    .request(reqwest::Method::${route.method}, "${fullUrl}")${
    route.requiresAuth ? `\n    .bearer_auth("${safeToken}")` : ''
  }${hasBody ? `\n    .header("Content-Type", "application/json")\n    .body(r#"${bodyJson}"#)` : ''}\n    .send()\n    .await?;`;
}
