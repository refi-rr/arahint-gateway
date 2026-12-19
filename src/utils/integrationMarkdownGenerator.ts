import { getPolicyPluginById } from '../data/policyCatalog';
import { GatewayService, HostInfraConfig, Tenant } from '../types/gateway';
import { DEFAULT_HOST_INFRA_CONFIG } from './gatewayEngine';
import { resolveProductionPolicy } from './productionBaseline';

export interface IntegrationMarkdownOptions {
  gatewayBaseHost?: string;
  includeAllTenantApis?: boolean;
  allTenantServices?: GatewayService[];
  hostInfra?: HostInfraConfig;
}

function formatPlanAuthHeader(securityType: string): string {
  if (securityType === 'OAUTH2' || securityType === 'JWT') {
    return 'Authorization: Bearer <ACCESS_TOKEN>';
  }
  if (securityType === 'API_KEY') {
    return 'X-Api-Key: <CLIENT_API_KEY>';
  }
  return 'None (Public / Keyless Plan)';
}

function buildBackendAdaptationGuidance(service: GatewayService): string[] {
  const lines: string[] = [];
  const enabledPolicies = service.policyFlows
    .filter((f) => f.enabled)
    .flatMap((f) => f.policies.filter((p) => p.enabled).map((p) => ({ flowName: f.name, policy: p })));

  const hasJsonToXml = enabledPolicies.some((x) => x.policy.pluginId === 'json-to-xml');
  const hasXmlToJson = enabledPolicies.some((x) => x.policy.pluginId === 'xml-to-json');
  const hasJolt = enabledPolicies.some((x) => x.policy.pluginId === 'json-to-json');
  const hasAssignContent = enabledPolicies.some((x) => x.policy.pluginId === 'policy-assign-content');
  const hasAvroOrProto = enabledPolicies.some(
    (x) => x.policy.pluginId === 'avro-to-json' || x.policy.pluginId === 'protobuf-to-json'
  );
  const headerTransforms = enabledPolicies.filter((x) => x.policy.pluginId === 'transform-headers');

  if (hasJsonToXml) {
    lines.push(
      '- **Response Format Conversion (JSON → XML)**: Your backend should continue returning standard `application/json`. The gateway automatically transforms JSON responses into XML for clients when configured.'
    );
  }
  if (hasXmlToJson) {
    lines.push(
      '- **Request Format Conversion (XML → JSON)**: Incoming XML/SOAP payloads are converted into JSON by the gateway before reaching your backend endpoints.'
    );
  }
  if (hasJolt) {
    lines.push(
      '- **Payload Reshaping (JSON to JSON)**: Field mapping and default value injection are handled at the gateway layer, so your backend does not need duplicate adapter code for legacy clients.'
    );
  }
  if (hasAssignContent) {
    lines.push(
      '- **Standard Envelope Wrapping**: The gateway wraps backend responses into the standard envelope template defined in Policy Studio.'
    );
  }
  if (hasAvroOrProto) {
    lines.push(
      '- **Binary Event Decoding**: Avro / Protobuf event payloads are decoded into JSON at the gateway for web/REST subscribers.'
    );
  }
  if (headerTransforms.length > 0) {
    const added = headerTransforms
      .map((h) => String(h.policy.config.addHeaders || ''))
      .filter(Boolean)
      .join(', ');
    if (added) {
      lines.push(`- **Gateway Header Mutations**: The gateway automatically injects headers (\`${added}\`) and strips internal server headers.`);
    }
  }
  if (lines.length === 0) {
    lines.push(
      '- **Standard JSON Passthrough**: Payloads are forwarded directly between clients and your backend with no schema rewriting.'
    );
  }

  return lines;
}

/**
 * Generates a structured Markdown (.md) integration specification designed for
 * AI coding agents (backend/frontend) and external integrating systems.
 */
export function generateIntegrationMarkdown(
  service: GatewayService,
  tenant: Tenant,
  options: IntegrationMarkdownOptions = {}
): string {
  const gatewayHost = (options.gatewayBaseHost || 'https://api-gateway.arahint.id').replace(
    /\/+$/,
    ''
  );
  const generatedAt = new Date().toISOString().split('T')[0];

  const targetServices =
    options.includeAllTenantApis && options.allTenantServices && options.allTenantServices.length > 0
      ? options.allTenantServices
      : [service];

  const sections: string[] = [];

  const infra = options.hostInfra || DEFAULT_HOST_INFRA_CONFIG;

  sections.push(
    `# Arahint Gateway Integration Guide — ${options.includeAllTenantApis ? `${tenant.name} (All APIs)` : service.name}`
  );
  sections.push('');
  sections.push(
    '> Auto-generated machine-readable & human-readable integration specification for **AI coding agents**, **backend engineering teams**, and **external client systems**.'
  );
  sections.push('');
  sections.push('## 1. Quick Context');
  sections.push('');
  sections.push('| Field | Value |');
  sections.push('| --- | --- |');
  sections.push(`| Organization / Tenant | \`${tenant.name}\` (\`/t/${tenant.slug}\`) |`);
  sections.push(`| Gateway Base URL | \`${gatewayHost}\` |`);
  sections.push(`| Host PostgreSQL | \`${infra.pgHost}:${infra.pgPort}/${infra.pgDatabase}\` (SSL: \`${infra.pgSslMode}\`) |`);
  sections.push(`| Host Redis | \`${infra.redisHost}:${infra.redisPort}/${infra.redisDb}\` (prefix: \`${infra.redisKeyPrefix}\`) |`);
  sections.push(`| Security Encryption | ${tenant.pqcProfile === 'classical_fallback' ? 'TLS 1.3 Standard' : `Quantum-Safe TLS 1.3 (${service.pqcCipherSuite})`} |`);
  sections.push(`| APIs Covered | ${targetServices.length} |`);
  sections.push(`| Generated Date | ${generatedAt} |`);
  sections.push('');

  for (const api of targetServices) {
    const activeEntrypoints = api.entrypoints.filter((e) => e.enabled).map((e) => `${e.name} (${e.mode})`);
    const publishedPlans = api.plans.filter((p) => p.status === 'PUBLISHED');
    const primaryPlan = publishedPlans[0] || api.plans[0];
    const authHeaderExample = formatPlanAuthHeader(primaryPlan?.securityType || (api.oauthRequired ? 'OAUTH2' : 'KEY_LESS'));
    const firstRoute = api.routes[0];

    sections.push(`---`);
    sections.push('');
    sections.push(`## API Service: ${api.name} (\`v${api.version}\`)`);
    sections.push('');
    sections.push(api.description || 'Managed API service published through Arahint Gateway.');
    sections.push('');
    const p0 = resolveProductionPolicy(api);
    sections.push('### Connection Summary');
    sections.push(`- **Public Gateway Context Path**: \`${gatewayHost}${api.contextPath}\``);
    sections.push(`- **Backend Upstream Target**: \`${api.upstreamBaseUrl}\``);
    sections.push(`- **Active Protocols / Entrypoints**: ${activeEntrypoints.length > 0 ? activeEntrypoints.join(', ') : 'HTTP Proxy'}`);
    sections.push(`- **Load Balancing Strategy**: \`${api.loadBalancerAlgo}\` across ${api.upstreamNodes.length} upstream node(s)`);
    sections.push(`- **Backend Encryption (mTLS)**: ${api.meshMtlsEnabled ? 'Enabled (mutual TLS required between gateway and backend)' : 'Disabled (standard upstream transport)'}`);
    sections.push(`- **Rate Limit & NAT Safety**: ${api.rateLimitRpm} req/min (burst: ${api.rateLimitBurst}) keyed by \`${p0.rateLimitKeyStrategy}\` · Redis outage mode: \`${p0.redisFailMode}\``);
    sections.push(`- **Hardening & Compliance (P0/P1)**: Path normalization ON · Max body \`${Math.round(p0.maxBodyBytes / 1024)} KB\` · OAS validation \`${p0.oasValidationMode}\` · UU PDP PII log scrubbing ${p0.piiScrubbingEnabled ? 'ON' : 'OFF'}${p0.hmacSnapEnabled ? ` · BI SNAP/HMAC signature required (±${p0.hmacTimestampWindowSec}s window)` : ''}${p0.idempotencyRequired ? ' · `Idempotency-Key` required on POST' : ''}`);
    if (p0.mobileAttestationMode !== 'off') {
      sections.push(
        `- **Mobile App Attestation (\`${p0.mobileAttestationMode.toUpperCase()}\`)**: Fetch single-use nonce from \`GET ${gatewayHost}/_aegis/attestation/challenge\` (TTL \`${p0.attestationNonceTtlSec}s\`). Android sends \`X-Play-Integrity-Token\` + \`X-Android-Package\` (allowed: \`${p0.androidPackageNames.join(', ') || '*'}\`${p0.androidRequireStrongIntegrity ? ', requires MEETS_STRONG_INTEGRITY' : ''}); iOS sends \`X-Apple-App-Attest-Assertion\`, \`X-Apple-App-Attest-Key-Id\`, \`X-Ios-Bundle-Id\`, \`X-Apple-App-Attest-Challenge\` (Team ID: \`${p0.iosTeamId || 'unset'}\`, bundles: \`${p0.iosBundleIds.join(', ') || '*'}\`). Gateway injects verified \`X-Aegis-App-Attested\` header upstream.`
      );
    }
    sections.push(`- **Resilience**: Circuit Breaker (${p0.cbFailureThreshold} failures → ${p0.cbOpenSeconds}s open) · Timeouts (connect ${p0.connectTimeoutMs}ms / read ${p0.readTimeoutMs}ms / write ${p0.writeTimeoutMs}ms) · Safe Idempotent Retries (${p0.safeRetryMaxAttempts})`);
    if (p0.killSwitchEnabled) {
      sections.push(`- **EMERGENCY KILL-SWITCH ACTIVE**: Route returns \`HTTP 503\` with \`Retry-After: ${p0.killSwitchRetryAfterSec}\`.`);
    }
    if (api.cors.enabled) {
      sections.push(`- **CORS Policy**: Allow Origin \`${api.cors.allowOrigin}\`, Methods \`${api.cors.allowMethods.join(', ')}\``);
    }
    sections.push('');

    sections.push('### Access Plans & Authentication (For Client Systems)');
    sections.push('');
    sections.push(
      'Clients must subscribe to one of the published plans in the Developer Portal to obtain an API Key or OAuth2 Token before sending requests (except `KEY_LESS` plans). Requests missing valid credentials receive `HTTP 401 Unauthorized`.'
    );
    sections.push('');
    sections.push('| Plan Name | Auth Type | Rate Limit | Daily Quota | Required Header |');
    sections.push('| --- | --- | --- | --- | --- |');
    for (const plan of api.plans) {
      sections.push(
        `| ${plan.name} | \`${plan.securityType}\` | ${plan.rateLimitRpm} req/min | ${plan.quotaPerDay.toLocaleString()} req/day | \`${formatPlanAuthHeader(plan.securityType)}\` |`
      );
    }
    sections.push('');

    sections.push('### Endpoints Reference');
    sections.push('');
    for (const rt of api.routes) {
      sections.push(`#### \`${rt.method} ${rt.gatewayPath}\``);
      sections.push(`- **Summary**: ${rt.summary}`);
      sections.push(`- **Backend Upstream Path**: \`${api.upstreamBaseUrl}${rt.upstreamPath}\``);
      sections.push(`- **Auth Required**: ${rt.requiresAuth ? `Yes${rt.scopes.length > 0 ? ` (scopes: \`${rt.scopes.join(', ')}\`)` : ''}` : 'Optional / Public'}`);
      if (rt.params.length > 0) {
        sections.push(
          `- **Parameters**: ${rt.params.map((p) => `\`${p.name}\` (${p.in}, ${p.type}${p.required ? ', required' : ''})`).join('; ')}`
        );
      }
      if (rt.requestBodyExample) {
        sections.push('');
        sections.push('Request Body Example:');
        sections.push('```json');
        sections.push(rt.requestBodyExample);
        sections.push('```');
      }
      if (rt.responseExample) {
        sections.push('');
        sections.push('Backend Response Example:');
        sections.push('```json');
        sections.push(rt.responseExample);
        sections.push('```');
      }
      sections.push('');
    }

    sections.push('### Active Policy Pipeline & Format Conversions');
    sections.push('');
    for (const line of buildBackendAdaptationGuidance(api)) {
      sections.push(line);
    }
    sections.push('');

    if (api.policyFlows.length > 0) {
      sections.push('| Flow Name | Path Matcher | Phase | Policy | Status |');
      sections.push('| --- | --- | --- | --- | --- |');
      for (const fl of api.policyFlows) {
        if (fl.policies.length === 0) {
          sections.push(`| ${fl.name} | \`${fl.path}\` | — | _(no policies)_ | ${fl.enabled ? 'Enabled' : 'Disabled'} |`);
        } else {
          for (const pol of fl.policies) {
            const def = getPolicyPluginById(pol.pluginId);
            sections.push(
              `| ${fl.name} | \`${fl.path}\` | \`${pol.phase}\` | ${pol.name} (\`${def?.id || pol.pluginId}\`) | ${fl.enabled && pol.enabled ? 'Enabled' : 'Disabled'} |`
            );
          }
        }
      }
      sections.push('');
    }

    if (firstRoute) {
      sections.push('### Quick Client Request Example (cURL)');
      sections.push('```bash');
      const headerLine =
        primaryPlan?.securityType === 'KEY_LESS'
          ? ''
          : ` \\\n  -H "${authHeaderExample}"`;
      const bodyLine = firstRoute.requestBodyExample
        ? ` \\\n  -H "Content-Type: application/json" \\\n  -d '${firstRoute.requestBodyExample.replace(/\n\s*/g, ' ')}'`
        : '';
      sections.push(
        `curl -X ${firstRoute.method} "${gatewayHost}${firstRoute.gatewayPath}"${headerLine}${bodyLine}`
      );
      sections.push('```');
      sections.push('');
    }

    sections.push('### Backend Service Contract (For Backend Team / AI Coding Agent)');
    sections.push('');
    sections.push('When building or updating the backend service connected to this gateway, follow these rules:');
    sections.push(`1. **Listen on Configured Upstream Host/Port**: Ensure backend instances match \`${api.upstreamBaseUrl}\` (${api.upstreamNodes.map((n) => `\`${n.host}:${n.port}\``).join(', ')}).`);
    sections.push('2. **Expose Health Endpoint**: Provide a fast `GET /health` endpoint returning `HTTP 200 OK` so the gateway load balancer keeps instances in the active pool.');
    sections.push('3. **Trust Signed Gateway Identity Headers**: Gateway strips untrusted client headers (`X-Tenant-Id`, `X-Verified-Sub`) and re-injects verified claims signed with `X-Aegis-Internal-Sig`.');
    sections.push('4. **Keep `openapi.json` Updated**: Whenever you add or modify backend routes, export updated OpenAPI 3.x JSON and upload it in **APIs → Auto-Generate (OpenAPI / JSON)** so routes, Canvas flows, and Developer Docs stay synchronized.');
    sections.push('5. **Handle RFC 9457 Problem Details Errors**: All gateway rejections (`400`, `401`, `403`, `409` idempotency replay, `413` body limit, `429` rate limit, `503` kill-switch/circuit open) return `application/problem+json` with `{ type, title, status, detail, instance, trace_id }`.');
    sections.push('6. **Internal Probes & Metrics (`127.0.0.1:9090`)**: Monitor `/livez`, `/readyz`, `/config/version`, and Prometheus `/metrics` (route-template keyed to avoid cardinality explosion).');
    sections.push('');
  }

  sections.push('---');
  sections.push('');
  sections.push('## Host PostgreSQL & Host Redis Integration (External Host — Excluded from Compose)');
  sections.push('');
  sections.push(
    'Arahint Gateway runs FE (`:8130`) and BE (`:8131`) via `docker-compose.yml` while connecting directly to your existing **Host PostgreSQL** and **Host Redis** services via environment variables:'
  );
  sections.push(`- **PostgreSQL (Host)**: Stores tenants, API definitions, plans, SHA-256 API key hashes, and audit logs. Initialize once using \`gateway-rust/migrations/001_init_aegisgate.sql\`, \`002_p0_p1_production_baseline.sql\`, and \`003_mobile_app_attestation.sql\`.`);
  sections.push(`- **Redis (Host)**: Handles distributed per-minute rate-limit counters (\`${infra.redisKeyPrefix}:*\`), attestation nonces, and short-lived API key validation cache (\`aegis:apikey:*\`).`);
  sections.push('- **Docker-to-Host Bridge**: `docker-compose.yml` configures `extra_hosts: ["host.docker.internal:host-gateway"]` on `aegisgate-gateway` so `host.docker.internal` resolves directly to your host machine.');
  sections.push('');
  sections.push('## AI Agent & Deployment Environment Variables Template');
  sections.push('');
  sections.push('```env');
  sections.push('# Client / Backend Service Integration');
  sections.push(`GATEWAY_BASE_URL="${gatewayHost}"`);
  sections.push(`GATEWAY_TENANT_PREFIX="/t/${tenant.slug}"`);
  sections.push(`GATEWAY_API_CONTEXT_PATH="${service.contextPath}"`);
  sections.push('GATEWAY_CLIENT_KEY="REPLACE_WITH_SUBSCRIBED_API_KEY_OR_BEARER_TOKEN"');
  sections.push(`BACKEND_UPSTREAM_URL="${service.upstreamBaseUrl}"`);
  sections.push('');
  sections.push('# Gateway Container -> Existing Host PostgreSQL & Host Redis (server-side only)');
  sections.push(`DATABASE_URL="postgres://<DB_USER>:<DB_PASSWORD>@${infra.pgHost}:${infra.pgPort}/${infra.pgDatabase}?sslmode=${infra.pgSslMode}"`);
  sections.push(`PG_MAX_CONNECTIONS="${infra.pgMaxConnections}"`);
  sections.push(`REDIS_URL="redis://:<REDIS_PASSWORD>@${infra.redisHost}:${infra.redisPort}/${infra.redisDb}"`);
  sections.push(`REDIS_KEY_PREFIX="${infra.redisKeyPrefix}"`);
  sections.push('```');
  sections.push('');

  return sections.join('\n');
}

export function triggerMarkdownDownload(filename: string, markdownContent: string): void {
  const blob = new Blob([markdownContent], { type: 'text/markdown;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename.endsWith('.md') ? filename : `${filename}.md`;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  URL.revokeObjectURL(url);
}
