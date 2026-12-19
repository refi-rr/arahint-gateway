import { GatewayService, HttpMethod, MappedRoute } from '../types/gateway';
import { convertPayload } from './gatewayEngine';
import { buildRfc9457Problem, DEFAULT_PRODUCTION_POLICY } from './productionBaseline';

export type FlowScenario = 'success_200' | 'auth_401' | 'attest_403' | 'ratelimit_429';

export type FlowStageId =
  | 'client'
  | 'pqc_edge'
  | 'path_auth'
  | 'redis_ratelimit'
  | 'policy_converter'
  | 'lb_circuit'
  | 'upstream';

export type FlowStageStatus = 'pass' | 'blocked' | 'skipped';

export interface FlowStageNode {
  id: FlowStageId;
  stepNumber: number;
  label: string;
  sublabel: string;
  protocolTag: string;
  latencyMs: number;
  status: FlowStageStatus;
  headersSummary: string[];
  detail: string;
}

export interface RequestFlowSimulation {
  scenario: FlowScenario;
  apiName: string;
  routeId: string;
  method: HttpMethod;
  gatewayPath: string;
  upstreamUrl: string;
  statusCode: number;
  statusText: string;
  totalLatencyMs: number;
  blockedAtStageId: FlowStageId | null;
  traceId: string;
  stages: FlowStageNode[];
  requestPreview: {
    headers: Record<string, string>;
    body: string;
  };
  responsePreview: {
    contentType: string;
    headers: Record<string, string>;
    body: string;
  };
}

function getFallbackRoute(service: GatewayService): MappedRoute {
  return {
    id: 'rt_fallback',
    method: 'GET',
    upstreamPath: '/health',
    gatewayPath: `${service.contextPath.replace(/\/$/, '')}/health`,
    summary: 'Default service endpoint',
    tag: 'General',
    requiresAuth: service.oauthRequired,
    scopes: service.oauthRequired ? ['api:read'] : [],
    params: [],
    responseExample: JSON.stringify({ status: 'ok', service: service.slug }, null, 2),
  };
}

function resolveUpstreamNodeAddress(service: GatewayService): string {
  const healthyNode = service.upstreamNodes.find((n) => n.healthy) || service.upstreamNodes[0];
  if (healthyNode) {
    return `${healthyNode.host}:${healthyNode.port}`;
  }
  return service.upstreamBaseUrl.replace(/^https?:\/\//, '');
}

export function buildRequestFlowSimulation(
  service: GatewayService,
  routeIndex = 0,
  scenario: FlowScenario = 'success_200'
): RequestFlowSimulation {
  const route = service.routes[routeIndex] || service.routes[0] || getFallbackRoute(service);
  const prodPolicy = { ...DEFAULT_PRODUCTION_POLICY, ...(service.productionPolicy || {}) };
  const traceId = `tr_${service.slug.slice(0, 6).replace(/[^a-z0-9]/gi, '') || 'gw'}_9f42a`;
  const upstreamHost = resolveUpstreamNodeAddress(service);
  const fullUpstreamUrl = `${service.upstreamBaseUrl.replace(/\/$/, '')}${route.upstreamPath}`;

  const activePolicyCount = service.policyFlows.reduce(
    (sum, flow) => sum + flow.policies.filter((p) => p.enabled).length,
    0
  );
  const hasXmlConverter =
    service.converterMode === 'json_to_xml' ||
    service.policyFlows.some((fl) =>
      fl.policies.some((p) => p.enabled && p.pluginId === 'json-to-xml')
    );

  const authLabel = service.oauthRequired
    ? 'OAuth2 JWT (JWKS)'
    : service.plans[0]?.securityType === 'API_KEY'
      ? 'X-Api-Key Plan'
      : 'JWT / Plan Check';

  const requestHeaders: Record<string, string> = {
    Host: 'api-gateway.arahint.id',
    'Content-Type': 'application/json',
    Accept: hasXmlConverter ? 'application/xml' : 'application/json',
    'X-Request-Id': traceId,
  };
  if (scenario !== 'auth_401') {
    if (service.oauthRequired) {
      requestHeaders.Authorization = 'Bearer eyJhbGciOiJFUzI1NiIsImtpZCI6ImFlZ2lzLTIwMjYifQ...';
    } else {
      requestHeaders['X-Api-Key'] = `ag_live_${service.slug.slice(0, 8)}_9c8e1f`;
    }
  }
  const hasMobileAttest = prodPolicy.mobileAttestationMode !== 'off';
  if (scenario !== 'auth_401' && scenario !== 'attest_403' && hasMobileAttest) {
    requestHeaders['X-Play-Integrity-Token'] = 'eyJhbGciOiJBMjU2S1ciLCJlbmMiOiJBMjU2R0NNIn0...';
    requestHeaders['X-Android-Package'] = prodPolicy.androidPackageNames[0] || 'id.finpay.mobile';
  }
  if (prodPolicy.hmacSnapEnabled) {
    requestHeaders['X-TIMESTAMP'] = '2026-12-18T08:15:00+07:00';
    requestHeaders['X-SIGNATURE'] = 'hmac_sha512_8f9a...c41b';
  }

  const requestBody =
    route.requestBodyExample ||
    (route.method === 'GET' || route.method === 'DELETE'
      ? '// No request body for this HTTP method'
      : JSON.stringify({ requestId: traceId, service: service.slug }, null, 2));

  const stages: FlowStageNode[] = [
    {
      id: 'client',
      stepNumber: 1,
      label: 'Client App',
      sublabel: `${route.method} ${route.gatewayPath}`,
      protocolTag: 'HTTPS / HTTP2',
      latencyMs: 0.2,
      status: 'pass',
      headersSummary: [
        `${route.method} ${route.gatewayPath}`,
        scenario === 'auth_401'
          ? 'No valid credential attached'
          : scenario === 'attest_403'
            ? 'Unrecognized APK / missing Play Integrity token'
            : `Auth: ${authLabel}`,
      ],
      detail: `Consumer application initiates ${route.method} call to the auto-mapped OpenAPI route "${route.summary || route.upstreamPath}".`,
    },
    {
      id: 'pqc_edge',
      stepNumber: 2,
      label: 'PQC TLS Edge',
      sublabel: service.pqcCipherSuite.includes('1024') ? 'ML-KEM-1024' : 'X25519MLKEM768',
      protocolTag: 'Pingora TLS 1.3',
      latencyMs: 0.5,
      status: 'pass',
      headersSummary: [
        `Cipher: ${service.pqcCipherSuite}`,
        `Max Body: ${Math.round(prodPolicy.maxBodyBytes / 1024)} KB · Path Clean`,
      ],
      detail:
        'Cloudflare Pingora edge terminates quantum-resistant TLS 1.3 handshake, normalizes path traversal attempts, and validates framing.',
    },
    {
      id: 'path_auth',
      stepNumber: 3,
      label: 'Auth & Guard',
      sublabel: hasMobileAttest ? 'JWT + App Attest' : authLabel,
      protocolTag: hasMobileAttest
        ? 'JWKS + Attest'
        : prodPolicy.hmacSnapEnabled
          ? 'JWKS + HMAC'
          : 'JWKS / Key',
      latencyMs: 0.7,
      status: scenario === 'auth_401' || scenario === 'attest_403' ? 'blocked' : 'pass',
      headersSummary:
        scenario === 'auth_401'
          ? ['401 Unauthorized (RFC 9457)', 'Missing or revoked Bearer / API Key']
          : scenario === 'attest_403'
            ? [
                '403 App Attestation Required (RFC 9457)',
                'Google Play Integrity / Apple App Attest failed',
              ]
            : [
                `Verified: ${authLabel}${hasMobileAttest ? ' + Play Integrity / App Attest' : ''}`,
                'Injected: X-Tenant-Id & X-Aegis-Internal-Sig',
              ],
      detail:
        scenario === 'auth_401'
          ? 'Gateway rejects request immediately at the edge with RFC 9457 Problem Details before touching Host Redis or upstream backends.'
          : scenario === 'attest_403'
            ? 'Mobile App Attestation rejected a tampered APK, rooted emulator, or replayed iOS App Attest assertion with HTTP 403 before reaching Host Redis or backend services.'
            : 'Verifies token signature against cached JWKS keys, checks instant revocation list, validates Mobile App Attestation (Play Integrity / App Attest) when enabled, and signs internal identity.',
    },
    {
      id: 'redis_ratelimit',
      stepNumber: 4,
      label: 'Host Redis',
      sublabel: `${service.rateLimitRpm} rpm (${prodPolicy.redisFailMode === 'fail_closed' ? 'Closed' : 'Open'})`,
      protocolTag: 'Lua Quota',
      latencyMs: 0.9,
      status:
        scenario === 'auth_401' || scenario === 'attest_403'
          ? 'skipped'
          : scenario === 'ratelimit_429'
            ? 'blocked'
            : 'pass',
      headersSummary:
        scenario === 'ratelimit_429'
          ? [`Limit: ${service.rateLimitRpm}/min exceeded`, 'Retry-After: 42s · Status 429']
          : [
              `Bucket: ${prodPolicy.rateLimitKeyStrategy}`,
              `Remaining: ${Math.max(0, service.rateLimitRpm - 1)}/${service.rateLimitRpm}`,
            ],
      detail:
        scenario === 'ratelimit_429'
          ? `Atomic Lua script on Host Redis detects quota exhaustion (${service.rateLimitRpm} req/min) for key strategy "${prodPolicy.rateLimitKeyStrategy}" and short-circuits with 429.`
          : `Atomic Lua sliding-window counter on Host Redis validates NAT-safe bucket (${prodPolicy.rateLimitKeyStrategy}) with ${service.rateLimitRpm} RPM allowance.`,
    },
    {
      id: 'policy_converter',
      stepNumber: 5,
      label: 'Policy Canvas',
      sublabel: hasXmlConverter
        ? 'JSON → XML'
        : `${activePolicyCount} Policy · ${service.converterMode.replaceAll('_', ' ')}`,
      protocolTag: 'Converter',
      latencyMs: 0.6,
      status: scenario === 'success_200' ? 'pass' : 'skipped',
      headersSummary: [
        `Converter: ${hasXmlConverter ? 'JSON → XML' : service.converterMode}`,
        `UU PDP PII Scrub: ${prodPolicy.piiScrubbingEnabled ? 'ON' : 'OFF'}`,
      ],
      detail: `Executes ${activePolicyCount} enabled Policy Studio rule(s), applies ${service.converterMode.replaceAll('_', ' ')} transformation, and masks NIK/NPWP/tokens from telemetry logs.`,
    },
    {
      id: 'lb_circuit',
      stepNumber: 6,
      label: 'LB & Circuit',
      sublabel: `${service.loadBalancerAlgo.replaceAll('_', ' ')} · ${service.meshMtlsEnabled ? 'mTLS' : 'TLS'}`,
      protocolTag: 'CB Closed',
      latencyMs: 0.4,
      status: scenario === 'success_200' ? 'pass' : 'skipped',
      headersSummary: [
        `Node: ${upstreamHost}`,
        `Timeouts: ${prodPolicy.connectTimeoutMs}ms / ${prodPolicy.readTimeoutMs}ms`,
      ],
      detail: `Selects healthy backend node (${upstreamHost}) via ${service.loadBalancerAlgo.replaceAll('_', ' ')} with Circuit Breaker CLOSED (threshold ${prodPolicy.cbFailureThreshold} failures) and ${service.meshMtlsEnabled ? 'SPIFFE mTLS' : 'standard TLS'}.`,
    },
    {
      id: 'upstream',
      stepNumber: 7,
      label: 'Backend API',
      sublabel: upstreamHost,
      protocolTag: 'Origin',
      latencyMs: 14.2,
      status: scenario === 'success_200' ? 'pass' : 'skipped',
      headersSummary: [
        `Target: ${fullUpstreamUrl}`,
        `Status: ${route.method === 'POST' ? '201 Created' : '200 OK'}`,
      ],
      detail: `Origin backend processes ${route.method} ${route.upstreamPath} and streams response back through the gateway response phase to the client.`,
    },
  ];

  const executedStages = stages.filter((s) => s.status !== 'skipped');
  const totalLatencyMs = Number(
    executedStages.reduce((acc, s) => acc + s.latencyMs, 0).toFixed(1)
  );

  if (scenario === 'auth_401') {
    const problem = buildRfc9457Problem(
      401,
      'unauthorized',
      'Unauthorized',
      'Missing, expired, or revoked Bearer JWT / API Key credential.',
      route.gatewayPath,
      traceId
    );
    return {
      scenario,
      apiName: service.name,
      routeId: route.id,
      method: route.method,
      gatewayPath: route.gatewayPath,
      upstreamUrl: fullUpstreamUrl,
      statusCode: 401,
      statusText: 'Unauthorized',
      totalLatencyMs,
      blockedAtStageId: 'path_auth',
      traceId,
      stages,
      requestPreview: { headers: requestHeaders, body: requestBody },
      responsePreview: {
        contentType: 'application/problem+json',
        headers: {
          'Content-Type': 'application/problem+json',
          'WWW-Authenticate': 'Bearer realm="aegisgate"',
          'X-Request-Id': traceId,
          'X-Aegis-Crypto': service.pqcCipherSuite,
        },
        body: JSON.stringify(problem, null, 2),
      },
    };
  }

  if (scenario === 'attest_403') {
    const problem = buildRfc9457Problem(
      403,
      'mobile-attestation-failed',
      'App Attestation Required',
      'Google Play Integrity / Apple App Attest verification failed (unrecognized binary or invalid challenge nonce).',
      route.gatewayPath,
      traceId
    );
    return {
      scenario,
      apiName: service.name,
      routeId: route.id,
      method: route.method,
      gatewayPath: route.gatewayPath,
      upstreamUrl: fullUpstreamUrl,
      statusCode: 403,
      statusText: 'Forbidden',
      totalLatencyMs,
      blockedAtStageId: 'path_auth',
      traceId,
      stages,
      requestPreview: { headers: requestHeaders, body: requestBody },
      responsePreview: {
        contentType: 'application/problem+json',
        headers: {
          'Content-Type': 'application/problem+json',
          'X-Request-Id': traceId,
          'X-Aegis-Crypto': service.pqcCipherSuite,
        },
        body: JSON.stringify(problem, null, 2),
      },
    };
  }

  if (scenario === 'ratelimit_429') {
    const problem = buildRfc9457Problem(
      429,
      'rate-limit-exceeded',
      'Too Many Requests',
      `Rate limit of ${service.rateLimitRpm} requests/min exceeded on Host Redis sliding window.`,
      route.gatewayPath,
      traceId
    );
    return {
      scenario,
      apiName: service.name,
      routeId: route.id,
      method: route.method,
      gatewayPath: route.gatewayPath,
      upstreamUrl: fullUpstreamUrl,
      statusCode: 429,
      statusText: 'Too Many Requests',
      totalLatencyMs,
      blockedAtStageId: 'redis_ratelimit',
      traceId,
      stages,
      requestPreview: { headers: requestHeaders, body: requestBody },
      responsePreview: {
        contentType: 'application/problem+json',
        headers: {
          'Content-Type': 'application/problem+json',
          'Retry-After': '42',
          'X-RateLimit-Limit': String(service.rateLimitRpm),
          'X-RateLimit-Remaining': '0',
          'X-Request-Id': traceId,
          'X-Aegis-Crypto': service.pqcCipherSuite,
        },
        body: JSON.stringify(problem, null, 2),
      },
    };
  }

  const rawResponse = route.responseExample || JSON.stringify({ status: 'ok' }, null, 2);
  let finalResponseBody = rawResponse;
  let finalContentType = 'application/json; charset=utf-8';

  if (hasXmlConverter) {
    const converted = convertPayload(rawResponse, 'json_to_xml');
    if (converted.ok) {
      finalResponseBody = converted.output;
      finalContentType = converted.contentType;
    }
  } else if (service.converterMode === 'envelope_wrap') {
    const converted = convertPayload(rawResponse, 'envelope_wrap');
    if (converted.ok) {
      finalResponseBody = converted.output;
      finalContentType = converted.contentType;
    }
  }

  const okCode = route.method === 'POST' ? 201 : 200;
  const okText = okCode === 201 ? 'Created' : 'OK';

  return {
    scenario,
    apiName: service.name,
    routeId: route.id,
    method: route.method,
    gatewayPath: route.gatewayPath,
    upstreamUrl: fullUpstreamUrl,
    statusCode: okCode,
    statusText: okText,
    totalLatencyMs,
    blockedAtStageId: null,
    traceId,
    stages,
    requestPreview: { headers: requestHeaders, body: requestBody },
    responsePreview: {
      contentType: finalContentType,
      headers: {
        'Content-Type': finalContentType,
        'X-Request-Id': traceId,
        'X-Aegis-Crypto': service.pqcCipherSuite,
        'X-RateLimit-Limit': String(service.rateLimitRpm),
        'X-RateLimit-Remaining': String(Math.max(0, service.rateLimitRpm - 1)),
        'X-Aegis-Upstream': upstreamHost,
      },
      body: finalResponseBody,
    },
  };
}
