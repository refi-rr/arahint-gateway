import test from 'node:test';
import assert from 'node:assert/strict';
import { parseOpenApiJson, toSafeSlug } from './openapiParser';
import {
  computeDlqBackoffMs,
  convertPayload,
  evaluateCorsHeaders,
  evaluateRateLimit,
  executePolicyTransformation,
  generatePingoraYaml,
  resolveResponseTemplate,
  selectUpstreamNode,
} from './gatewayEngine';
import { GatewayService, Tenant, UpstreamNode } from '../types/gateway';

const SAMPLE_OPENAPI = JSON.stringify({
  openapi: '3.0.3',
  info: {
    title: 'Payments Core API',
    version: '2.1.0',
    description: 'High-throughput payment clearing service.',
  },
  servers: [{ url: 'https://payments.internal.finpay.id' }],
  components: {
    securitySchemes: {
      OAuth2: { type: 'oauth2' },
    },
  },
  paths: {
    '/v1/charges': {
      post: {
        summary: 'Create payment charge',
        tags: ['Charges'],
        security: [{ OAuth2: ['payments:write'] }],
        requestBody: {
          content: {
            'application/json': {
              example: { amount: 250000, currency: 'IDR' },
            },
          },
        },
        responses: {
          '201': {
            description: 'Created',
            content: {
              'application/json': {
                example: { id: 'chg_01', status: 'settled' },
              },
            },
          },
        },
      },
    },
    '/v1/charges/{chargeId}': {
      get: {
        summary: 'Retrieve charge details',
        tags: ['Charges'],
        parameters: [
          {
            name: 'chargeId',
            in: 'path',
            required: true,
            schema: { type: 'string', example: 'chg_01' },
          },
        ],
        responses: {
          '200': { description: 'OK' },
        },
      },
    },
  },
});

test('parseOpenApiJson auto-maps paths, server, auth scopes, and gateway prefixes', () => {
  const result = parseOpenApiJson(SAMPLE_OPENAPI, 'nusantara-finpay');
  assert.equal(result.ok, true);
  if (!result.ok) return;

  assert.equal(result.data.name, 'Payments Core API');
  assert.equal(result.data.slug, 'payments-core-api');
  assert.equal(result.data.upstreamBaseUrl, 'https://payments.internal.finpay.id');
  assert.equal(result.data.oauthDetected, true);
  assert.equal(result.data.routes.length, 2);
  assert.equal(result.data.routes[0].method, 'POST');
  assert.equal(result.data.routes[0].gatewayPath, '/t/nusantara-finpay/payments-core-api/v1/charges');
  assert.deepEqual(result.data.routes[0].scopes, ['payments:write']);
  assert.equal(result.data.routes[1].params[0].name, 'chargeId');
});

test('parseOpenApiJson rejects malformed JSON and missing openapi version', () => {
  const badJson = parseOpenApiJson('{ broken json', 'acme');
  assert.equal(badJson.ok, false);

  const missingVersion = parseOpenApiJson(JSON.stringify({ info: { title: 'Test' }, paths: {} }), 'acme');
  assert.equal(missingVersion.ok, false);
});

test('toSafeSlug produces URL-safe lowercase identifiers', () => {
  assert.equal(toSafeSlug('FinPay Core API v2!'), 'finpay-core-api-v2');
});

test('convertPayload converts JSON to XML and XML back to JSON cleanly', () => {
  const jsonInput = JSON.stringify({ transactionId: 'tx_99', amount: 15000, verified: true });
  const xmlRes = convertPayload(jsonInput, 'json_to_xml');
  assert.equal(xmlRes.ok, true);
  assert.equal(xmlRes.contentType, 'application/xml; charset=utf-8');
  assert.match(xmlRes.output, /<AegisEnvelope>/);
  assert.match(xmlRes.output, /<transactionId>tx_99<\/transactionId>/);

  const roundTrip = convertPayload(xmlRes.output, 'xml_to_json');
  assert.equal(roundTrip.ok, true);
  const parsed = JSON.parse(roundTrip.output) as {
    AegisEnvelope: { transactionId: string; amount: number; verified: boolean };
  };
  assert.equal(parsed.AegisEnvelope.transactionId, 'tx_99');
  assert.equal(parsed.AegisEnvelope.amount, 15000);
  assert.equal(parsed.AegisEnvelope.verified, true);
});

test('selectUpstreamNode respects health status and load balancing algorithms', () => {
  const nodes: UpstreamNode[] = [
    { id: 'n1', host: '10.0.1.10', port: 8080, weight: 1, activeConnections: 45, healthy: true, region: 'ap-southeast-1', spiffeId: 'spiffe://aegisgate.mesh/n1' },
    { id: 'n2', host: '10.0.1.11', port: 8080, weight: 3, activeConnections: 12, healthy: true, region: 'ap-southeast-1', spiffeId: 'spiffe://aegisgate.mesh/n2' },
    { id: 'n3', host: '10.0.1.12', port: 8080, weight: 5, activeConnections: 1, healthy: false, region: 'ap-southeast-1', spiffeId: 'spiffe://aegisgate.mesh/n3' },
  ];

  const leastConn = selectUpstreamNode(nodes, 'least_conn', 0);
  assert.equal(leastConn?.id, 'n2');

  const rr0 = selectUpstreamNode(nodes, 'round_robin', 0);
  const rr1 = selectUpstreamNode(nodes, 'round_robin', 1);
  assert.equal(rr0?.id, 'n1');
  assert.equal(rr1?.id, 'n2');

  const ketamaA = selectUpstreamNode(nodes, 'ketama_hash', 0, 'tenant-42-session');
  const ketamaB = selectUpstreamNode(nodes, 'ketama_hash', 5, 'tenant-42-session');
  assert.equal(ketamaA?.id, ketamaB?.id);
});

test('evaluateRateLimit enforces sliding window cap and returns 429 metadata', () => {
  const now = 1_700_000_000_000;
  let state: Record<string, number[]> = {};

  const r1 = evaluateRateLimit(state, 'tenant:svc', 2, now);
  assert.equal(r1.allowed, true);
  assert.equal(r1.remaining, 1);
  state = r1.nextState;

  const r2 = evaluateRateLimit(state, 'tenant:svc', 2, now + 500);
  assert.equal(r2.allowed, true);
  assert.equal(r2.remaining, 0);
  state = r2.nextState;

  const r3 = evaluateRateLimit(state, 'tenant:svc', 2, now + 1000);
  assert.equal(r3.allowed, false);
  assert.equal(r3.remaining, 0);
  assert.ok(r3.retryAfterSec >= 59);
});

test('evaluateCorsHeaders blocks wildcard when allowCredentials is true and allows exact origin', () => {
  const strictCors = {
    enabled: true,
    allowOrigin: 'https://portal.finpay.id, https://app.finpay.id',
    allowMethods: ['GET', 'POST'] as ('GET' | 'POST')[],
    allowHeaders: 'Authorization, Content-Type',
    allowCredentials: true,
    maxAgeSeconds: 3600,
  };
  const okHeaders = evaluateCorsHeaders(strictCors, 'https://portal.finpay.id');
  assert.equal(okHeaders['Access-Control-Allow-Origin'], 'https://portal.finpay.id');
  assert.equal(okHeaders['Access-Control-Allow-Credentials'], 'true');

  const blocked = evaluateCorsHeaders(strictCors, 'https://evil.example');
  assert.deepEqual(blocked, {});
});

test('computeDlqBackoffMs doubles exponentially and resolveResponseTemplate matches custom key', () => {
  assert.equal(computeDlqBackoffMs(500, 1), 500);
  assert.equal(computeDlqBackoffMs(500, 3), 2000);

  const resolved = resolveResponseTemplate(
    [
      {
        id: 'tpl_1',
        key: 'RATE_LIMIT_EXCEEDED',
        statusCode: 429,
        contentType: 'application/json',
        body: '{"code":"QUOTA_HIT"}',
      },
    ],
    'RATE_LIMIT_EXCEEDED',
    429,
    '{}'
  );
  assert.equal(resolved.body, '{"code":"QUOTA_HIT"}');
});

test('generatePingoraYaml exports PQC TLS, entrypoints, DLQ, sharding tags, and active routes', () => {
  const tenants: Tenant[] = [
    {
      id: 't1',
      name: 'FinPay',
      slug: 'finpay',
      ownerUid: 'u1',
      plan: 'enterprise',
      status: 'active',
      pqcProfile: 'hybrid_x25519_mlkem768',
      rateLimitRpm: 1200,
      createdAtIso: '2026-12-01T00:00:00Z',
    },
  ];
  const services: GatewayService[] = [
    {
      id: 's1',
      tenantId: 't1',
      ownerUid: 'u1',
      environment: 'prod',
      name: 'Ledger',
      slug: 'ledger',
      version: '1.0.0',
      description: 'Core ledger',
      upstreamBaseUrl: 'https://ledger.internal',
      contextPath: '/t/finpay/ledger',
      virtualHostMode: false,
      virtualHosts: [],
      visibility: 'PUBLIC',
      lifecycleState: 'PUBLISHED',
      status: 'active',
      loadBalancerAlgo: 'least_conn',
      rateLimitRpm: 600,
      rateLimitBurst: 100,
      converterMode: 'passthrough',
      meshMtlsEnabled: true,
      oauthRequired: true,
      pqcCipherSuite: 'X25519MLKEM768',
      canaryWeightPercent: 10,
      shardingTags: ['ap-southeast-1', 'pqc-edge'],
      entrypoints: [
        { id: 'e1', name: 'SSE', mode: 'Sub', installed: true, enabled: true, qos: 'AUTO' },
        { id: 'e2', name: 'Websocket', mode: 'Pub/Sub', installed: true, enabled: true, qos: 'AT_LEAST_ONCE' },
      ],
      subscriptionEntrypoints: [
        { id: 's1', type: 'Webhook', installed: true, enabled: true, callbackHeader: 'X-Aegis-Signature' },
      ],
      deadLetter: {
        enabled: true,
        targetEndpoint: 'kafka://dlq.aegisgate.internal/finpay-events',
        maxRetries: 5,
        backoffMs: 1000,
        preserveHeaders: true,
      },
      cors: {
        enabled: true,
        allowOrigin: 'https://portal.finpay.id',
        allowMethods: ['GET', 'POST'],
        allowHeaders: 'Authorization, Content-Type',
        allowCredentials: true,
        maxAgeSeconds: 3600,
      },
      responseTemplates: [],
      plans: [],
      members: [],
      pathMappings: ['/v1/ledger'],
      alerts: [],
      policyFlow: [],
      flowExecutionMode: 'DEFAULT',
      policyFlows: [
        {
          id: 'fl_1',
          name: 'Default Pipeline',
          scope: 'COMMON',
          enabled: true,
          pathOperator: 'STARTS_WITH',
          path: '/',
          methods: ['POST'],
          operations: ['PUBLISH'],
          condition: '',
          policies: [
            {
              id: 'p1',
              pluginId: 'json-to-xml',
              name: 'JSON to XML',
              category: 'Transformation',
              phase: 'RESPONSE',
              enabled: true,
              description: 'Convert JSON response to XML',
              condition: '',
              config: { rootElement: 'LedgerXml', encoding: 'UTF-8' },
            },
          ],
        },
      ],
      apiResources: [],
      apiProperties: [],
      upstreamNodes: [],
      routes: [],
      createdAtIso: '2026-12-01T00:00:00Z',
    },
  ];

  const yaml = generatePingoraYaml(tenants, services);
  assert.match(yaml, /X25519MLKEM768/);
  assert.match(yaml, /context_path: "\/t\/finpay\/ledger"/);
  assert.match(yaml, /entrypoints: \["sse:Sub", "websocket:Pub\/Sub"\]/);
  assert.match(yaml, /dead_letter_target: "kafka:\/\/dlq\.aegisgate\.internal\/finpay-events"/);
  assert.match(yaml, /spiffe:\/\/aegisgate\.mesh\/ns\/finpay\/sa\/ledger/);
  assert.match(yaml, /plugins: \["response:json-to-xml"\]/);
});

test('executePolicyTransformation runs JOLT shift/default, JSON-to-XML, Assign Content, and Transform Headers', () => {
  const joltRes = executePolicyTransformation(
    'json-to-json',
    JSON.stringify({ transactionId: 'trx_1', amount: 50000 }),
    {
      joltSpec: JSON.stringify([
        { operation: 'shift', spec: { transactionId: 'payment.id', amount: 'payment.total' } },
        { operation: 'default', spec: { quantumSafe: true } },
      ]),
    }
  );
  assert.equal(joltRes.ok, true);
  const parsedJolt = JSON.parse(joltRes.output) as {
    payment: { id: string; total: number };
    quantumSafe: boolean;
  };
  assert.equal(parsedJolt.payment.id, 'trx_1');
  assert.equal(parsedJolt.payment.total, 50000);
  assert.equal(parsedJolt.quantumSafe, true);

  const xmlRes = executePolicyTransformation(
    'json-to-xml',
    JSON.stringify({ status: 'OK' }),
    { rootElement: 'ClearingEnvelope', encoding: 'UTF-8' }
  );
  assert.equal(xmlRes.ok, true);
  assert.match(xmlRes.output, /<ClearingEnvelope>/);

  const headerRes = executePolicyTransformation(
    'transform-headers',
    JSON.stringify({ Server: 'nginx', 'Content-Type': 'application/json' }),
    { addHeaders: 'X-PQC=MLKEM768', removeHeaders: 'Server' }
  );
  assert.equal(headerRes.ok, true);
  const parsedHeaders = JSON.parse(headerRes.output) as Record<string, string>;
  assert.equal(parsedHeaders['X-PQC'], 'MLKEM768');
  assert.equal('Server' in parsedHeaders, false);
});

test('generateFlowsFromOpenApi and parseManualCanvasJson auto-generate functional Policy Studio canvases', async () => {
  const { generateFlowsFromOpenApi, MANUAL_CANVAS_PRESETS, parseManualCanvasJson, simulateFlowExecution } =
    await import('./canvasGenerator');

  const parsed = parseOpenApiJson(SAMPLE_OPENAPI, 'nusantara-finpay');
  assert.equal(parsed.ok, true);
  if (!parsed.ok) return;

  const autoFlows = generateFlowsFromOpenApi(parsed.data, 600, 'json_to_xml', 'plan_oauth');
  assert.ok(autoFlows.length >= 3);
  assert.equal(autoFlows[0].scope, 'COMMON');
  assert.ok(autoFlows[0].policies.some((p) => p.pluginId === 'json-to-xml'));

  // Test flow simulation: without key -> 401 blocked; with key -> 200 + XML transformed output!
  const blocked = simulateFlowExecution(
    autoFlows[0],
    ['REQUEST', 'RESPONSE'],
    JSON.stringify({ amount: 12000, currency: 'IDR' }),
    false
  );
  assert.equal(blocked.overallStatus, 401);
  assert.equal(blocked.steps[0].status, 'BLOCKED');

  const allowed = simulateFlowExecution(
    autoFlows[0],
    ['REQUEST', 'RESPONSE'],
    JSON.stringify({ amount: 12000, currency: 'IDR' }),
    true
  );
  assert.equal(allowed.overallStatus, 200);
  assert.equal(allowed.finalContentType, 'application/xml');
  assert.match(allowed.finalPayload, /<AegisPayload>/);

  // Test Manual JSON sample preset -> full GatewayService + Canvas flows
  const sampleTenant: Tenant = {
    id: 'ten_1',
    name: 'Nusantara FinPay',
    slug: 'nusantara-finpay',
    ownerUid: 'u1',
    plan: 'enterprise',
    status: 'active',
    pqcProfile: 'hybrid_x25519_mlkem768',
    rateLimitRpm: 1200,
    createdAtIso: '2026-12-01T00:00:00Z',
  };
  const manualRes = parseManualCanvasJson(MANUAL_CANVAS_PRESETS[0].json, sampleTenant, 'prod');
  assert.equal(manualRes.ok, true);
  if (!manualRes.ok) return;
  assert.equal(manualRes.service.name, 'BI-FAST Settlement Bridge');
  assert.equal(manualRes.service.policyFlows.length, 1);
  assert.ok(manualRes.service.policyFlows[0].policies.some((p) => p.pluginId === 'json-to-xml'));
});

test('generateIntegrationMarkdown builds complete AI agent and backend integration .md guide', async () => {
  const { MANUAL_CANVAS_PRESETS, parseManualCanvasJson } = await import('./canvasGenerator');
  const { generateIntegrationMarkdown } = await import('./integrationMarkdownGenerator');

  const sampleTenant: Tenant = {
    id: 'ten_1',
    name: 'Nusantara FinPay',
    slug: 'nusantara-finpay',
    ownerUid: 'u1',
    plan: 'enterprise',
    status: 'active',
    pqcProfile: 'hybrid_x25519_mlkem768',
    rateLimitRpm: 1200,
    createdAtIso: '2026-12-01T00:00:00Z',
  };

  const manualRes = parseManualCanvasJson(MANUAL_CANVAS_PRESETS[0].json, sampleTenant, 'prod');
  assert.equal(manualRes.ok, true);
  if (!manualRes.ok) return;

  const md = generateIntegrationMarkdown(manualRes.service, sampleTenant);
  assert.match(md, /# Arahint Gateway Integration Guide — BI-FAST Settlement Bridge/);
  assert.match(md, /### Access Plans & Authentication/);
  assert.match(md, /X-Api-Key: <CLIENT_API_KEY>/);
  assert.match(md, /### Active Policy Pipeline & Format Conversions/);
  assert.match(md, /Response Format Conversion \(JSON → XML\)/);
  assert.match(md, /### Backend Service Contract \(For Backend Team \/ AI Coding Agent\)/);
  assert.match(md, /GATEWAY_BASE_URL=/);
});

test('Host PostgreSQL & Host Redis config integrates into YAML, standalone docker run (no compose), and .md guide', async () => {
  const { generateHostDockerRunScript } = await import('./gatewayEngine');
  const { MANUAL_CANVAS_PRESETS, parseManualCanvasJson } = await import('./canvasGenerator');
  const { generateIntegrationMarkdown } = await import('./integrationMarkdownGenerator');

  const customInfra = {
    pgHost: '172.17.0.1',
    pgPort: 5433,
    pgDatabase: 'aegis_prod',
    pgSslMode: 'require' as const,
    pgMaxConnections: 30,
    redisHost: '172.17.0.1',
    redisPort: 6380,
    redisDb: 2,
    redisKeyPrefix: 'gw:prod:rl',
  };

  const sampleTenant: Tenant = {
    id: 'ten_1',
    name: 'Nusantara FinPay',
    slug: 'nusantara-finpay',
    ownerUid: 'u1',
    plan: 'enterprise',
    status: 'active',
    pqcProfile: 'hybrid_x25519_mlkem768',
    rateLimitRpm: 1200,
    createdAtIso: '2026-12-01T00:00:00Z',
  };

  const manualRes = parseManualCanvasJson(MANUAL_CANVAS_PRESETS[0].json, sampleTenant, 'prod');
  assert.equal(manualRes.ok, true);
  if (!manualRes.ok) return;

  const yaml = generatePingoraYaml([sampleTenant], [manualRes.service], customInfra);
  assert.match(yaml, /mode: "external_host"/);
  assert.match(yaml, /host: "172\.17\.0\.1"/);
  assert.match(yaml, /port: 5433/);
  assert.match(yaml, /database: "aegis_prod"/);
  assert.match(yaml, /ssl_mode: "require"/);
  assert.match(yaml, /port: 6380/);
  assert.match(yaml, /key_prefix: "gw:prod:rl"/);
  assert.match(yaml, /url_env: "DATABASE_URL"/);
  assert.match(yaml, /url_env: "REDIS_URL"/);

  const { generateHostDockerComposeYaml } = await import('./gatewayEngine');
  const composeYaml = generateHostDockerComposeYaml(customInfra);
  assert.match(composeYaml, /aegisgate-gateway:/);
  assert.match(composeYaml, /aegisgate-fe:/);
  assert.match(composeYaml, /"8131:8131"/);
  assert.match(composeYaml, /"8130:8130"/);
  assert.match(composeYaml, /host\.docker\.internal:host-gateway/);
  assert.match(composeYaml, /172\.17\.0\.1:5433\/aegis_prod\?sslmode=require/);
  assert.match(composeYaml, /172\.17\.0\.1:6380\/2/);
  assert.doesNotMatch(composeYaml, /^\s{2}(postgres|postgresql|redis):/m);

  const runScript = generateHostDockerRunScript(customInfra);
  assert.match(runScript, /--add-host=host\.docker\.internal:host-gateway/);
  assert.match(runScript, /-p 8131:8131/);
  assert.match(runScript, /-p 8130:8130/);
  assert.match(runScript, /172\.17\.0\.1:5433\/aegis_prod\?sslmode=require/);
  assert.match(runScript, /172\.17\.0\.1:6380\/2/);

  const md = generateIntegrationMarkdown(manualRes.service, sampleTenant, { hostInfra: customInfra });
  assert.match(md, /Host PostgreSQL \| `172\.17\.0\.1:5433\/aegis_prod`/);
  assert.match(md, /Host Redis \| `172\.17\.0\.1:6380\/2`/);
  assert.match(md, /DATABASE_URL=/);
  assert.match(md, /REDIS_URL=/);
});

test('P0/P1 hardening: path normalization, UU PDP PII scrubbing, NAT-safe rate limit, fail-closed RFC 9457 & safe retry guard', async () => {
  const {
    DEFAULT_PRODUCTION_POLICY,
    buildRateLimitBucketKey,
    evaluateRedisOutageDecision,
    isMethodRetrySafe,
    normalizeGatewayPath,
    scrubPiiText,
  } = await import('./productionBaseline');

  // Path normalization & anti-bypass
  const clean = normalizeGatewayPath('/t/finpay//qris/./v2/payments/');
  assert.equal(clean.ok, true);
  if (clean.ok) assert.equal(clean.path, '/t/finpay/qris/v2/payments');
  assert.equal(normalizeGatewayPath('/t/finpay/../admin').ok, false);
  assert.equal(normalizeGatewayPath('/t/finpay/%2e%2e/secret').ok, false);

  // UU PDP PII scrubbing
  const scrubbed = scrubPiiText(
    'Authorization: Bearer eyJabc.def.ghi | NIK 3174051208910004 | NPWP 01.234.567.8-012.000'
  );
  assert.match(scrubbed, /Bearer \[REDACTED\]/);
  assert.match(scrubbed, /\[REDACTED_NIK\]/);
  assert.match(scrubbed, /\[REDACTED_NPWP\]/);
  assert.doesNotMatch(scrubbed, /3174051208910004/);

  // NAT-safe rate limit bucket key differentiates users behind same office NAT IP
  const keyA = buildRateLimitBucketKey('jwt_sub_tenant', {
    tenantSlug: 'finpay',
    serviceSlug: 'qris',
    jwtSub: 'usr_101',
    clientIp: '203.0.113.5',
  });
  const keyB = buildRateLimitBucketKey('jwt_sub_tenant', {
    tenantSlug: 'finpay',
    serviceSlug: 'qris',
    jwtSub: 'usr_102',
    clientIp: '203.0.113.5',
  });
  assert.notEqual(keyA, keyB);

  // Redis outage fail-open vs fail-closed RFC 9457
  assert.equal(
    evaluateRedisOutageDecision(DEFAULT_PRODUCTION_POLICY, '/v2/pay', 'tr-1').action,
    'LOCAL_FALLBACK'
  );
  const closed = evaluateRedisOutageDecision(
    { ...DEFAULT_PRODUCTION_POLICY, redisFailMode: 'fail_closed' },
    '/v2/pay',
    'tr-2'
  );
  assert.equal(closed.action, 'REJECT_503');
  if (closed.action === 'REJECT_503') {
    assert.equal(closed.problem.status, 503);
    assert.equal(closed.problem.trace_id, 'tr-2');
  }

  // Safe retry guard
  assert.equal(isMethodRetrySafe('GET', false), true);
  assert.equal(isMethodRetrySafe('POST', false), false);
  assert.equal(isMethodRetrySafe('POST', true), true);
});

test('P1 Day-2 Ops: Dry-Run Diff and Maker-Checker Four-Eyes approval enforce different reviewer', async () => {
  const {
    DEFAULT_PRODUCTION_POLICY,
    canApproveRevision,
    computePolicyDryRunDiff,
    computeSimpleChecksum,
  } = await import('./productionBaseline');

  const proposed = {
    ...DEFAULT_PRODUCTION_POLICY,
    redisFailMode: 'fail_closed' as const,
    hmacSnapEnabled: true,
    oasValidationMode: 'enforce' as const,
  };
  const diffs = computePolicyDryRunDiff(DEFAULT_PRODUCTION_POLICY, proposed);
  assert.equal(diffs.length, 3);
  assert.ok(diffs.some((d) => d.includes('redisFailMode')));
  assert.ok(diffs.some((d) => d.includes('hmacSnapEnabled')));

  const revision = {
    id: 'rev_1',
    revisionNumber: 1,
    checksum: computeSimpleChecksum(JSON.stringify(proposed)),
    diffSummary: diffs.join('; '),
    createdBy: 'maker@aegisgate.io',
    status: 'PENDING_APPROVAL' as const,
    createdAt: '2026-12-17 23:00:00',
    snapshotPolicy: proposed,
  };

  // Maker cannot self-approve
  const selfCheck = canApproveRevision(revision, 'maker@aegisgate.io');
  assert.equal(selfCheck.allowed, false);

  // Different checker can approve
  const peerCheck = canApproveRevision(revision, 'checker@aegisgate.io');
  assert.equal(peerCheck.allowed, true);
});

test('buildRequestFlowSimulation simulates 200 OK, 401 Auth Denied, and 429 Rate Limit OpenAPI packet flows', async () => {
  const { MANUAL_CANVAS_PRESETS, parseManualCanvasJson } = await import('./canvasGenerator');
  const { buildRequestFlowSimulation } = await import('./requestFlowSimulator');

  const sampleTenant: Tenant = {
    id: 'ten_1',
    name: 'Nusantara FinPay',
    slug: 'nusantara-finpay',
    ownerUid: 'u1',
    plan: 'enterprise',
    status: 'active',
    pqcProfile: 'hybrid_x25519_mlkem768',
    rateLimitRpm: 1200,
    createdAtIso: '2026-12-01T00:00:00Z',
  };

  const manualRes = parseManualCanvasJson(MANUAL_CANVAS_PRESETS[0].json, sampleTenant, 'prod');
  assert.equal(manualRes.ok, true);
  if (!manualRes.ok) return;

  // 200 / 201 OK: all 7 stages pass and JSON->XML converter transforms response
  const okSim = buildRequestFlowSimulation(manualRes.service, 0, 'success_200');
  assert.equal(okSim.blockedAtStageId, null);
  assert.equal(okSim.stages.length, 7);
  assert.ok(okSim.stages.every((s) => s.status === 'pass'));
  assert.match(okSim.responsePreview.contentType, /application\/xml/);
  assert.match(okSim.responsePreview.body, /<AegisEnvelope>/);

  // 401 Auth Denied: stops at path_auth and skips downstream/upstream
  const authSim = buildRequestFlowSimulation(manualRes.service, 0, 'auth_401');
  assert.equal(authSim.statusCode, 401);
  assert.equal(authSim.blockedAtStageId, 'path_auth');
  assert.equal(authSim.stages.find((s) => s.id === 'path_auth')?.status, 'blocked');
  assert.equal(authSim.stages.find((s) => s.id === 'upstream')?.status, 'skipped');
  assert.equal(authSim.responsePreview.contentType, 'application/problem+json');

  // 429 Rate Limit: stops at Host Redis stage with Retry-After header
  const rlSim = buildRequestFlowSimulation(manualRes.service, 0, 'ratelimit_429');
  assert.equal(rlSim.statusCode, 429);
  assert.equal(rlSim.blockedAtStageId, 'redis_ratelimit');
  assert.equal(rlSim.stages.find((s) => s.id === 'redis_ratelimit')?.status, 'blocked');
  assert.equal(rlSim.stages.find((s) => s.id === 'upstream')?.status, 'skipped');
  assert.equal(rlSim.responsePreview.headers['Retry-After'], '42');

  // 403 App Attest Denied: stops at Auth & Guard stage with RFC 9457 403
  const attestSim = buildRequestFlowSimulation(manualRes.service, 0, 'attest_403');
  assert.equal(attestSim.statusCode, 403);
  assert.equal(attestSim.blockedAtStageId, 'path_auth');
  assert.equal(attestSim.responsePreview.contentType, 'application/problem+json');
});

test('Mobile App Attestation enforces Google Play Integrity (Android) and Apple App Attest (iOS) with shadow/enforce modes', async () => {
  const { DEFAULT_PRODUCTION_POLICY, evaluateMobileAttestation } = await import('./productionBaseline');

  const enforcedPolicy = {
    ...DEFAULT_PRODUCTION_POLICY,
    mobileAttestationMode: 'enforce' as const,
    androidPackageNames: ['id.finpay.mobile'],
    androidCertSha256Digests: ['AA:BB:CC'],
    androidRequireStrongIntegrity: true,
    iosTeamId: '9A8B7C6D5E',
    iosBundleIds: ['id.finpay.mobile.ios'],
  };

  // Valid Android Play Store binary + hardware strong integrity
  const androidOk = evaluateMobileAttestation(
    enforcedPolicy,
    {
      platform: 'android',
      packageName: 'id.finpay.mobile',
      appRecognitionVerdict: 'PLAY_RECOGNIZED',
      certSha256Digest: 'AA:BB:CC',
      deviceVerdicts: ['MEETS_DEVICE_INTEGRITY', 'MEETS_STRONG_INTEGRITY'],
      nonceValid: true,
    },
    '/t/finpay/qris/v2/pay',
    'tr_a1'
  );
  assert.equal(androidOk.action, 'ALLOWED');

  // Tampered / sideloaded APK -> 403 RFC 9457
  const tampered = evaluateMobileAttestation(
    enforcedPolicy,
    {
      platform: 'android',
      packageName: 'id.finpay.mobile',
      appRecognitionVerdict: 'UNRECOGNIZED_VERSION',
      certSha256Digest: 'AA:BB:CC',
      deviceVerdicts: ['MEETS_STRONG_INTEGRITY'],
      nonceValid: true,
    },
    '/t/finpay/qris/v2/pay',
    'tr_a2'
  );
  assert.equal(tampered.action, 'REJECT_403');
  if (tampered.action === 'REJECT_403') {
    assert.equal(tampered.problem.status, 403);
    assert.match(tampered.problem.type, /mobile-attestation-failed/);
  }

  // Rooted device missing MEETS_STRONG_INTEGRITY -> 403
  const rooted = evaluateMobileAttestation(
    enforcedPolicy,
    {
      platform: 'android',
      packageName: 'id.finpay.mobile',
      appRecognitionVerdict: 'PLAY_RECOGNIZED',
      certSha256Digest: 'AA:BB:CC',
      deviceVerdicts: ['MEETS_BASIC_INTEGRITY'],
      nonceValid: true,
    },
    '/t/finpay/qris/v2/pay',
    'tr_a3'
  );
  assert.equal(rooted.action, 'REJECT_403');

  // Valid iOS Apple App Attest with monotonic counter
  const iosOk = evaluateMobileAttestation(
    enforcedPolicy,
    {
      platform: 'ios',
      teamId: '9A8B7C6D5E',
      bundleId: 'id.finpay.mobile.ios',
      keyId: 'key_ios_12345678',
      assertionValid: true,
      nonceValid: true,
      previousCounter: 10,
      currentCounter: 11,
    },
    '/t/finpay/qris/v2/pay',
    'tr_i1'
  );
  assert.equal(iosOk.action, 'ALLOWED');

  // Replayed iOS sign counter -> 403
  const iosReplay = evaluateMobileAttestation(
    enforcedPolicy,
    {
      platform: 'ios',
      teamId: '9A8B7C6D5E',
      bundleId: 'id.finpay.mobile.ios',
      keyId: 'key_ios_12345678',
      assertionValid: true,
      nonceValid: true,
      previousCounter: 11,
      currentCounter: 11,
    },
    '/t/finpay/qris/v2/pay',
    'tr_i2'
  );
  assert.equal(iosReplay.action, 'REJECT_403');

  // Shadow mode logs warning instead of blocking
  const shadow = evaluateMobileAttestation(
    { ...enforcedPolicy, mobileAttestationMode: 'shadow' },
    {
      platform: 'android',
      packageName: 'id.finpay.mobile',
      appRecognitionVerdict: 'UNRECOGNIZED_VERSION',
      certSha256Digest: 'BAD',
      deviceVerdicts: [],
      nonceValid: true,
    },
    '/t/finpay/qris/v2/pay',
    'tr_s1'
  );
  assert.equal(shadow.action, 'SHADOW_LOGGED');
});



