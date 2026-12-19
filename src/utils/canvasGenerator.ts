import { createDefaultGraviteeApiFields } from '../data/seedData';
import { getPolicyPluginById } from '../data/policyCatalog';
import {
  ConverterMode,
  EnvironmentId,
  FlowPolicyInstance,
  GatewayService,
  HttpMethod,
  LoadBalancerAlgo,
  MappedRoute,
  PolicyPhase,
  PolicyStudioFlow,
  Tenant,
} from '../types/gateway';
import { ParsedOpenApiResult, toSafeSlug } from './openapiParser';
import { executePolicyTransformation } from './gatewayEngine';

export interface ManualCanvasPreset {
  id: string;
  label: string;
  description: string;
  json: string;
}

export const MANUAL_CANVAS_PRESETS: ManualCanvasPreset[] = [
  {
    id: 'preset_payment_xml',
    label: 'Payment REST + JSON-to-XML + OAuth2',
    description: 'Auto-generates OAuth2 + Rate Limit on Request and JSON-to-XML + Header Transform on Response.',
    json: JSON.stringify(
      {
        apiName: 'BI-FAST Settlement Bridge',
        version: '2.4.0',
        upstreamBaseUrl: 'https://bifast-core.internal:8443',
        contextPath: '/v2/bifast',
        securityPlan: 'API_KEY',
        rateLimitRpm: 800,
        loadBalancer: 'least_conn',
        flows: [
          {
            name: 'Settlement ISO-20022 Converter',
            path: '/v2/bifast/transfers',
            methods: ['POST', 'GET'],
            requestPolicies: [
              { pluginId: 'oauth2', config: { requiredScopes: 'bifast:transfer' } },
              { pluginId: 'rate-limit', config: { limit: 800, periodTime: 1, periodTimeUnit: 'MINUTES' } },
              { pluginId: 'json-threat-protection', config: { maxDepth: 10 } },
            ],
            responsePolicies: [
              { pluginId: 'json-to-xml', config: { rootElement: 'BifastSettlement', encoding: 'UTF-8' } },
              {
                pluginId: 'transform-headers',
                config: { addHeaders: 'X-Clearing-Rail=BI-FAST, X-PQC=X25519MLKEM768', removeHeaders: 'Server' },
              },
            ],
          },
        ],
        sampleEndpoints: [
          {
            method: 'POST',
            path: '/v2/bifast/transfers',
            summary: 'Initiate real-time interbank transfer',
            responseExample: { transactionId: 'bf_90211', amount: 1500000, currency: 'IDR', status: 'SETTLED' },
          },
          {
            method: 'GET',
            path: '/v2/bifast/transfers/{txId}',
            summary: 'Check settlement status',
            responseExample: { transactionId: 'bf_90211', status: 'SETTLED', rail: 'BI-FAST' },
          },
        ],
      },
      null,
      2
    ),
  },
  {
    id: 'preset_soap_jolt',
    label: 'Legacy SOAP XML-to-JSON + JOLT',
    description: 'Converts incoming XML SOAP to JSON, reshapes fields via JOLT, and wraps response with Assign Content.',
    json: JSON.stringify(
      {
        apiName: 'Core Banking SOAP Modernizer',
        version: '1.3.0',
        upstreamBaseUrl: 'https://soap-core.bank.internal:8443',
        contextPath: '/v1/core-bridge',
        securityPlan: 'OAUTH2',
        rateLimitRpm: 450,
        loadBalancer: 'round_robin',
        flows: [
          {
            name: 'XML to Canonical JSON Pipeline',
            path: '/v1/core-bridge/accounts',
            methods: ['POST'],
            requestPolicies: [
              { pluginId: 'jwt', config: { signatureAlgorithm: 'ML-DSA-65 / RS256' } },
              { pluginId: 'xml-to-json', config: { preserveAttributes: true, stripNamespace: true } },
            ],
            responsePolicies: [
              {
                pluginId: 'json-to-json',
                config: {
                  joltSpec: JSON.stringify(
                    [
                      {
                        operation: 'shift',
                        spec: {
                          transactionId: 'accountEvent.referenceId',
                          amount: 'accountEvent.balanceDelta',
                          currency: 'accountEvent.currency',
                        },
                      },
                      { operation: 'default', spec: { normalizedBy: 'Arahint-Gateway-JOLT' } },
                    ],
                    null,
                    2
                  ),
                },
              },
              {
                pluginId: 'policy-assign-content',
                config: {
                  contentType: 'application/json',
                  template: '{\n  "api": "core-bridge",\n  "timestamp": "{#now}",\n  "result": {#content}\n}',
                },
              },
            ],
          },
        ],
        sampleEndpoints: [
          {
            method: 'POST',
            path: '/v1/core-bridge/accounts/inquiry',
            summary: 'Translate SOAP account inquiry to modern JSON',
            responseExample: { transactionId: 'acc_4410', amount: 8250000, currency: 'IDR' },
          },
        ],
      },
      null,
      2
    ),
  },
  {
    id: 'preset_event_avro',
    label: 'Kafka / SSE Event Stream + Avro-to-JSON',
    description: 'Pub/Sub event-driven API with JSON Threat Protection on Publish and AVRO-to-JSON on Subscribe.',
    json: JSON.stringify(
      {
        apiName: 'Order Telemetry Event Mesh',
        version: '3.0.0',
        upstreamBaseUrl: 'https://kafka-proxy.mesh.internal:9093',
        contextPath: '/v3/telemetry',
        securityPlan: 'API_KEY',
        rateLimitRpm: 1500,
        loadBalancer: 'ketama_hash',
        flows: [
          {
            name: 'Streaming Avro Deserializer',
            path: '/v3/telemetry/stream',
            methods: ['POST', 'GET'],
            requestPolicies: [
              { pluginId: 'pqc-mtls-verify', config: { minKeyExchange: 'X25519MLKEM768', rejectClassicalTls: true } },
              { pluginId: 'spike-arrest', config: { limit: 250, periodTime: 10, periodTimeUnit: 'SECONDS' } },
            ],
            publishPolicies: [
              { pluginId: 'json-threat-protection', config: { maxDepth: 8 } },
              { pluginId: 'json-to-avro', config: { subject: 'orders.telemetry.v3-value' } },
            ],
            subscribePolicies: [
              { pluginId: 'avro-to-json', config: { subject: 'orders.telemetry.v3-value' } },
              {
                pluginId: 'transform-headers',
                config: { addHeaders: 'X-Event-Codec=avro-to-json', removeHeaders: 'X-Internal-Broker' },
              },
            ],
          },
        ],
        sampleEndpoints: [
          {
            method: 'POST',
            path: '/v3/telemetry/stream',
            summary: 'Publish telemetry frame into Kafka mesh',
            responseExample: { eventId: 'evt_8841', status: 'PUBLISHED', partition: 2 },
          },
        ],
      },
      null,
      2
    ),
  },
];

function makePolicyInstance(
  pluginId: string,
  phase: PolicyPhase,
  overrideConfig?: Record<string, string | number | boolean>,
  customDesc?: string,
  condition = ''
): FlowPolicyInstance {
  const def = getPolicyPluginById(pluginId);
  return {
    id: `pol_${pluginId}_${phase.toLowerCase()}_${Math.random().toString(36).slice(2, 7)}`,
    pluginId: def?.id || pluginId,
    name: def?.name || pluginId,
    category: def?.category || 'Transformation',
    phase,
    enabled: true,
    description: customDesc || def?.shortDescription || 'Auto-generated policy node',
    condition,
    config: {
      ...(def?.defaultConfig || {}),
      ...(overrideConfig || {}),
    },
  };
}

/**
 * Automatically generates structured Gravitee v4 Policy Studio Flows from an uploaded OpenAPI spec.
 */
export function generateFlowsFromOpenApi(
  parsed: ParsedOpenApiResult,
  rateLimitRpm: number,
  converterMode: ConverterMode,
  primaryPlanId: string
): PolicyStudioFlow[] {
  const commonPolicies: FlowPolicyInstance[] = [];

  if (parsed.oauthDetected) {
    commonPolicies.push(
      makePolicyInstance('oauth2', 'REQUEST', {
        requiredScopes:
          Array.from(new Set(parsed.routes.flatMap((r) => r.scopes))).join(', ') || 'api:access',
      })
    );
  } else {
    commonPolicies.push(makePolicyInstance('jwt', 'REQUEST'));
  }

  commonPolicies.push(
    makePolicyInstance('rate-limit', 'REQUEST', {
      limit: rateLimitRpm,
      periodTime: 1,
      periodTimeUnit: 'MINUTES',
    })
  );

  if (converterMode === 'json_to_xml') {
    commonPolicies.push(makePolicyInstance('json-to-xml', 'RESPONSE'));
  } else if (converterMode === 'xml_to_json') {
    commonPolicies.push(makePolicyInstance('xml-to-json', 'REQUEST'));
  } else if (converterMode === 'grpc_transcode') {
    commonPolicies.push(makePolicyInstance('protobuf-to-json', 'RESPONSE'));
  } else if (converterMode === 'envelope_wrap') {
    commonPolicies.push(makePolicyInstance('policy-assign-content', 'RESPONSE'));
  } else {
    commonPolicies.push(
      makePolicyInstance(
        'json-to-xml',
        'RESPONSE',
        { rootElement: 'OpenApiPayload', encoding: 'UTF-8' },
        'Auto-mapped JSON-to-XML converter when client sends Accept: application/xml',
        "{#request.headers['Accept'].contains('xml')}"
      )
    );
  }

  commonPolicies.push(makePolicyInstance('transform-headers', 'RESPONSE'));
  commonPolicies.push(makePolicyInstance('json-threat-protection', 'PUBLISH'));
  commonPolicies.push(
    makePolicyInstance('avro-to-json', 'SUBSCRIBE', {
      subject: `${parsed.slug}.events-value`,
    })
  );

  const flows: PolicyStudioFlow[] = [
    {
      id: `flow_${parsed.slug}_openapi_root`,
      name: `${parsed.name} — Base Flow`,
      scope: 'COMMON',
      enabled: true,
      pathOperator: 'STARTS_WITH',
      path: '/',
      methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'],
      operations: ['PUBLISH', 'SUBSCRIBE'],
      condition: '',
      policies: commonPolicies,
    },
  ];

  // Auto-create a dedicated flow for each distinct OpenAPI Tag (up to 4) so the canvas mirrors the uploaded OpenAPI structure!
  const routesByTag = new Map<string, MappedRoute[]>();
  for (const rt of parsed.routes) {
    const tag = rt.tag || 'Default';
    const existing = routesByTag.get(tag) || [];
    existing.push(rt);
    routesByTag.set(tag, existing);
  }

  let tagCount = 0;
  for (const [tag, tagRoutes] of routesByTag.entries()) {
    if (tagCount >= 4) break;
    tagCount += 1;
    const methods = Array.from(new Set(tagRoutes.map((r) => r.method)));
    const firstPath = tagRoutes[0]?.upstreamPath || '/';
    const hasWrite = methods.some((m) => m === 'POST' || m === 'PUT' || m === 'PATCH');
    const tagPolicies: FlowPolicyInstance[] = [];

    if (hasWrite) {
      tagPolicies.push(makePolicyInstance('json-threat-protection', 'REQUEST'));
      tagPolicies.push(
        makePolicyInstance(
          'json-to-json',
          'REQUEST',
          undefined,
          `Auto-mapped JOLT payload normalizer for ${tag} write operations`
        )
      );
      tagPolicies.push(makePolicyInstance('policy-assign-content', 'RESPONSE'));
    } else {
      tagPolicies.push(makePolicyInstance('cache', 'REQUEST', { timeToLiveSeconds: 45 }));
      tagPolicies.push(makePolicyInstance('transform-headers', 'RESPONSE'));
    }

    flows.push({
      id: `flow_${parsed.slug}_tag_${toSafeSlug(tag, 'group')}`,
      name: `${tag} (${methods.join('/')})`,
      scope: 'COMMON',
      enabled: true,
      pathOperator: 'STARTS_WITH',
      path: firstPath.replace(/\{[^}]+\}/g, ''),
      methods,
      operations: hasWrite ? ['PUBLISH'] : ['SUBSCRIBE'],
      condition: '',
      policies: tagPolicies,
    });
  }

  // Add a Plan-scoped Security & Quota Flow
  flows.push({
    id: `flow_${parsed.slug}_plan_guard`,
    name: 'Plan PQC & Quota Enforcement',
    scope: 'PLAN',
    planId: primaryPlanId,
    enabled: true,
    pathOperator: 'STARTS_WITH',
    path: '/',
    methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'],
    operations: ['PUBLISH', 'SUBSCRIBE'],
    condition: '',
    policies: [
      makePolicyInstance('pqc-mtls-verify', 'REQUEST'),
      makePolicyInstance('quota', 'REQUEST', { limit: Math.max(10000, rateLimitRpm * 200) }),
    ],
  });

  return flows;
}

export interface ManualCanvasParseResult {
  ok: true;
  service: GatewayService;
}
export interface ManualCanvasParseError {
  ok: false;
  error: string;
}

interface RawManualPolicy {
  pluginId: string;
  config?: Record<string, string | number | boolean>;
  description?: string;
  condition?: string;
}

interface RawManualFlow {
  name?: string;
  path?: string;
  methods?: string[];
  condition?: string;
  requestPolicies?: RawManualPolicy[];
  responsePolicies?: RawManualPolicy[];
  publishPolicies?: RawManualPolicy[];
  subscribePolicies?: RawManualPolicy[];
}

interface RawManualEndpoint {
  method?: string;
  path?: string;
  summary?: string;
  responseExample?: unknown;
}

interface RawManualBlueprint {
  apiName?: string;
  version?: string;
  upstreamBaseUrl?: string;
  contextPath?: string;
  securityPlan?: 'API_KEY' | 'OAUTH2' | 'JWT' | 'KEY_LESS';
  rateLimitRpm?: number;
  loadBalancer?: LoadBalancerAlgo;
  flows?: RawManualFlow[];
  sampleEndpoints?: RawManualEndpoint[];
}

/**
 * Parses a Manual Declarative JSON blueprint (or Sample JSON) directly into a GatewayService + auto-generated Policy Studio Canvas.
 */
export function parseManualCanvasJson(
  rawJson: string,
  tenant: Tenant,
  environment: EnvironmentId = 'prod'
): ManualCanvasParseResult | ManualCanvasParseError {
  let doc: RawManualBlueprint;
  try {
    doc = JSON.parse(rawJson) as RawManualBlueprint;
  } catch (err) {
    return {
      ok: false,
      error: `Invalid Manual JSON syntax: ${err instanceof Error ? err.message : 'parse error'}`,
    };
  }

  if (!doc || typeof doc !== 'object' || !doc.apiName || typeof doc.apiName !== 'string') {
    return {
      ok: false,
      error: 'Manual JSON must contain an "apiName" string and at least one flow in "flows".',
    };
  }

  if (!Array.isArray(doc.flows) || doc.flows.length === 0) {
    return {
      ok: false,
      error: 'Manual JSON must define a non-empty "flows" array to auto-generate the canvas.',
    };
  }

  const slug = toSafeSlug(doc.apiName, 'custom-api');
  const serviceId = `svc_${slug.replace(/-/g, '_')}_${Date.now().toString(36).slice(-4)}`;
  const rateLimitRpm = Math.max(10, Number(doc.rateLimitRpm) || 500);
  const securityPlan = doc.securityPlan || 'API_KEY';
  const oauthRequired = securityPlan !== 'KEY_LESS';
  const upstreamBaseUrl = (doc.upstreamBaseUrl || 'https://backend.internal:8443').replace(/\/+$/, '');
  const host = upstreamBaseUrl.replace(/^https?:\/\//, '').split('/')[0] || 'backend.internal';

  const validMethods: HttpMethod[] = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'];

  const routes: MappedRoute[] = (doc.sampleEndpoints || []).map((ep, idx) => {
    const methodUpper = (ep.method || 'POST').toUpperCase() as HttpMethod;
    const method: HttpMethod = validMethods.includes(methodUpper) ? methodUpper : 'POST';
    const cleanPath = (ep.path || `/v1/${slug}`).startsWith('/') ? ep.path || `/v1/${slug}` : `/${ep.path}`;
    return {
      id: `rt_${slug}_${idx + 1}`,
      method,
      upstreamPath: cleanPath,
      gatewayPath: `/t/${tenant.slug}/${slug}${cleanPath}`,
      summary: ep.summary || `${method} ${cleanPath}`,
      tag: doc.apiName || 'API',
      requiresAuth: oauthRequired,
      scopes: oauthRequired ? [`${slug}:access`] : [],
      params: [],
      requestBodyExample:
        method === 'POST' || method === 'PUT'
          ? JSON.stringify({ transactionId: 'trx_manual_01', amount: 250000, currency: 'IDR' }, null, 2)
          : undefined,
      responseExample: JSON.stringify(
        ep.responseExample || { status: 'OK', api: doc.apiName },
        null,
        2
      ),
    };
  });

  if (routes.length === 0) {
    routes.push({
      id: `rt_${slug}_default`,
      method: 'POST',
      upstreamPath: doc.contextPath || '/v1/execute',
      gatewayPath: `/t/${tenant.slug}/${slug}${doc.contextPath || '/v1/execute'}`,
      summary: `Invoke ${doc.apiName}`,
      tag: doc.apiName,
      requiresAuth: oauthRequired,
      scopes: oauthRequired ? [`${slug}:access`] : [],
      params: [],
      requestBodyExample: JSON.stringify({ transactionId: 'trx_01', amount: 100000, currency: 'IDR' }, null, 2),
      responseExample: JSON.stringify({ status: 'OK', generatedFrom: 'manual-json' }, null, 2),
    });
  }

  const defaults = createDefaultGraviteeApiFields(
    tenant.slug,
    slug,
    rateLimitRpm,
    oauthRequired,
    routes.map((r) => r.upstreamPath)
  );

  const generatedFlows: PolicyStudioFlow[] = doc.flows.map((fl, idx) => {
    const policies: FlowPolicyInstance[] = [];
    for (const p of fl.requestPolicies || []) {
      policies.push(makePolicyInstance(p.pluginId, 'REQUEST', p.config, p.description, p.condition || ''));
    }
    for (const p of fl.responsePolicies || []) {
      policies.push(makePolicyInstance(p.pluginId, 'RESPONSE', p.config, p.description, p.condition || ''));
    }
    for (const p of fl.publishPolicies || []) {
      policies.push(makePolicyInstance(p.pluginId, 'PUBLISH', p.config, p.description, p.condition || ''));
    }
    for (const p of fl.subscribePolicies || []) {
      policies.push(makePolicyInstance(p.pluginId, 'SUBSCRIBE', p.config, p.description, p.condition || ''));
    }

    const methods = (fl.methods || ['GET', 'POST'])
      .map((m) => m.toUpperCase() as HttpMethod)
      .filter((m) => validMethods.includes(m));

    return {
      id: `flow_${slug}_manual_${idx + 1}`,
      name: fl.name || `Manual Flow #${idx + 1}`,
      scope: 'COMMON',
      enabled: true,
      pathOperator: 'STARTS_WITH',
      path: fl.path || '/',
      methods: methods.length > 0 ? methods : ['POST', 'GET'],
      operations: ['PUBLISH', 'SUBSCRIBE'],
      condition: fl.condition || '',
      policies,
    };
  });

  // Ensure the primary plan matches the requested security type
  const primaryPlanId = `plan_${slug}_${securityPlan.toLowerCase()}`;
  const plans = [
    {
      id: primaryPlanId,
      name: `${doc.apiName} ${securityPlan} Plan`,
      securityType: securityPlan,
      status: 'PUBLISHED' as const,
      validation: 'AUTO' as const,
      rateLimitRpm,
      quotaPerDay: rateLimitRpm * 200,
      activeSubscriptions: 1,
      description: `Auto-generated ${securityPlan} plan from Manual JSON blueprint.`,
    },
    ...defaults.plans.slice(0, 1),
  ];

  // Detect converter mode for Docs Portal compatibility
  const allPluginIds = generatedFlows.flatMap((f) => f.policies.map((p) => p.pluginId));
  const converterMode: ConverterMode = allPluginIds.includes('json-to-xml')
    ? 'json_to_xml'
    : allPluginIds.includes('xml-to-json')
      ? 'xml_to_json'
      : allPluginIds.includes('protobuf-to-json')
        ? 'grpc_transcode'
        : allPluginIds.includes('policy-assign-content')
          ? 'envelope_wrap'
          : 'passthrough';

  const service: GatewayService = {
    ...defaults,
    id: serviceId,
    tenantId: tenant.id,
    ownerUid: 'current_user',
    environment,
    name: doc.apiName.trim(),
    slug,
    version: doc.version || '1.0.0',
    description: `Auto-generated from Manual JSON blueprint (${generatedFlows.length} Policy Studio flows).`,
    upstreamBaseUrl,
    contextPath: doc.contextPath
      ? `/t/${tenant.slug}${doc.contextPath.startsWith('/') ? doc.contextPath : `/${doc.contextPath}`}`
      : `/t/${tenant.slug}/${slug}`,
    status: 'active',
    loadBalancerAlgo: doc.loadBalancer || 'least_conn',
    rateLimitRpm,
    rateLimitBurst: Math.max(10, Math.round(rateLimitRpm * 0.25)),
    converterMode,
    meshMtlsEnabled: true,
    oauthRequired,
    pqcCipherSuite:
      tenant.pqcProfile === 'strict_mlkem1024'
        ? 'TLSv1.3 / ML-KEM-1024 + ML-DSA-87'
        : 'TLSv1.3 / X25519MLKEM768 + ML-DSA-65',
    canaryWeightPercent: 0,
    plans,
    policyFlows: generatedFlows,
    upstreamNodes: [
      {
        id: `${serviceId}_n1`,
        host,
        port: 8443,
        weight: 3,
        activeConnections: 5,
        healthy: true,
        region: 'ap-southeast-1a',
        spiffeId: `spiffe://aegisgate.mesh/ns/${tenant.slug}/sa/${slug}`,
      },
      {
        id: `${serviceId}_n2`,
        host: `${host.split('.')[0]}-replica.${host.split('.').slice(1).join('.') || 'internal'}`,
        port: 8443,
        weight: 3,
        activeConnections: 3,
        healthy: true,
        region: 'ap-southeast-1b',
        spiffeId: `spiffe://aegisgate.mesh/ns/${tenant.slug}/sa/${slug}`,
      },
    ],
    routes,
    createdAtIso: new Date().toISOString(),
  };

  return { ok: true, service };
}

export interface FlowSimulationStep {
  policyId: string;
  pluginId: string;
  name: string;
  phase: PolicyPhase;
  status: 'PASSED' | 'BLOCKED' | 'SKIPPED';
  latencyMs: number;
  note: string;
}

export interface FlowSimulationResult {
  overallStatus: number;
  steps: FlowSimulationStep[];
  finalContentType: string;
  finalPayload: string;
  finalHeaders: Record<string, string>;
}

/**
 * Executes an ordered Policy Studio Flow across Request->Response (or Publish->Subscribe)
 * so users can test & verify the canvas pipeline live.
 */
export function simulateFlowExecution(
  flow: PolicyStudioFlow,
  phaseOrder: [PolicyPhase, PolicyPhase],
  inputPayload: string,
  clientKeyProvided: boolean
): FlowSimulationResult {
  const steps: FlowSimulationStep[] = [];
  let currentPayload = inputPayload;
  let currentContentType = 'application/json';
  let currentHeaders: Record<string, string> = {
    'Content-Type': 'application/json',
    'X-Aegis-Gateway': 'Pingora-Rust-v4',
  };

  for (const phase of phaseOrder) {
    const phasePolicies = flow.policies.filter((p) => p.phase === phase);
    for (const pol of phasePolicies) {
      if (!pol.enabled) {
        steps.push({
          policyId: pol.id,
          pluginId: pol.pluginId,
          name: pol.name,
          phase,
          status: 'SKIPPED',
          latencyMs: 0,
          note: 'Policy disabled on canvas',
        });
        continue;
      }

      // Security key/token checks
      if (
        (pol.pluginId === 'oauth2' || pol.pluginId === 'jwt') &&
        !clientKeyProvided
      ) {
        steps.push({
          policyId: pol.id,
          pluginId: pol.pluginId,
          name: pol.name,
          phase,
          status: 'BLOCKED',
          latencyMs: 0.6,
          note: '401 Unauthorized — Client API Key / OAuth2 Bearer token required before forwarding to backend.',
        });
        return {
          overallStatus: 401,
          steps,
          finalContentType: 'application/json',
          finalPayload: JSON.stringify(
            {
              error: 'UNAUTHORIZED',
              blockedByPolicy: pol.name,
              message: 'Subscribe to an API Plan and supply a valid API Key or OAuth2 Bearer token.',
            },
            null,
            2
          ),
          finalHeaders: { ...currentHeaders, 'WWW-Authenticate': 'Bearer realm="aegisgate"' },
        };
      }

      if (pol.pluginId === 'transform-headers') {
        const res = executePolicyTransformation('transform-headers', JSON.stringify(currentHeaders), pol.config);
        if (res.ok) {
          try {
            currentHeaders = JSON.parse(res.output) as Record<string, string>;
          } catch {
            // keep currentHeaders
          }
        }
        steps.push({
          policyId: pol.id,
          pluginId: pol.pluginId,
          name: pol.name,
          phase,
          status: 'PASSED',
          latencyMs: 0.3,
          note: `Mutated response/request headers (${Object.keys(currentHeaders).length} active headers)`,
        });
        continue;
      }

      const def = getPolicyPluginById(pol.pluginId);
      if (def?.isFormatConverter) {
        const res = executePolicyTransformation(pol.pluginId, currentPayload, pol.config);
        if (res.ok) {
          currentPayload = res.output;
          currentContentType = res.contentType;
          currentHeaders['Content-Type'] = res.contentType;
          steps.push({
            policyId: pol.id,
            pluginId: pol.pluginId,
            name: pol.name,
            phase,
            status: 'PASSED',
            latencyMs: 1.1,
            note: `Converted payload to ${res.contentType}`,
          });
        } else {
          steps.push({
            policyId: pol.id,
            pluginId: pol.pluginId,
            name: pol.name,
            phase,
            status: 'PASSED',
            latencyMs: 0.5,
            note: `Passthrough (${res.error || 'input already converted'})`,
          });
        }
        continue;
      }

      steps.push({
        policyId: pol.id,
        pluginId: pol.pluginId,
        name: pol.name,
        phase,
        status: 'PASSED',
        latencyMs: 0.4,
        note: `${pol.name} verified at Pingora edge`,
      });
    }
  }

  return {
    overallStatus: 200,
    steps,
    finalContentType: currentContentType,
    finalPayload: currentPayload,
    finalHeaders: currentHeaders,
  };
}
