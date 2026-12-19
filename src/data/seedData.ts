import {
  AuditEventRecord,
  BroadcastMessage,
  GatewayLogEntry,
  GatewayService,
  OAuthClientRecord,
  Tenant,
} from '../types/gateway';

export function createDefaultGraviteeApiFields(
  tenantSlug: string,
  serviceSlug: string,
  rateLimitRpm: number,
  oauthRequired: boolean,
  paths: string[]
): Pick<
  GatewayService,
  | 'environment'
  | 'contextPath'
  | 'virtualHostMode'
  | 'virtualHosts'
  | 'visibility'
  | 'lifecycleState'
  | 'shardingTags'
  | 'entrypoints'
  | 'subscriptionEntrypoints'
  | 'deadLetter'
  | 'cors'
  | 'responseTemplates'
  | 'plans'
  | 'members'
  | 'pathMappings'
  | 'alerts'
  | 'policyFlow'
  | 'flowExecutionMode'
  | 'policyFlows'
  | 'apiResources'
  | 'apiProperties'
> {
  return {
    environment: 'prod',
    contextPath: `/t/${tenantSlug}/${serviceSlug}`,
    virtualHostMode: false,
    virtualHosts: [
      {
        host: `${tenantSlug}.api.aegisgate.io`,
        path: `/${serviceSlug}`,
        overrideEntrypoint: true,
      },
    ],
    visibility: 'PUBLIC',
    lifecycleState: 'PUBLISHED',
    shardingTags: ['ap-southeast-1', 'pqc-edge'],
    entrypoints: [
      { id: 'ep_sse', name: 'SSE', mode: 'Sub', installed: true, enabled: true, qos: 'AUTO', heartbeatMs: 15000 },
      { id: 'ep_http_post', name: 'HTTP post', mode: 'Pub', installed: true, enabled: true, qos: 'AT_LEAST_ONCE' },
      { id: 'ep_ws', name: 'Websocket', mode: 'Pub/Sub', installed: true, enabled: false, qos: 'AUTO', heartbeatMs: 30000 },
    ],
    subscriptionEntrypoints: [
      {
        id: 'sub_webhook',
        type: 'Webhook',
        installed: true,
        enabled: true,
        callbackHeader: 'X-Aegis-Webhook-Sig',
      },
      {
        id: 'sub_webhook_adv',
        type: 'Webhook advanced',
        installed: false,
        enabled: false,
        callbackHeader: 'X-Aegis-MLDSA-Sig',
      },
    ],
    deadLetter: {
      enabled: true,
      targetEndpoint: `kafka://dlq.aegisgate.mesh/${tenantSlug}.${serviceSlug}.dlq`,
      maxRetries: 5,
      backoffMs: 1000,
      preserveHeaders: true,
    },
    cors: {
      enabled: true,
      allowOrigin: `https://portal.${tenantSlug}.io, https://app.${tenantSlug}.io`,
      allowMethods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'],
      allowHeaders: 'Authorization, Content-Type, X-Idempotency-Key',
      allowCredentials: true,
      maxAgeSeconds: 3600,
    },
    responseTemplates: [
      {
        id: 'tpl_429',
        key: 'RATE_LIMIT_EXCEEDED',
        statusCode: 429,
        contentType: 'application/json',
        body: JSON.stringify(
          {
            error: 'RATE_LIMIT_EXCEEDED',
            message: 'Tenant sliding-window rate limit exceeded. Retry after window resets.',
            gateway: 'AegisGate Pingora',
          },
          null,
          2
        ),
      },
      {
        id: 'tpl_401',
        key: 'OAUTH2_MISSING_TOKEN',
        statusCode: 401,
        contentType: 'application/json',
        body: JSON.stringify(
          {
            error: 'UNAUTHORIZED',
            message: 'Valid OAuth2 Bearer JWT required to invoke this API plan.',
          },
          null,
          2
        ),
      },
      {
        id: 'tpl_426',
        key: 'PQC_HANDSHAKE_REQUIRED',
        statusCode: 426,
        contentType: 'application/json',
        body: JSON.stringify(
          {
            error: 'UPGRADE_REQUIRED',
            message: 'TLS 1.3 with X25519MLKEM768 key exchange is enforced for this endpoint.',
          },
          null,
          2
        ),
      },
    ],
    plans: [
      {
        id: `plan_${serviceSlug}_free`,
        name: 'Sandbox Keyless',
        securityType: 'KEY_LESS',
        status: 'PUBLISHED',
        validation: 'AUTO',
        rateLimitRpm: Math.max(10, Math.round(rateLimitRpm * 0.2)),
        quotaPerDay: 2000,
        activeSubscriptions: 14,
        description: 'Open evaluation plan for sandbox testing in Developer Portal.',
      },
      {
        id: `plan_${serviceSlug}_oauth`,
        name: 'Enterprise OAuth2 + PQC',
        securityType: oauthRequired ? 'OAUTH2' : 'API_KEY',
        status: 'PUBLISHED',
        validation: 'MANUAL',
        rateLimitRpm,
        quotaPerDay: 250000,
        activeSubscriptions: 8,
        description: 'Production plan with OAuth2 JWT scope validation, SPIFFE mTLS, and FIPS 203 PQC TLS.',
      },
    ],
    members: [
      {
        id: 'mem_1',
        name: 'Refito Architect',
        email: 'refito.backup002@gmail.com',
        role: 'PRIMARY_OWNER',
        type: 'USER',
      },
      {
        id: 'mem_2',
        name: 'Platform Security Group',
        email: 'secops@aegisgate.io',
        role: 'OWNER',
        type: 'GROUP',
      },
      {
        id: 'mem_3',
        name: 'Tenant API Developers',
        email: `dev@${tenantSlug}.io`,
        role: 'USER',
        type: 'GROUP',
      },
    ],
    pathMappings: paths.length > 0 ? paths : ['/v1/*'],
    alerts: [
      {
        id: `al_${serviceSlug}_lat`,
        name: 'P95 Latency SLA Breach',
        metric: 'LATENCY_P95_MS',
        threshold: '> 150 ms for 5m',
        channel: 'Slack',
        enabled: true,
      },
      {
        id: `al_${serviceSlug}_5xx`,
        name: 'Upstream 5xx Spike',
        metric: 'ERROR_RATE_5XX',
        threshold: '> 1.5% in 2m',
        channel: 'Webhook',
        enabled: true,
      },
      {
        id: `al_${serviceSlug}_429`,
        name: 'Rate Limit Saturation',
        metric: 'RATE_LIMIT_429',
        threshold: '> 50 rejections/min',
        channel: 'Email',
        enabled: false,
      },
    ],
    policyFlow: [
      {
        id: 'pf_1',
        phase: 'REQUEST',
        policy: 'OAuth2 / JWT',
        enabled: oauthRequired,
        summary: 'Verify Bearer JWT via tenant JWKS & ML-DSA-65 signature',
      },
      {
        id: 'pf_2',
        phase: 'REQUEST',
        policy: 'Rate Limiter',
        enabled: true,
        summary: `Pingora lock-free sliding window (${rateLimitRpm} rpm)`,
      },
      {
        id: 'pf_3',
        phase: 'REQUEST',
        policy: 'JSON Threat Protection',
        enabled: true,
        summary: 'Max depth 12 · Max payload 512 KiB',
      },
      {
        id: 'pf_4',
        phase: 'RESPONSE',
        policy: 'Message Converter',
        enabled: true,
        summary: 'Streaming JSON <-> XML / gRPC-JSON / Envelope filter',
      },
      {
        id: 'pf_5',
        phase: 'RESPONSE',
        policy: 'Header Transform',
        enabled: true,
        summary: 'Inject X-Aegis-Crypto & strip internal upstream headers',
      },
    ],
    flowExecutionMode: 'DEFAULT',
    policyFlows: [
      {
        id: `flow_${serviceSlug}_common_main`,
        name: 'Default Gateway Pipeline',
        scope: 'COMMON',
        enabled: true,
        pathOperator: 'STARTS_WITH',
        path: '/',
        methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'],
        operations: ['PUBLISH', 'SUBSCRIBE'],
        condition: '',
        policies: [
          {
            id: `pol_${serviceSlug}_1`,
            pluginId: oauthRequired ? 'oauth2' : 'jwt',
            name: oauthRequired ? 'OAuth2' : 'JSON Web Tokens (JWT)',
            category: 'Security',
            phase: 'REQUEST',
            enabled: true,
            description: 'Validate incoming Bearer credentials & tenant scopes at edge',
            condition: '',
            config: oauthRequired
              ? {
                  oauthResource: 'aegis-oauth2-idp',
                  requiredScopes: 'api:read, api:write',
                  extractPayload: true,
                }
              : {
                  signatureAlgorithm: 'ML-DSA-65 / RS256',
                  jwksUrl: 'https://idp.aegisgate.internal/.well-known/jwks.json',
                  propagateAuthHeader: false,
                },
          },
          {
            id: `pol_${serviceSlug}_2`,
            pluginId: 'rate-limit',
            name: 'Rate Limit',
            category: 'Traffic Shaping',
            phase: 'REQUEST',
            enabled: true,
            description: `Sliding window ${rateLimitRpm} req/min per tenant key`,
            condition: '',
            config: {
              limit: rateLimitRpm,
              periodTime: 1,
              periodTimeUnit: 'MINUTES',
              keyExpression: "{#request.headers['X-Tenant-Id']}",
            },
          },
          {
            id: `pol_${serviceSlug}_3`,
            pluginId: 'json-to-xml',
            name: 'JSON to XML',
            category: 'Transformation',
            phase: 'RESPONSE',
            enabled: true,
            description: 'Convert backend JSON payload to XML when client requests Accept: application/xml',
            condition: "{#request.headers['Accept'].contains('xml')}",
            config: {
              rootElement: 'AegisPayload',
              encoding: 'UTF-8',
              overrideContentType: true,
            },
          },
          {
            id: `pol_${serviceSlug}_4`,
            pluginId: 'transform-headers',
            name: 'Transform Headers',
            category: 'Transformation',
            phase: 'RESPONSE',
            enabled: true,
            description: 'Inject PQC cipher telemetry & remove internal upstream server banners',
            condition: '',
            config: {
              addHeaders: 'X-Aegis-Pipeline=v4-policy-studio, X-PQC-Suite=X25519MLKEM768',
              removeHeaders: 'X-Powered-By, Server',
            },
          },
          {
            id: `pol_${serviceSlug}_5`,
            pluginId: 'avro-to-json',
            name: 'AVRO to JSON',
            category: 'Transformation',
            phase: 'SUBSCRIBE',
            enabled: true,
            description: 'Deserialize Kafka/SSE Avro binary frames into JSON for portal subscribers',
            condition: '',
            config: {
              schemaRegistryResource: 'confluent-schema-registry',
              subject: `${serviceSlug}.events.v2-value`,
              serializationFormat: 'CONFLUENT_WIRE_FORMAT',
            },
          },
          {
            id: `pol_${serviceSlug}_6`,
            pluginId: 'json-threat-protection',
            name: 'JSON Threat Protection',
            category: 'Security',
            phase: 'PUBLISH',
            enabled: true,
            description: 'Reject deeply nested async webhook/publish event payloads',
            condition: '',
            config: {
              maxDepth: 12,
              maxObjectEntryCount: 64,
              maxStringLength: 4096,
            },
          },
        ],
      },
      {
        id: `flow_${serviceSlug}_common_jolt`,
        name: 'JOLT Payload Normalizer',
        scope: 'COMMON',
        enabled: true,
        pathOperator: 'STARTS_WITH',
        path: paths[0] || '/v1',
        methods: ['POST', 'PUT'],
        operations: ['PUBLISH'],
        condition: "{#request.headers['Content-Type'].contains('json')}",
        policies: [
          {
            id: `pol_${serviceSlug}_jolt_1`,
            pluginId: 'json-to-json',
            name: 'JSON to JSON (JOLT)',
            category: 'Transformation',
            phase: 'REQUEST',
            enabled: true,
            description: 'Normalize incoming partner JSON fields into canonical upstream schema',
            condition: '',
            config: {
              joltSpec: JSON.stringify(
                [
                  {
                    operation: 'shift',
                    spec: {
                      transactionId: 'payment.id',
                      amount: 'payment.totalAmount',
                      currency: 'payment.currencyCode',
                    },
                  },
                  {
                    operation: 'default',
                    spec: {
                      gateway: 'AegisGate-Pingora',
                      quantumSafe: true,
                    },
                  },
                ],
                null,
                2
              ),
            },
          },
          {
            id: `pol_${serviceSlug}_assign_1`,
            pluginId: 'policy-assign-content',
            name: 'Assign Content',
            category: 'Transformation',
            phase: 'RESPONSE',
            enabled: true,
            description: 'Wrap response in standardized tenant audit envelope',
            condition: '',
            config: {
              contentType: 'application/json',
              template:
                '{\n  "envelope": "aegisgate-v4",\n  "timestamp": "{#now}",\n  "data": {#content}\n}',
            },
          },
        ],
      },
      {
        id: `flow_${serviceSlug}_plan_enterprise`,
        name: 'Enterprise PQC & Quota Guard',
        scope: 'PLAN',
        planId: `plan_${serviceSlug}_oauth`,
        enabled: true,
        pathOperator: 'STARTS_WITH',
        path: '/',
        methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'],
        operations: ['PUBLISH', 'SUBSCRIBE'],
        condition: '',
        policies: [
          {
            id: `pol_${serviceSlug}_pqc_1`,
            pluginId: 'pqc-mtls-verify',
            name: 'Post-Quantum mTLS Verify',
            category: 'Security',
            phase: 'REQUEST',
            enabled: true,
            description: 'Require ML-KEM-768 handshake & SPIFFE mTLS peer cert',
            condition: '',
            config: {
              minKeyExchange: 'X25519MLKEM768',
              spiffeTrustDomain: 'spiffe://aegisgate.mesh',
              rejectClassicalTls: true,
            },
          },
          {
            id: `pol_${serviceSlug}_quota_1`,
            pluginId: 'quota',
            name: 'Quota',
            category: 'Traffic Shaping',
            phase: 'REQUEST',
            enabled: true,
            description: '250,000 daily enterprise quota backed by Redis',
            condition: '',
            config: {
              limit: 250000,
              periodTime: 1,
              periodTimeUnit: 'DAYS',
              addHeaders: true,
            },
          },
        ],
      },
    ],
    apiResources: [
      {
        id: `res_${serviceSlug}_oauth`,
        name: 'aegis-oauth2-idp',
        type: 'oauth2-am-resource',
        enabled: true,
        endpoint: 'https://idp.aegisgate.internal/oauth2/introspect',
      },
      {
        id: `res_${serviceSlug}_redis`,
        name: 'redis-edge-cache',
        type: 'cache-redis',
        enabled: true,
        endpoint: 'rediss://cache.aegisgate.mesh:6379/0',
      },
      {
        id: `res_${serviceSlug}_schema`,
        name: 'confluent-schema-registry',
        type: 'confluent-schema-registry',
        enabled: true,
        endpoint: 'https://schema-registry.aegisgate.mesh:8081',
      },
    ],
    apiProperties: [
      { key: 'tenant.slug', value: tenantSlug, encrypted: false },
      { key: 'pqc.min_suite', value: 'X25519MLKEM768', encrypted: false },
      { key: 'upstream.signing_key', value: 'enc_mldsa65_********', encrypted: true },
    ],
  };
}

export const SEED_TENANTS: Tenant[] = [
  {
    id: 'ten_finpay',
    name: 'Nusantara FinPay',
    slug: 'nusantara-finpay',
    ownerUid: 'demo_admin',
    plan: 'enterprise',
    status: 'active',
    pqcProfile: 'hybrid_x25519_mlkem768',
    rateLimitRpm: 1200,
    createdAtIso: '2026-10-14T08:30:00Z',
  },
  {
    id: 'ten_sentosa',
    name: 'Sentosa Logistics',
    slug: 'sentosa-logistics',
    ownerUid: 'demo_admin',
    plan: 'growth',
    status: 'active',
    pqcProfile: 'hybrid_x25519_mlkem768',
    rateLimitRpm: 600,
    createdAtIso: '2026-11-02T10:15:00Z',
  },
  {
    id: 'ten_medika',
    name: 'Medika Health Cloud',
    slug: 'medika-health',
    ownerUid: 'demo_admin',
    plan: 'enterprise',
    status: 'active',
    pqcProfile: 'strict_mlkem1024',
    rateLimitRpm: 900,
    createdAtIso: '2026-11-28T04:45:00Z',
  },
];

export const SEED_SERVICES: GatewayService[] = [
  {
    id: 'svc_finpay_clearing',
    tenantId: 'ten_finpay',
    ownerUid: 'demo_admin',
    name: 'QRIS & Real-Time Clearing API',
    slug: 'qris-clearing',
    version: '2.4.0',
    description: 'High-frequency payment authorization, settlement batching, and merchant payout webhooks.',
    upstreamBaseUrl: 'https://clearing.internal.finpay.id',
    status: 'active',
    loadBalancerAlgo: 'least_conn',
    rateLimitRpm: 5,
    rateLimitBurst: 10,
    converterMode: 'passthrough',
    meshMtlsEnabled: true,
    oauthRequired: true,
    pqcCipherSuite: 'TLSv1.3 / X25519MLKEM768 + ML-DSA-65',
    canaryWeightPercent: 15,
    createdAtIso: '2026-10-18T09:00:00Z',
    ...createDefaultGraviteeApiFields('nusantara-finpay', 'qris-clearing', 5, true, [
      '/v2/payments/authorize',
      '/v2/payments/:transactionId',
    ]),
    upstreamNodes: [
      {
        id: 'node_fp_1',
        host: '10.24.1.11',
        port: 8443,
        weight: 4,
        activeConnections: 18,
        healthy: true,
        region: 'ap-southeast-1a',
        spiffeId: 'spiffe://aegisgate.mesh/ns/nusantara-finpay/sa/qris-clearing-v2',
      },
      {
        id: 'node_fp_2',
        host: '10.24.1.12',
        port: 8443,
        weight: 4,
        activeConnections: 11,
        healthy: true,
        region: 'ap-southeast-1b',
        spiffeId: 'spiffe://aegisgate.mesh/ns/nusantara-finpay/sa/qris-clearing-v2',
      },
      {
        id: 'node_fp_canary',
        host: '10.24.2.90',
        port: 8443,
        weight: 1,
        activeConnections: 4,
        healthy: true,
        region: 'ap-southeast-1c',
        spiffeId: 'spiffe://aegisgate.mesh/ns/nusantara-finpay/sa/qris-clearing-canary',
      },
    ],
    routes: [
      {
        id: 'rt_fp_1',
        method: 'POST',
        upstreamPath: '/v2/payments/authorize',
        gatewayPath: '/t/nusantara-finpay/qris-clearing/v2/payments/authorize',
        summary: 'Authorize instant QRIS payment',
        tag: 'Payments',
        requiresAuth: true,
        scopes: ['payments:write', 'clearing:execute'],
        params: [
          {
            name: 'X-Idempotency-Key',
            in: 'header',
            required: true,
            type: 'string',
            description: 'Unique client idempotency key to prevent duplicate charges.',
            example: 'idem_9042817',
          },
        ],
        requestBodyExample: JSON.stringify(
          {
            merchantId: 'mrc_jakarta_019',
            amount: 185000,
            currency: 'IDR',
            channel: 'QRIS_DYNAMIC',
          },
          null,
          2
        ),
        responseExample: JSON.stringify(
          {
            transactionId: 'trx_8820149a',
            status: 'AUTHORIZED',
            amount: 185000,
            currency: 'IDR',
            clearingRail: 'BI-FAST',
          },
          null,
          2
        ),
      },
      {
        id: 'rt_fp_2',
        method: 'GET',
        upstreamPath: '/v2/payments/{transactionId}',
        gatewayPath: '/t/nusantara-finpay/qris-clearing/v2/payments/{transactionId}',
        summary: 'Retrieve settlement status',
        tag: 'Payments',
        requiresAuth: true,
        scopes: ['payments:read'],
        params: [
          {
            name: 'transactionId',
            in: 'path',
            required: true,
            type: 'string',
            description: 'Clearing transaction identifier.',
            example: 'trx_8820149a',
          },
        ],
        responseExample: JSON.stringify(
          {
            transactionId: 'trx_8820149a',
            status: 'SETTLED',
            settledAt: '2026-12-17T08:40:12Z',
            feeBps: 70,
          },
          null,
          2
        ),
      },
    ],
  },
  {
    id: 'svc_sentosa_waybill',
    tenantId: 'ten_sentosa',
    ownerUid: 'demo_admin',
    name: 'Fleet Telemetry & Waybill API',
    slug: 'fleet-waybill',
    version: '1.8.2',
    description: 'Shipment manifest tracking, customs XML legacy bridge, and hub handoff verification.',
    upstreamBaseUrl: 'https://waybill.internal.sentosa.co.id',
    status: 'active',
    loadBalancerAlgo: 'round_robin',
    rateLimitRpm: 120,
    rateLimitBurst: 30,
    converterMode: 'json_to_xml',
    meshMtlsEnabled: true,
    oauthRequired: false,
    pqcCipherSuite: 'TLSv1.3 / X25519MLKEM768 + ML-DSA-65',
    canaryWeightPercent: 0,
    createdAtIso: '2026-11-05T11:20:00Z',
    ...createDefaultGraviteeApiFields('sentosa-logistics', 'fleet-waybill', 120, false, [
      '/v1/shipments/:awb',
      '/v1/customs/manifest',
    ]),
    upstreamNodes: [
      {
        id: 'node_st_1',
        host: '10.31.4.20',
        port: 8080,
        weight: 2,
        activeConnections: 24,
        healthy: true,
        region: 'ap-southeast-1a',
        spiffeId: 'spiffe://aegisgate.mesh/ns/sentosa-logistics/sa/fleet-waybill',
      },
      {
        id: 'node_st_2',
        host: '10.31.4.21',
        port: 8080,
        weight: 2,
        activeConnections: 29,
        healthy: true,
        region: 'ap-southeast-1b',
        spiffeId: 'spiffe://aegisgate.mesh/ns/sentosa-logistics/sa/fleet-waybill',
      },
    ],
    routes: [
      {
        id: 'rt_st_1',
        method: 'GET',
        upstreamPath: '/v1/shipments/{awb}',
        gatewayPath: '/t/sentosa-logistics/fleet-waybill/v1/shipments/{awb}',
        summary: 'Track shipment by Air Waybill',
        tag: 'Shipments',
        requiresAuth: false,
        scopes: [],
        params: [
          {
            name: 'awb',
            in: 'path',
            required: true,
            type: 'string',
            description: 'Air Waybill tracking number.',
            example: 'SNT-2026-88412',
          },
        ],
        responseExample: JSON.stringify(
          {
            awb: 'SNT-2026-88412',
            origin: 'Tanjung Priok Hub',
            destination: 'Surabaya DC-2',
            milestone: 'IN_TRANSIT',
            etaHours: 6,
          },
          null,
          2
        ),
      },
      {
        id: 'rt_st_2',
        method: 'POST',
        upstreamPath: '/v1/customs/manifest',
        gatewayPath: '/t/sentosa-logistics/fleet-waybill/v1/customs/manifest',
        summary: 'Submit customs manifest (JSON to XML bridge)',
        tag: 'Customs',
        requiresAuth: false,
        scopes: [],
        params: [],
        requestBodyExample: JSON.stringify(
          {
            manifestCode: 'CEISA-9012',
            containerCount: 4,
            totalWeightKg: 18400,
          },
          null,
          2
        ),
        responseExample: JSON.stringify(
          {
            manifestCode: 'CEISA-9012',
            clearanceState: 'QUEUED',
            customsChannel: 'GREEN',
          },
          null,
          2
        ),
      },
    ],
  },
  {
    id: 'svc_medika_fhir',
    tenantId: 'ten_medika',
    ownerUid: 'demo_admin',
    name: 'Quantum-Safe Clinical FHIR API',
    slug: 'clinical-fhir',
    version: '3.0.1',
    description: 'Strict ML-KEM-1024 encrypted patient record exchange compliant with SATUSEHAT HL7 FHIR R4.',
    upstreamBaseUrl: 'https://fhir.internal.medika.cloud',
    status: 'active',
    loadBalancerAlgo: 'ketama_hash',
    rateLimitRpm: 300,
    rateLimitBurst: 50,
    converterMode: 'envelope_wrap',
    meshMtlsEnabled: true,
    oauthRequired: true,
    pqcCipherSuite: 'TLSv1.3 / ML-KEM-1024 + ML-DSA-87',
    canaryWeightPercent: 20,
    createdAtIso: '2026-12-01T07:10:00Z',
    ...createDefaultGraviteeApiFields('medika-health', 'clinical-fhir', 300, true, [
      '/fhir/r4/Patient/:patientId',
    ]),
    upstreamNodes: [
      {
        id: 'node_md_1',
        host: '10.42.9.5',
        port: 8443,
        weight: 5,
        activeConnections: 9,
        healthy: true,
        region: 'ap-southeast-3a',
        spiffeId: 'spiffe://aegisgate.mesh/ns/medika-health/sa/clinical-fhir',
      },
      {
        id: 'node_md_2',
        host: '10.42.9.6',
        port: 8443,
        weight: 5,
        activeConnections: 14,
        healthy: true,
        region: 'ap-southeast-3b',
        spiffeId: 'spiffe://aegisgate.mesh/ns/medika-health/sa/clinical-fhir',
      },
    ],
    routes: [
      {
        id: 'rt_md_1',
        method: 'GET',
        upstreamPath: '/fhir/r4/Patient/{patientId}',
        gatewayPath: '/t/medika-health/clinical-fhir/fhir/r4/Patient/{patientId}',
        summary: 'Fetch anonymized FHIR patient bundle',
        tag: 'FHIR R4',
        requiresAuth: true,
        scopes: ['fhir:patient.read'],
        params: [
          {
            name: 'patientId',
            in: 'path',
            required: true,
            type: 'string',
            description: 'FHIR resource identifier.',
            example: 'pat_77319',
          },
        ],
        responseExample: JSON.stringify(
          {
            resourceType: 'Patient',
            id: 'pat_77319',
            active: true,
            managingOrganization: 'RS Medika Nusantara',
          },
          null,
          2
        ),
      },
    ],
  },
];

export const SEED_OAUTH_CLIENTS: OAuthClientRecord[] = [
  {
    id: 'oauth_fp_mobile',
    tenantId: 'ten_finpay',
    ownerUid: 'demo_admin',
    name: 'Merchant POS Terminal Fleet',
    clientIdPublic: 'ag_cid_finpay_pos_9a4f',
    secretPrefix: 'ag_sec_8f2c****',
    grantTypes: ['client_credentials', 'authorization_code_pkce'],
    scopes: ['payments:write', 'payments:read', 'clearing:execute'],
    status: 'active',
    createdAtIso: '2026-10-20T06:00:00Z',
  },
  {
    id: 'oauth_md_ehr',
    tenantId: 'ten_medika',
    ownerUid: 'demo_admin',
    name: 'Hospital EHR Connector',
    clientIdPublic: 'ag_cid_medika_ehr_3b1e',
    secretPrefix: 'ag_sec_4d9a****',
    grantTypes: ['client_credentials'],
    scopes: ['fhir:patient.read', 'fhir:encounter.write'],
    status: 'active',
    createdAtIso: '2026-12-02T09:15:00Z',
  },
];

export const SEED_AUDIT_EVENTS: AuditEventRecord[] = [
  {
    id: 'aud_1',
    apiId: 'svc_finpay_clearing',
    apiName: 'QRIS & Real-Time Clearing API',
    actor: 'refito.backup002@gmail.com',
    event: 'API_DEPLOYED',
    category: 'DEPLOYMENT',
    environment: 'prod',
    timestamp: '2026-12-17 08:42:10',
    detail: 'Synced declarative gateway.yaml to Pingora workers (tags: ap-southeast-1, pqc-edge).',
    revision: 'rev-14',
  },
  {
    id: 'aud_2',
    apiId: 'svc_finpay_clearing',
    apiName: 'QRIS & Real-Time Clearing API',
    actor: 'refito.backup002@gmail.com',
    event: 'ENTRYPOINT_UPDATED',
    category: 'PROXY',
    environment: 'prod',
    timestamp: '2026-12-17 08:35:04',
    detail: 'Enabled SSE (Sub) and Webhook subscription entrypoint with Dead Letter Queue.',
    revision: 'rev-13',
  },
  {
    id: 'aud_3',
    apiId: 'svc_medika_fhir',
    apiName: 'Quantum-Safe Clinical FHIR API',
    actor: 'secops@aegisgate.io',
    event: 'PQC_POLICY_ENFORCED',
    category: 'SECURITY',
    environment: 'prod',
    timestamp: '2026-12-16 19:12:48',
    detail: 'Upgraded tenant TLS policy to Strict ML-KEM-1024 + ML-DSA-87 (NIST FIPS 203/204).',
    revision: 'rev-09',
  },
  {
    id: 'aud_4',
    apiId: 'svc_sentosa_waybill',
    apiName: 'Fleet Telemetry & Waybill API',
    actor: 'refito.backup002@gmail.com',
    event: 'PLAN_PUBLISHED',
    category: 'PLAN',
    environment: 'prod',
    timestamp: '2026-12-15 14:21:33',
    detail: 'Published Sandbox Keyless and Enterprise API Key plans to Tenant Developer Portal.',
    revision: 'rev-06',
  },
];

export const SEED_GATEWAY_LOGS: GatewayLogEntry[] = [
  {
    id: 'log_1',
    apiId: 'svc_finpay_clearing',
    method: 'POST',
    path: '/t/nusantara-finpay/qris-clearing/v2/payments/authorize',
    status: 201,
    latencyMs: 2.3,
    entrypoint: 'HTTP post',
    pqcCipher: 'X25519MLKEM768',
    upstreamNode: '10.24.1.12:8443',
    timestamp: '08:54:12',
  },
  {
    id: 'log_2',
    apiId: 'svc_finpay_clearing',
    method: 'GET',
    path: '/t/nusantara-finpay/qris-clearing/v2/payments/trx_8820149a',
    status: 200,
    latencyMs: 1.8,
    entrypoint: 'SSE',
    pqcCipher: 'X25519MLKEM768',
    upstreamNode: '10.24.1.11:8443',
    timestamp: '08:53:49',
  },
  {
    id: 'log_3',
    apiId: 'svc_sentosa_waybill',
    method: 'POST',
    path: '/t/sentosa-logistics/fleet-waybill/v1/customs/manifest',
    status: 200,
    latencyMs: 4.1,
    entrypoint: 'HTTP post',
    pqcCipher: 'X25519MLKEM768',
    upstreamNode: '10.31.4.20:8080',
    timestamp: '08:51:04',
  },
  {
    id: 'log_4',
    apiId: 'svc_medika_fhir',
    method: 'GET',
    path: '/t/medika-health/clinical-fhir/fhir/r4/Patient/pat_77319',
    status: 200,
    latencyMs: 2.7,
    entrypoint: 'HTTP Proxy',
    pqcCipher: 'ML-KEM-1024',
    upstreamNode: '10.42.9.5:8443',
    timestamp: '08:48:22',
  },
];

export const SEED_BROADCAST_MESSAGES: BroadcastMessage[] = [
  {
    id: 'msg_1',
    title: 'Post-Quantum TLS 1.3 (X25519MLKEM768) Active Across Prod Edge',
    channel: 'PORTAL_NOTIFICATION',
    audience: 'All Tenant Subscribers',
    body: 'All Pingora production nodes now negotiate NIST FIPS 203 hybrid X25519MLKEM768 by default with zero downtime.',
    sentAt: '2026-12-17 07:30:00',
  },
  {
    id: 'msg_2',
    title: 'Webhook Dead Letter Queue (DLQ) Retention Window Updated',
    channel: 'WEBHOOK',
    audience: 'Nusantara FinPay · Enterprise Plan',
    body: 'Failed webhook callbacks now retry up to 5 times with exponential backoff before routing to your Kafka DLQ.',
    sentAt: '2026-12-16 15:10:00',
  },
];

export interface OpenApiSampleTemplate {
  id: string;
  label: string;
  subtitle: string;
  specJson: string;
}

export const OPENAPI_SAMPLE_TEMPLATES: OpenApiSampleTemplate[] = [
  {
    id: 'tpl_inventory',
    label: 'Commerce Inventory OpenAPI 3.1',
    subtitle: '3 routes · OAuth2 + Stock Reservation',
    specJson: JSON.stringify(
      {
        openapi: '3.1.0',
        info: {
          title: 'Omnichannel Inventory API',
          version: '1.4.0',
          description: 'Real-time SKU stock reservation, warehouse allocation, and low-stock webhook triggers.',
        },
        servers: [{ url: 'https://inventory.internal.svc.cluster.local' }],
        components: {
          securitySchemes: {
            OAuth2Client: { type: 'oauth2' },
          },
        },
        paths: {
          '/v1/skus/{skuCode}': {
            get: {
              summary: 'Get real-time SKU availability across hubs',
              tags: ['Inventory'],
              security: [{ OAuth2Client: ['inventory:read'] }],
              parameters: [
                {
                  name: 'skuCode',
                  in: 'path',
                  required: true,
                  description: 'Catalog SKU code',
                  schema: { type: 'string', example: 'SKU-JKT-4402' },
                },
              ],
              responses: {
                '200': {
                  description: 'Availability payload',
                  content: {
                    'application/json': {
                      example: { skuCode: 'SKU-JKT-4402', available: 142, reserved: 18, warehouse: 'JKT-EAST-1' },
                    },
                  },
                },
              },
            },
          },
          '/v1/reservations': {
            post: {
              summary: 'Reserve stock with TTL lock',
              tags: ['Reservations'],
              security: [{ OAuth2Client: ['inventory:write'] }],
              requestBody: {
                content: {
                  'application/json': {
                    example: { skuCode: 'SKU-JKT-4402', quantity: 3, orderRef: 'ORD-99210', ttlSeconds: 300 },
                  },
                },
              },
              responses: {
                '201': {
                  description: 'Reservation locked',
                  content: {
                    'application/json': {
                      example: { reservationId: 'rsv_51029', status: 'LOCKED', expiresInSec: 300 },
                    },
                  },
                },
              },
            },
          },
          '/v1/reservations/{reservationId}': {
            delete: {
              summary: 'Release an active stock reservation',
              tags: ['Reservations'],
              security: [{ OAuth2Client: ['inventory:write'] }],
              parameters: [
                {
                  name: 'reservationId',
                  in: 'path',
                  required: true,
                  schema: { type: 'string', example: 'rsv_51029' },
                },
              ],
              responses: {
                '200': {
                  description: 'Released',
                  content: {
                    'application/json': {
                      example: { reservationId: 'rsv_51029', status: 'RELEASED' },
                    },
                  },
                },
              },
            },
          },
        },
      },
      null,
      2
    ),
  },
  {
    id: 'tpl_billing',
    label: 'SaaS Metering & Billing OpenAPI 3.0',
    subtitle: '2 routes · Usage Ingestion + Invoice Summary',
    specJson: JSON.stringify(
      {
        openapi: '3.0.3',
        info: {
          title: 'Usage Metering & Billing API',
          version: '2.0.0',
          description: 'High-volume API metering ingestion and tenant monthly invoice aggregation.',
        },
        servers: [{ url: 'https://billing.internal.svc.cluster.local' }],
        paths: {
          '/v2/events/ingest': {
            post: {
              summary: 'Ingest tenant API usage event batch',
              tags: ['Metering'],
              requestBody: {
                content: {
                  'application/json': {
                    example: { tenantSlug: 'nusantara-finpay', metric: 'gateway_requests', units: 4820 },
                  },
                },
              },
              responses: {
                '200': {
                  description: 'Accepted',
                  content: {
                    'application/json': {
                      example: { accepted: true, batchId: 'bch_77102', processedUnits: 4820 },
                    },
                  },
                },
              },
            },
          },
          '/v2/invoices/{period}': {
            get: {
              summary: 'Retrieve billing summary for period',
              tags: ['Invoices'],
              parameters: [
                {
                  name: 'period',
                  in: 'path',
                  required: true,
                  schema: { type: 'string', example: '2026-12' },
                },
              ],
              responses: {
                '200': {
                  description: 'Invoice summary',
                  content: {
                    'application/json': {
                      example: { period: '2026-12', totalRequests: 14820900, status: 'OPEN', currency: 'USD', estimatedTotal: 420.5 },
                    },
                  },
                },
              },
            },
          },
        },
      },
      null,
      2
    ),
  },
];

export const RUST_BLUEPRINT_FILES: {
  id: string;
  path: string;
  role: string;
  language: string;
  content: string;
}[] = [
  {
    id: 'pg_schema',
    path: 'gateway-rust/migrations/001_init_aegisgate.sql',
    role: 'Idempotent PostgreSQL schema for existing Host PostgreSQL (tenants, APIs, plans, hashed keys, audit logs)',
    language: 'sql',
    content: `-- Run once against your existing Host PostgreSQL database:
-- psql "$DATABASE_URL" -f gateway-rust/migrations/001_init_aegisgate.sql

CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE IF NOT EXISTS tenants (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    slug            TEXT NOT NULL UNIQUE,
    name            TEXT NOT NULL,
    tier            TEXT NOT NULL DEFAULT 'enterprise',
    pqc_profile     TEXT NOT NULL DEFAULT 'hybrid_mlkem768',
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

CREATE TABLE IF NOT EXISTS api_plans (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    service_id      UUID NOT NULL REFERENCES api_services(id) ON DELETE CASCADE,
    name            TEXT NOT NULL,
    security_type   TEXT NOT NULL CHECK (security_type IN ('KEY_LESS', 'API_KEY', 'OAUTH2', 'JWT')),
    rate_limit_rpm  INTEGER NOT NULL DEFAULT 600,
    quota_per_day   BIGINT NOT NULL DEFAULT 100000,
    status          TEXT NOT NULL DEFAULT 'PUBLISHED',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS api_subscriptions (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    plan_id         UUID NOT NULL REFERENCES api_plans(id) ON DELETE CASCADE,
    tenant_id       UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    consumer_name   TEXT NOT NULL,
    key_prefix      TEXT NOT NULL,
    api_key_sha256  TEXT NOT NULL UNIQUE,
    scopes          TEXT[] NOT NULL DEFAULT '{}',
    status          TEXT NOT NULL DEFAULT 'ACTIVE',
    expires_at      TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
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
);`,
  },
  {
    id: 'pg_p0_p1',
    path: 'gateway-rust/migrations/002_p0_p1_production_baseline.sql',
    role: 'P0+P1 Host PostgreSQL tables: security policies, Maker-Checker revisions, token revocations & usage metering',
    language: 'sql',
    content: `-- Run after 001_init_aegisgate.sql:
-- psql "$DATABASE_URL" -f gateway-rust/migrations/002_p0_p1_production_baseline.sql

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
    updated_at                  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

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
    approval_status     TEXT NOT NULL DEFAULT 'PENDING_APPROVAL',
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    approved_at         TIMESTAMPTZ,
    UNIQUE (service_id, revision_number)
);

CREATE TABLE IF NOT EXISTS token_revocations (
    id                  BIGSERIAL PRIMARY KEY,
    tenant_id           UUID REFERENCES tenants(id) ON DELETE CASCADE,
    jti                 TEXT,
    subject_id          TEXT,
    reason              TEXT NOT NULL,
    revoked_by          TEXT NOT NULL,
    expires_at          TIMESTAMPTZ NOT NULL,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);`,
  },
  {
    id: 'security_rs',
    path: 'gateway-rust/src/security.rs',
    role: 'P0+P1 Hardening: Path Normalization, RFC 9457, JWT JWKS Cache, BI SNAP HMAC, UU PDP PII Scrubbing & Anti-Spoofing',
    language: 'rust',
    content: `// Highlights from gateway-rust/src/security.rs:
// 1. normalize_request_path(): rejects "..", "%2e", "%2f", and backslashes before ACL/routing
// 2. build_rfc9457_body(): uniform application/problem+json errors (zero stack trace leak)
// 3. JwtVerifier: JWKS key caching by kid + exp/iss/aud verification
// 4. verify_hmac_snap_signature(): constant-time HMAC-SHA512/SHA256 + timestamp replay window
// 5. scrub_pii(): UU PDP auto-redaction of Bearer tokens, 16-digit NIK, and NPWP before log emit
// 6. enforce_tenant_anti_spoofing(): strips untrusted X-Tenant-Id & verifies JWT tenant_id + scopes`,
  },
  {
    id: 'resilience_rs',
    path: 'gateway-rust/src/resilience.rs',
    role: 'P0+P1 Resilience: Circuit Breaker, Safe Retry Guard, Bounded Async Logger, Prometheus /metrics & Signed LKG Snapshot',
    language: 'rust',
    content: `// Highlights from gateway-rust/src/resilience.rs:
// 1. CircuitBreakerRegistry: Closed -> Open -> Half-Open per upstream with outlier ejection
// 2. is_retry_safe(): permits retries ONLY on GET/HEAD/OPTIONS/PUT/DELETE or POST with Idempotency-Key
// 3. BoundedAuditLogger: bounded tokio::mpsc channel with backpressure drop counter (anti-OOM)
// 4. GatewayMetrics: Prometheus /metrics keyed strictly by route_template (anti cardinality explosion)
// 5. save_signed_lkg_snapshot() / load_verified_lkg_snapshot(): Autonomous Data Plane survival when DB is down`,
  },
  {
    id: 'storage',
    path: 'gateway-rust/src/storage.rs',
    role: 'Host PostgreSQL (sqlx parameterized queries) & Host Redis (distributed rate limit + key cache) connector',
    language: 'rust',
    content: `use redis::aio::ConnectionManager;
use redis::AsyncCommands;
use sha2::{Digest, Sha256};
use sqlx::postgres::PgPoolOptions;
use sqlx::{PgPool, Row};
use std::time::Duration;

#[derive(Clone)]
pub struct HostDatastores {
    pub pg_pool: Option<PgPool>,
    pub redis_conn: Option<ConnectionManager>,
    pub redis_key_prefix: String,
}

impl HostDatastores {
    pub async fn connect_from_env() -> Self {
        let redis_key_prefix =
            std::env::var("REDIS_KEY_PREFIX").unwrap_or_else(|_| "aegis:rl".to_string());

        let pg_pool = match std::env::var("DATABASE_URL") {
            Ok(url) if !url.trim().is_empty() => PgPoolOptions::new()
                .max_connections(20)
                .acquire_timeout(Duration::from_secs(5))
                .connect(&url)
                .await
                .ok(),
            _ => None,
        };

        let redis_conn = match std::env::var("REDIS_URL") {
            Ok(url) if !url.trim().is_empty() => match redis::Client::open(url) {
                Ok(client) => ConnectionManager::new(client).await.ok(),
                Err(_) => None,
            },
            _ => None,
        };

        Self { pg_pool, redis_conn, redis_key_prefix }
    }

    pub async fn check_redis_rate_limit(&self, bucket_key: &str) -> Option<isize> {
        let mut conn = self.redis_conn.clone()?;
        let key = format!("{}:{}", self.redis_key_prefix, bucket_key);
        let count: i64 = conn.incr(&key, 1).await.ok()?;
        if count == 1 {
            let _: Result<bool, _> = conn.expire(&key, 60).await;
        }
        Some(count as isize)
    }

    pub async fn verify_api_key(&self, raw_api_key: &str, tenant_slug: &str) -> bool {
        let mut hasher = Sha256::new();
        hasher.update(raw_api_key.as_bytes());
        let key_hash = format!("{:x}", hasher.finalize());

        let cache_key = format!("aegis:apikey:{}:{}", tenant_slug, key_hash);
        if let Some(mut conn) = self.redis_conn.clone() {
            if let Ok(Some(cached)) = conn.get::<_, Option<String>>(&cache_key).await {
                return cached == "1";
            }
        }

        let Some(pool) = self.pg_pool.as_ref() else { return false; };
        let found: Option<(i64,)> = sqlx::query_as(
            "SELECT 1::BIGINT FROM api_subscriptions sub
             INNER JOIN tenants t ON t.id = sub.tenant_id
             WHERE sub.api_key_sha256 = $1 AND t.slug = $2
               AND sub.status = 'ACTIVE'
               AND (sub.expires_at IS NULL OR sub.expires_at > NOW())
             LIMIT 1",
        )
        .bind(&key_hash)
        .bind(tenant_slug)
        .fetch_optional(pool)
        .await
        .ok()
        .flatten();

        let valid = found.is_some();
        if let Some(mut conn) = self.redis_conn.clone() {
            let _: Result<(), _> = conn.set_ex(&cache_key, if valid { "1" } else { "0" }, 30).await;
        }
        valid
    }
}`,
  },
  {
    id: 'cargo',
    path: 'gateway-rust/Cargo.toml',
    role: 'Pingora + Hyper + sqlx (PostgreSQL) + redis + Rustls Post-Quantum dependencies',
    language: 'toml',
    content: `[package]
name = "aegisgate-proxy"
version = "1.0.0"
edition = "2021"

[dependencies]
arc-swap = "1.7"
async-trait = "0.1"
bytes = "1.8"
chrono = { version = "0.4", features = ["serde"] }
hyper = { version = "1.5", features = ["server", "http1", "http2"] }
jsonwebtoken = "9.3"
parking_lot = "0.12"
pingora-core = { version = "0.4", features = ["rustls"] }
pingora-http = "0.4"
pingora-limits = "0.4"
pingora-load-balancing = "0.4"
pingora-proxy = "0.4"
quick-xml = { version = "0.37", features = ["serialize"] }
redis = { version = "0.27", features = ["tokio-comp", "connection-manager"] }
rustls = { version = "0.23", default-features = false, features = ["aws_lc_rs", "std"] }
rustls-post-quantum = "0.2"
serde = { version = "1.0", features = ["derive"] }
serde_json = "1.0"
serde_yaml = "0.9"
sha2 = "0.10"
sqlx = { version = "0.8", default-features = false, features = ["runtime-tokio", "tls-rustls", "postgres", "json", "chrono", "uuid"] }
tokio = { version = "1.41", features = ["full"] }`,
  },
  {
    id: 'proxy',
    path: 'gateway-rust/src/proxy.rs',
    role: 'Pingora ProxyHttp: Host Redis Rate Limiter, Host PostgreSQL API Key Check, LB, mTLS & Format Converter',
    language: 'rust',
    content: `#[async_trait]
impl ProxyHttp for AegisGatewayProxy {
    type CTX = ProxyContext;

    async fn request_filter(&self, session: &mut Session, ctx: &mut Self::CTX) -> Result<bool> {
        let path = session.req_header().uri.path().to_string();
        let Some(route) = self.match_route(&path) else {
            let _ = session.respond_error(404).await;
            return Ok(true);
        };

        // 1. OAuth2 Bearer or Host PostgreSQL + Redis cached X-Api-Key check
        if route.oauth_required {
            let has_bearer = session.req_header().headers.get("authorization")
                .and_then(|v| v.to_str().ok())
                .map(|v| v.starts_with("Bearer "))
                .unwrap_or(false);
            let has_valid_key = match session.req_header().headers.get("x-api-key").and_then(|v| v.to_str().ok()) {
                Some(raw) => self.datastores.verify_api_key(raw, &route.tenant_slug).await,
                None => false,
            };
            if !has_bearer && !has_valid_key {
                let _ = session.respond_error(401).await;
                return Ok(true);
            }
        }

        // 2. Distributed rate limiting on Host Redis (fallback to Pingora local limiter)
        let key = format!("{}:{}", route.tenant_slug, route.service_slug);
        let rate = match self.datastores.check_redis_rate_limit(&key).await {
            Some(redis_count) => redis_count,
            None => self.rate_limiter.observe(&key, 1),
        };
        if rate > route.rate_limit_rpm {
            let mut resp = ResponseHeader::build(429, None)?;
            resp.insert_header("Retry-After", "60")?;
            session.write_response_header(Box::new(resp), true).await?;
            return Ok(true);
        }

        ctx.remaining_quota = (route.rate_limit_rpm - rate).max(0);
        ctx.matched_route = Some(route);
        Ok(false)
    }
}`,
  },
  {
    id: 'pqc',
    path: 'gateway-rust/src/pqc_tls.rs',
    role: 'NIST FIPS 203 X25519MLKEM768 Post-Quantum TLS 1.3 Provider',
    language: 'rust',
    content: `use rustls::crypto::CryptoProvider;

/// Installs Rustls with NIST FIPS 203 Post-Quantum Hybrid Key Exchange (X25519MLKEM768)
/// backed by AWS-LC-RS for edge TLS and backend mTLS tunnels.
pub fn install_quantum_safe_provider() -> Result<(), String> {
    let provider: CryptoProvider = rustls_post_quantum::provider();
    provider
        .install_default()
        .map_err(|_| "CryptoProvider was already installed".to_string())
}`,
  },
  {
    id: 'gh_actions',
    path: '.github/workflows/build-and-push.yml',
    role: 'GitHub Runner CI/CD — Compiles Rust & FE separately, pushes to GHCR',
    language: 'yaml',
    content: `jobs:
  build-rust-gateway:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: docker/setup-buildx-action@v3
      - uses: docker/login-action@v3
        with:
          registry: ghcr.io
          username: \${{ github.actor }}
          password: \${{ secrets.GITHUB_TOKEN }}
      - uses: docker/build-push-action@v6
        with:
          context: .
          file: docker/Dockerfile.gateway
          platforms: linux/amd64,linux/arm64
          push: true
          tags: ghcr.io/\${{ github.repository_owner }}/aegisgate-gateway:latest

  build-frontend-control-plane:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: docker/build-push-action@v6
        with:
          context: .
          file: docker/Dockerfile.frontend
          platforms: linux/amd64,linux/arm64
          push: true
          tags: ghcr.io/\${{ github.repository_owner }}/aegisgate-fe:latest`,
  },
  {
    id: 'docker_fe',
    path: 'docker/Dockerfile.frontend + nginx.fe.conf',
    role: 'Separate Frontend Container strictly bound to Port 8130',
    language: 'dockerfile',
    content: `# docker/Dockerfile.frontend
FROM node:22-bookworm-slim AS builder
WORKDIR /app
COPY package.json bun.lock* package-lock.json* ./
RUN if [ -f package-lock.json ]; then npm ci --legacy-peer-deps; else npm install --legacy-peer-deps; fi
COPY . .
RUN npm run build

FROM nginx/nginx-unprivileged:stable-alpine-slim
USER root
RUN apk upgrade --no-cache
COPY --chown=nginx:nginx docker/nginx.fe.conf /etc/nginx/conf.d/default.conf
COPY --from=builder --chown=nginx:nginx /app/dist /usr/share/nginx/html
EXPOSE 8130
USER nginx
CMD ["nginx", "-g", "daemon off;"]

# docker/nginx.fe.conf
server {
    listen 8130;
    root /usr/share/nginx/html;
    location / { try_files $uri $uri/ /index.html; }
}`,
  },
  {
    id: 'docker_be',
    path: 'docker/Dockerfile.gateway',
    role: 'Multi-stage cargo-chef Rust build into minimal Distroless image (BE Port 8131)',
    language: 'dockerfile',
    content: `FROM lukemathwalker/cargo-chef:latest-rust-1-bookworm AS chef
RUN apt-get update && apt-get install -y --no-install-recommends cmake pkg-config clang libclang-dev && rm -rf /var/lib/apt/lists/*
WORKDIR /app

FROM chef AS planner
COPY gateway-rust/ .
RUN cargo chef prepare --recipe-path recipe.json

FROM chef AS builder
COPY --from=planner /app/recipe.json recipe.json
RUN cargo chef cook --release --recipe-path recipe.json
COPY gateway-rust/ .
RUN cargo build --release --bin aegisgate-proxy

FROM debian:bookworm-slim AS runtime
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get upgrade -y --no-install-recommends && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/* && groupadd --system --gid 65532 nonroot && useradd --system --uid 65532 --gid nonroot --home-dir /etc/aegisgate --shell /usr/sbin/nologin nonroot && mkdir -p /etc/aegisgate /var/lib/aegisgate && chown -R nonroot:nonroot /etc/aegisgate /var/lib/aegisgate
WORKDIR /etc/aegisgate
COPY --from=builder --chown=nonroot:nonroot /app/target/release/aegisgate-proxy /usr/local/bin/aegisgate-proxy
EXPOSE 8131 8443 9090
USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/aegisgate-proxy"]`,
  },
];

